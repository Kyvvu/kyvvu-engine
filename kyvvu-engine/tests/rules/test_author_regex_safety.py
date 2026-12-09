"""Policy author regexes must be safe to load and evaluate."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from importlib.metadata import requires
from multiprocessing import get_context
from time import perf_counter

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext


def test_engine_declares_google_re2_as_a_runtime_dependency():
    """An isolated engine install brings in the regex evaluator it needs."""
    declared = [Requirement(value) for value in requires("kyvvu-engine") or []]
    assert any(
        canonicalize_name(requirement.name) == "google-re2"
        and (requirement.marker is None or requirement.marker.evaluate({"extra": ""}))
        for requirement in declared
    )


def _policy(rule_type: str, pattern: str | list[str], policy_id: int | None = 7) -> dict:
    params = (
        {"field": "input.owner_id", "pattern": pattern}
        if rule_type == "field_matches_regex"
        else {"patterns": pattern if isinstance(pattern, list) else [pattern]}
    )
    return {
        "id": policy_id,
        "name": f"safe-{rule_type}",
        "enforcement_point": "step_execution",
        "rule_type": rule_type,
        "params": params,
        "severity": "critical",
        "enabled": True,
    }


def _evaluate(rule_type: str, pattern: str, value: str, policy_id: int | None) -> tuple[Action, float]:
    engine = PolicyEngine()
    engine.load_policies([_policy(rule_type, pattern, policy_id)])
    behavior = Behavior(
        agent_id="agent-1",
        task_id="task-1",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=ActionKind.step_model,
        verb=None,
        step_name="model_call",
        input={"owner_id" if rule_type == "field_matches_regex" else "body": value},
    )
    context = EvalContext(
        agent_id="agent-1",
        task_id="task-1",
        environment="development",
        risk_classification="minimal",
    )
    started = perf_counter()
    action = engine.evaluate(behavior, context).action
    return action, perf_counter() - started


def _evaluate_in_child(conn, rule_type: str, pattern: str, value: str, policy_id: int | None) -> None:
    try:
        conn.send(_evaluate(rule_type, pattern, value, policy_id))
    finally:
        conn.close()


@pytest.mark.parametrize("rule_type", ["field_matches_regex"])
@pytest.mark.parametrize("policy_id", [7, None], ids=["stored-pattern", "fallback-pattern"])
def test_nested_quantifier_completes_within_100_ms(rule_type, policy_id):
    """A failing nested quantifier cannot stall evaluation on either path."""
    pattern = r"^(a+)+$" if rule_type == "field_matches_regex" else r"(a+)+$"
    parent, child = get_context("fork").Pipe(duplex=False)
    process = get_context("fork").Process(
        target=_evaluate_in_child,
        args=(child, rule_type, pattern, "a" * 40 + "!", policy_id),
    )
    process.start()
    child.close()
    try:
        process.join(timeout=1)
        if process.is_alive():
            process.terminate()
            process.join(timeout=1)
            pytest.fail("regex evaluation did not finish within one second")
        assert process.exitcode == 0
        action, elapsed = parent.recv()
        expected = Action.block if rule_type == "field_matches_regex" else Action.allow
        assert action == expected
        assert elapsed < 0.1, f"regex evaluation took {elapsed:.3f} seconds"
    finally:
        parent.close()
        if process.is_alive():
            process.kill()
            process.join()


@pytest.mark.parametrize(
    "rule_type,pattern",
    [
        ("field_matches_regex", r"(?!admin)"),
        ("field_matches_regex", r"(?=admin)"),
        ("field_matches_regex", r"(?<=admin)"),
        ("field_matches_regex", r"(?<!admin)"),
        ("field_matches_regex", r"(a)\1"),
    ],
)
def test_unsupported_construct_is_refused_at_load(rule_type, pattern):
    """Lookaround and backreferences refuse the policy set at load."""
    policy = _policy(rule_type, pattern)
    with pytest.raises(PolicyLoadError) as error:
        PolicyEngine().load_policies([policy])
    assert policy["name"] in str(error.value)


@pytest.mark.parametrize("rule_type", ["field_matches_regex"])
@pytest.mark.parametrize("policy_id", [7, None], ids=["stored-pattern", "fallback-pattern"])
def test_author_pattern_never_reaches_python_re(rule_type, policy_id, monkeypatch):
    """Loading and evaluating an author pattern bypasses all Python re entry points."""
    pattern = r"unique_author_pattern_[0-9]+"
    original_compile = re._compile

    def reject_author_pattern(candidate, flags):
        if candidate == pattern:
            pytest.fail("author pattern reached Python re")
        return original_compile(candidate, flags)

    monkeypatch.setattr(re, "_compile", reject_author_pattern)
    action, _ = _evaluate(rule_type, pattern, "plain text", policy_id)
    expected = Action.block if rule_type == "field_matches_regex" else Action.allow
    assert action == expected


@pytest.mark.parametrize("policy_id", [7, None], ids=["stored-pattern", "fallback-pattern"])
def test_dot_matches_newlines_in_long_field_values(policy_id):
    """The newline matching behavior applies to both evaluation paths."""
    action, _ = _evaluate("field_matches_regex", r"^.{30,}$", "a" * 15 + "\n" + "b" * 15, policy_id)
    assert action == Action.allow


@pytest.mark.parametrize("policy_id", [7, None], ids=["stored-pattern", "fallback-pattern"])
@pytest.mark.parametrize(
    "rule_type,pattern,matching_value,other_value,matching_action",
    [
        ("field_matches_regex", r"^(alice|bob)-[0-9]{3}$", "alice-123", "carol-123", Action.allow),
    ],
)
def test_supported_patterns_load_and_match(
    policy_id, rule_type, pattern, matching_value, other_value, matching_action
):
    """Groups, classes and anchors keep their verdicts on both paths."""
    matched, _ = _evaluate(rule_type, pattern, matching_value, policy_id)
    other, _ = _evaluate(rule_type, pattern, other_value, policy_id)
    assert matched == matching_action
    assert other != matching_action
