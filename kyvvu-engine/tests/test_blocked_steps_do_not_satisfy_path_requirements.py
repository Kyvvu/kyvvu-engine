"""Recorded blocked attempts cannot satisfy a path requirement."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from kyvvu_engine import PolicyEngine, PolicyLoadError
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext

_BLOCKED = {"status": "blocked", "error": "blocked by policy"}
_PASS_GATE = {"kind": "human"}
_PASSED = {"decision": "pass", "status": "success"}
_REPO = Path(__file__).resolve().parents[2]


def _history_conditions(node: object) -> list[dict]:
    if isinstance(node, list):
        return [condition for child in node for condition in _history_conditions(child)]
    if isinstance(node, dict):
        found = [node] if node.get("rule_type") == "history_contains" else []
        return found + [condition for child in node.values() for condition in _history_conditions(child)]
    return []


def _step(
    step_type: ActionKind,
    *,
    properties: dict | None = None,
    output: dict | None = None,
) -> Behavior:
    return Behavior(
        agent_id="agent-1",
        task_id="task-1",
        timestamp=datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc),
        kind=step_type,
        verb=None,
        step_name=step_type.value.replace(".", "_"),
        properties=properties or {},
        output=output,
    )


def _policy(rule_type: str, params: dict) -> dict:
    return {
        "id": 1,
        "name": f"requirement-{rule_type}",
        "enforcement_point": "step_execution",
        "rule_type": rule_type,
        "params": params,
        "severity": "critical",
        "enabled": True,
    }


def _engine(rule_type: str, params: dict) -> PolicyEngine:
    engine = PolicyEngine()
    engine.load_policies([_policy(rule_type, params)])
    return engine


def _decision(engine: PolicyEngine) -> Action:
    return engine.evaluate(
        _step(ActionKind.step_exec),
        EvalContext(agent_id="agent-1", task_id="task-1", environment="production"),
    ).action


_REQUIREMENTS = [
    pytest.param(
        "step_preceded_by_without_intervening",
        {
            "required_kind": "step.gate",
            "forbidden_intervening": ["step.model"],
            "target_kinds": ["step.exec"],
        },
        id="predecessor-without-intervening",
    ),
    pytest.param(
        "step_requires_dedicated_predecessor",
        {"required_kind": "step.gate", "target_kinds": ["step.exec"]},
        id="dedicated-predecessor",
    ),
    pytest.param(
        "step_requires_predecessor",
        {"required_kind": "step.gate", "target_kinds": ["step.exec"]},
        id="predecessor-anywhere",
    ),
    pytest.param(
        "step_directly_preceded_by",
        {"required_kind": "step.gate", "target_kinds": ["step.exec"]},
        id="immediate-predecessor",
    ),
    pytest.param(
        "step_requires_gate",
        {"target_kinds": ["step.exec"], "gate_kind": "human"},
        id="matching-gate",
    ),
    pytest.param(
        "history_contains",
        {"kind": "step.gate", "count_attempts": False},
        id="completed-history-match",
    ),
]


@pytest.mark.parametrize("rule_type,params", _REQUIREMENTS)
def test_blocked_gate_does_not_satisfy_a_path_requirement(
    rule_type: str, params: dict
) -> None:
    engine = _engine(rule_type, params)
    engine.record(_step(ActionKind.step_gate, properties=_PASS_GATE, output=_BLOCKED))
    assert _decision(engine) == Action.block


@pytest.mark.parametrize("rule_type,params", _REQUIREMENTS)
def test_completed_gate_satisfies_a_path_requirement(rule_type: str, params: dict) -> None:
    engine = _engine(rule_type, params)
    engine.record(_step(ActionKind.step_gate, properties=_PASS_GATE, output=_PASSED))
    assert _decision(engine) == Action.allow


def test_blocked_forbidden_step_still_interrupts_a_required_predecessor() -> None:
    engine = _engine("step_preceded_by_without_intervening", {
        "required_kind": "step.gate",
        "forbidden_intervening": ["step.model"],
        "target_kinds": ["step.exec"],
    })
    engine.record(_step(ActionKind.step_gate))
    engine.record(_step(ActionKind.step_model, output=_BLOCKED))
    assert _decision(engine) == Action.block


def test_blocked_required_step_does_not_hide_an_earlier_valid_predecessor() -> None:
    engine = _engine("step_preceded_by_without_intervening", {
        "required_kind": "step.gate",
        "forbidden_intervening": ["step.model"],
        "target_kinds": ["step.exec"],
    })
    engine.record(_step(ActionKind.step_gate))
    engine.record(_step(ActionKind.step_gate, output=_BLOCKED))
    assert _decision(engine) == Action.allow


def test_blocked_target_consumes_its_dedicated_predecessor() -> None:
    engine = _engine("step_requires_dedicated_predecessor", {
        "required_kind": "step.gate", "target_kinds": ["step.exec"],
    })
    engine.record(_step(ActionKind.step_gate))
    assert _decision(engine) == Action.allow
    engine.record(_step(ActionKind.step_exec, output=_BLOCKED))
    assert _decision(engine) == Action.block
    engine.record(_step(ActionKind.step_gate))
    assert _decision(engine) == Action.allow


def test_blocked_gate_does_not_discard_an_unconsumed_dedicated_predecessor() -> None:
    engine = _engine("step_requires_dedicated_predecessor", {
        "required_kind": "step.gate", "target_kinds": ["step.exec"],
    })
    engine.record(_step(ActionKind.step_gate))
    engine.record(_step(ActionKind.step_gate, output=_BLOCKED))
    assert _decision(engine) == Action.allow


def test_blocked_gate_does_not_rearm_a_consumed_dedicated_predecessor() -> None:
    engine = _engine("step_requires_dedicated_predecessor", {
        "required_kind": "step.gate", "target_kinds": ["step.exec"],
    })
    engine.record(_step(ActionKind.step_gate))
    assert _decision(engine) == Action.allow
    engine.record(_step(ActionKind.step_exec, output={"raw": "ok"}))
    engine.record(_step(ActionKind.step_gate, output=_BLOCKED))
    assert _decision(engine) == Action.block


@pytest.mark.parametrize("nested", [False, True], ids=["direct", "inside-all-of"])
def test_history_requirement_without_attempt_choice_is_rejected_at_load(nested: bool) -> None:
    condition = {"rule_type": "history_contains", "params": {"kind": "step.gate"}}
    policy = (
        _policy("all_of", {"conditions": [condition]})
        if nested else _policy(condition["rule_type"], condition["params"])
    )
    with pytest.raises(PolicyLoadError, match="count_attempts"):
        PolicyEngine().load_policies([policy])


@pytest.mark.parametrize("count_attempts", ["false", 0], ids=["string", "integer"])
def test_history_requirement_rejects_non_boolean_attempt_choice(count_attempts: object) -> None:
    with pytest.raises(PolicyLoadError, match="param 'count_attempts' must be boolean"):
        _engine("history_contains", {
            "kind": "step.gate", "count_attempts": count_attempts,
        })


@pytest.mark.parametrize(
    "count_attempts,expected",
    [(True, Action.allow), (False, Action.block)],
    ids=["count-blocked-attempt", "require-completed-step"],
)
def test_history_requirement_respects_attempt_choice(
    count_attempts: bool, expected: Action
) -> None:
    engine = _engine("history_contains", {
        "kind": "step.gate", "count_attempts": count_attempts,
    })
    engine.record(_step(ActionKind.step_gate, output=_BLOCKED))
    assert _decision(engine) == expected


@pytest.mark.parametrize("blocked_first", [True, False], ids=["blocked-first", "blocked-last"])
def test_history_requirement_finds_completed_match_among_blocked_matches(
    blocked_first: bool,
) -> None:
    engine = _engine("history_contains", {
        "kind": "step.gate", "count_attempts": False,
    })
    blocked = _step(ActionKind.step_gate, output=_BLOCKED)
    completed = _step(ActionKind.step_gate, output={"raw": "approved"})
    for step in (blocked, completed) if blocked_first else (completed, blocked):
        engine.record(step)
    assert _decision(engine) == Action.allow


def test_shipped_owasp_taint_counts_attempts() -> None:
    # kyvvu-baseline holds the only copy; the library and Kyvvu/manifests read it.
    path = _REPO / "kyvvu-engine/tests/fixtures/manifests/owasp-agentic-default.yaml"
    conditions = _history_conditions(yaml.safe_load(path.read_bytes()))
    assert conditions, f"{path} contains no history condition"
    assert all(node["params"].get("count_attempts") is True for node in conditions), path


@pytest.mark.monorepo
@pytest.mark.parametrize(
    "relative_path",
    [
        "docs/policies/compound.md",
        "docs/policies/creating.md",
        "docs-site/content/how-to/compound-policies.md",
    ],
    ids=["compound-policies", "policy-authoring", "engine-examples"],
)
def test_documented_history_examples_count_attempts(relative_path: str) -> None:
    path = _REPO / relative_path
    blocks = re.findall(r"```(?:json|yaml)\s*\n(.*?)\n```", path.read_text(), re.DOTALL)
    examples = [
        condition
        for block in blocks if "history_contains" in block
        for condition in _history_conditions(yaml.safe_load(block))
    ]
    assert examples, f"{path} has no parseable history example"
    assert all(node["params"].get("count_attempts") is True for node in examples), path
