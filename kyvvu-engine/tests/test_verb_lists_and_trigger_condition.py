"""Two params that used to load and then never fire are refused at load.

``path_within_root.target_verbs`` held verbs nobody checked, so
``["POST", "Patch", "DELET"]`` loaded and a PATCH or DELETE outside the project
root was allowed. ``conditional_successor_required.trigger_condition`` was a
bare object: an unknown ``op``, a misspelt key or a missing ``value`` loaded and
``_evaluate_condition`` then answered False on every step, so the trigger never
fired.

The structure of ``trigger_condition`` is declared with ``properties`` in its
``params_schema``, and :meth:`PolicyRule.check_params` checks the keys of any
object param that declares ``properties`` exactly as it checks a rule's own
params. That general mechanism is tested on its own here, with a throwaway
rule, as well as through ``trigger_condition``.

Google Python Style Guide: https://google.github.io/styleguide/pyguide.html
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from kyvvu_engine import PolicyEngine
from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.io.exceptions import KyvvuBlockedError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.manifests import load_manifest_policies
from kyvvu_engine.rules import RuleContext
from kyvvu_engine.rules._registry import PolicyRule
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext, Verb
from tests._lifecycle import start_task

_REPO = Path(__file__).resolve().parents[2]
_SUCCESSOR = "conditional_successor_required"


def _policy(rule_type: str, params: Any, name: str = "p") -> dict[str, Any]:
    return {
        "name": name,
        "enforcement_point": "step_execution",
        "rule_type": rule_type,
        "params": params,
        "severity": "critical",
        "enabled": True,
    }


def _load_error(policy: dict[str, Any]) -> str:
    """Load *policy* into a fresh engine, which must refuse it; return the message."""
    with pytest.raises(PolicyLoadError) as caught:
        PolicyEngine().load_policies([policy])
    return str(caught.value)


def _successor(condition: Any) -> dict[str, Any]:
    return _policy(_SUCCESSOR, {
        "trigger_kinds": ["step.resource"],
        "trigger_condition": condition,
        "required_kind": "step.gate",
    }, name="gate after external read")


_VALID_CONDITION = {"field": "properties.target.trust", "op": "equals", "value": "external"}


# ---------------------------------------------------------------------------
# Fix 1: verb lists
# ---------------------------------------------------------------------------


class TestTargetVerbs:
    def test_a_bad_entry_is_refused_naming_it_and_the_valid_verbs(self) -> None:
        message = _load_error(_policy("path_within_root", {
            "target_verbs": ["POST", "Patch", "DELET"],
        }, name="writes stay in the root"))
        assert "'writes stay in the root'" in message
        assert "param 'target_verbs' names unknown verb 'Patch'" in message
        assert "unknown verb 'DELET'" in message
        assert "Valid verbs: DELETE, GET, PATCH, POST" in message
        assert "unknown verb 'POST'" not in message

    def test_valid_entries_load(self) -> None:
        PolicyEngine().load_policies([_policy("path_within_root", {
            "target_verbs": ["POST", "PATCH", "DELETE"],
        })])

    def test_a_single_string_verb_key_still_works(self) -> None:
        PolicyEngine().load_policies([_policy("path_within_root", {"target_verb": "POST"})])
        assert "unknown verb 'post'" in _load_error(
            _policy("path_within_root", {"target_verb": "post"})
        )

    def test_check_params_reports_it_too(self) -> None:
        """The manifest validator and the API's policy store use this path."""
        problems = PolicyRule.check_params("path_within_root", {"target_verbs": ["PUT"]})
        assert any("unknown verb 'PUT'" in p for p in problems), problems


def _shipped_manifests() -> Iterator[Path]:
    yield from sorted((_REPO / "kyvvu-engine/tests/fixtures/manifests").glob("*.yaml"))
    yield from sorted((_REPO / "kyvvu-engine/tests/fixtures/manifests").rglob("*.yaml"))


@pytest.mark.parametrize(
    "manifest", list(_shipped_manifests()), ids=lambda p: str(p.relative_to(_REPO)),
)
def test_every_shipped_manifest_still_loads(manifest: Path) -> None:
    """Every bundled baseline and library manifest loads under the new checks."""
    PolicyEngine().load_policies(load_manifest_policies([str(manifest)]))


def test_claude_code_safety_ships_target_verbs() -> None:
    """Guard the guard: the baseline above really exercises ``target_verbs``."""
    text = (_REPO / "kyvvu-engine/tests/fixtures/manifests/claude-code-safety.yaml").read_text()
    assert 'target_verbs: ["POST", "PATCH", "DELETE"]' in text


# ---------------------------------------------------------------------------
# Fix 2: trigger_condition
# ---------------------------------------------------------------------------


class TestTriggerConditionRefusals:
    def test_unknown_op(self) -> None:
        message = _load_error(_successor(_VALID_CONDITION | {"op": "=="}))
        assert "'gate after external read'" in message
        assert "param 'trigger_condition.op' must be one of" in message
        assert "'below', 'above', 'equals', 'contains'" in message
        assert "got '=='" in message

    def test_unknown_inner_key(self) -> None:
        condition = {"field": "properties.target.trust", "operator": "equals", "value": "x"}
        message = _load_error(_successor(condition))
        assert "unknown param 'trigger_condition.operator'" in message
        assert "Valid keys: field (required), op (required), value (required)." in message
        # ``op`` is missing as well, and both are reported.
        assert "missing required param 'trigger_condition.op'" in message

    @pytest.mark.parametrize("key", ["field", "op", "value"])
    def test_missing_key(self, key: str) -> None:
        condition = {k: v for k, v in _VALID_CONDITION.items() if k != key}
        assert f"missing required param 'trigger_condition.{key}'" in _load_error(
            _successor(condition)
        )

    def test_below_with_a_string_value(self) -> None:
        message = _load_error(_successor(
            {"field": "input.score", "op": "below", "value": "5"}
        ))
        assert (
            "param 'trigger_condition.value' must be a number when op is 'below', "
            "got str '5'"
        ) in message

    def test_above_with_a_bool_value(self) -> None:
        message = _load_error(_successor(
            {"field": "input.score", "op": "above", "value": True}
        ))
        assert "must be a number when op is 'above', got bool True" in message

    def test_trigger_condition_not_an_object(self) -> None:
        message = _load_error(_successor("properties.target.trust == external"))
        assert "param 'trigger_condition' must be object, got str" in message

    def test_field_not_a_string(self) -> None:
        message = _load_error(_successor(_VALID_CONDITION | {"field": 3}))
        assert "param 'trigger_condition.field' must be string, got int" in message

    def test_relative_field_is_reported_once(self) -> None:
        """The full-path check is not duplicated by the nested type check."""
        problems = PolicyRule.check_params(
            _SUCCESSOR, _successor(_VALID_CONDITION | {"field": "trust"})["params"],
            "step_execution",
        )
        assert problems == [
            f"rule {_SUCCESSOR!r}: field 'trust' is not a step field path; use 'input.trust'"
        ]


class TestTriggerConditionAccepted:
    @pytest.mark.parametrize("condition", [
        pytest.param(_VALID_CONDITION, id="equals-string"),
        pytest.param({"field": "properties.target.host", "op": "contains", "value": "evil"},
                     id="contains-string"),
        pytest.param({"field": "input.score", "op": "below", "value": 5}, id="below-int"),
        pytest.param({"field": "input.score", "op": "above", "value": 0.5}, id="above-float"),
        pytest.param({"field": "input.flag", "op": "equals", "value": None}, id="equals-null"),
    ])
    def test_valid_conditions_load(self, condition: dict[str, Any]) -> None:
        PolicyEngine().load_policies([_successor(condition)])


def _context() -> EvalContext:
    return EvalContext(agent_id="agent-1", task_id="task-1", environment="development")


def _step(kind: ActionKind, action_id: str, verb: Verb | None = None,
          properties: dict[str, Any] | None = None) -> Behavior:
    return Behavior(
        agent_id="agent-1", task_id="task-1", action_id=action_id, kind=kind,
        step_name=kind.value, verb=verb, properties=properties or {},
    )


def test_a_valid_condition_still_triggers() -> None:
    """External read, then a non-gate step: blocked by the successor policy."""
    runner = KyvvuRunner(settings=KyvvuSettings(
        policies=[_successor(_VALID_CONDITION)],
        log_location="none",
        incident_location="none",
        sweep_enabled=False,
    ))
    start_task(runner, "task-1", agent_id="agent-1")
    read = _step(ActionKind.step_resource, "read", Verb.GET,
                 {"target": {"trust": "external", "host": "example.org"}})
    assert runner.evaluate(read, _context()).action == Action.allow
    runner.record(read.model_copy(update={"output": {"status": "success"}}))

    with pytest.raises(KyvvuBlockedError) as caught:
        runner.evaluate(_step(ActionKind.step_exec, "exec"), _context())
    assert {p.name: p.violated for p in caught.value.result.policies} == {
        "gate after external read": True,
    }


# ---------------------------------------------------------------------------
# The general mechanism: nested ``properties`` get the top-level checks
# ---------------------------------------------------------------------------


@pytest.fixture
def nested_rule() -> Iterator[str]:
    """Register a throwaway rule with a two-level object param, then remove it."""
    name = "_test_nested_object_param"

    @PolicyRule.register(
        name=name,
        description="test only",
        params_schema={
            "outer": {
                "type": "object",
                "required": True,
                "properties": {
                    "mode": {"type": "string", "required": True, "enum": ["a", "b"]},
                    "limit": {"type": "integer", "required": False, "minimum": 1},
                    "inner": {
                        "type": "object",
                        "required": False,
                        "properties": {"flag": {"type": "boolean", "required": True}},
                    },
                },
            },
            "free": {"type": "object", "required": False},
        },
        enforcement_points=["step_execution"],
    )
    def _rule(data: Any, params: dict[str, Any], context: RuleContext) -> bool:
        return True

    yield name
    PolicyRule._registry.pop(name, None)


class TestNestedPropertiesValidation:
    def test_valid(self, nested_rule: str) -> None:
        assert PolicyRule.check_params(nested_rule, {
            "outer": {"mode": "a", "limit": 2, "inner": {"flag": True}},
            "free": {"anything": 1},
        }) == []

    def test_optional_nested_none_is_unset(self, nested_rule: str) -> None:
        assert PolicyRule.check_params(
            nested_rule, {"outer": {"mode": "a", "limit": None}}
        ) == []

    def test_each_check_applies_at_depth(self, nested_rule: str) -> None:
        problems = PolicyRule.check_params(nested_rule, {
            "outer": {"mode": "c", "limit": 0, "extra": 1, "inner": {"flagg": True}},
        })
        r = f"rule {nested_rule!r}: "
        assert problems == [
            r + "unknown param 'outer.extra'. Valid keys: mode (required), limit, inner.",
            r + "param 'outer.mode' must be one of 'a', 'b'; got 'c'.",
            r + "param 'outer.limit' must be at least 1.",
            r + "missing required param 'outer.inner.flag'. Valid keys: flag (required).",
            r + "unknown param 'outer.inner.flagg'. Did you mean 'flag'? Valid keys: flag (required).",
        ]

    def test_wrong_type_stops_descent(self, nested_rule: str) -> None:
        assert PolicyRule.check_params(nested_rule, {"outer": {"mode": "a", "inner": [1]}}) == [
            f"rule {nested_rule!r}: param 'outer.inner' must be object, got list."
        ]

    def test_object_without_properties_is_open(self, nested_rule: str) -> None:
        """An object param that declares no ``properties`` accepts any keys, as before."""
        assert PolicyRule.check_params(
            nested_rule, {"outer": {"mode": "b"}, "free": {"x": {"y": 1}}}
        ) == []
