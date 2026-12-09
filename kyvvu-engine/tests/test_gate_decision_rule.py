"""Gate policies load AAG parameters and require a completed gate decision."""

from __future__ import annotations

from typing import Any

import pytest

from kyvvu_engine import PolicyEngine, PolicyLoadError, PolicyRule
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext


def _policy(params: dict[str, Any], name: str = "approval required") -> dict[str, Any]:
    return {
        "id": 1,
        "name": name,
        "enforcement_point": "step_execution",
        "rule_type": "step_requires_gate",
        "params": {"target_kinds": ["step.exec"], **params},
        "severity": "critical",
        "enabled": True,
    }


def _gate(kind: str | None, output: dict[str, Any] | None) -> Behavior:
    return Behavior(
        agent_id="agent", task_id="task", kind=ActionKind.step_gate,
        step_name="review", properties={"kind": kind} if kind else {}, output=output,
    )


def _decision(engine: PolicyEngine) -> Action:
    target = Behavior(
        agent_id="agent", task_id="task", kind=ActionKind.step_exec,
        step_name="execute",
    )
    return engine.evaluate(target, EvalContext(agent_id="agent", task_id="task")).action


def test_gate_kind_and_decision_parameters_load_with_the_new_names() -> None:
    for params in (
        {"gate_kind": "human"},
        {"gate_kind": "guardrail"},
        {"gate_kind": "human", "gate_decision": "deny"},
    ):
        full_params = _policy(params)["params"]
        assert PolicyRule.check_params("step_requires_gate", full_params) == []
        PolicyEngine().load_policies([_policy(params)])


@pytest.mark.parametrize("invalid_kind", ["approval", "pii", "robot", ""])
def test_gate_kind_accepts_only_human_or_guardrail(invalid_kind: str) -> None:
    with pytest.raises(PolicyLoadError) as caught:
        PolicyEngine().load_policies([_policy({"gate_kind": invalid_kind})])
    message = str(caught.value)
    assert "approval required" in message
    assert "gate_kind" in message
    assert "human" in message
    assert "guardrail" in message


def test_gate_kind_refuses_a_non_string_value() -> None:
    with pytest.raises(PolicyLoadError) as caught:
        PolicyEngine().load_policies([_policy({"gate_kind": 1})])
    assert "gate_kind" in str(caught.value)


@pytest.mark.parametrize(
    ("old_param", "new_param", "value"),
    [
        ("gate_check_type", "gate_kind", "human_approval"),
        ("gate_result", "gate_decision", "pass"),
    ],
)
def test_old_gate_parameters_are_refused_with_their_replacements(
    old_param: str, new_param: str, value: str,
) -> None:
    with pytest.raises(PolicyLoadError) as caught:
        PolicyEngine().load_policies([_policy({old_param: value})])
    message = str(caught.value)
    assert f"unknown param '{old_param}'" in message
    assert f"renamed to '{new_param}'" in message


def test_nested_gate_parameters_are_checked_at_policy_load() -> None:
    nested = _policy({})
    nested["rule_type"] = "all_of"
    nested["params"] = {"conditions": [{
        "rule_type": "any_of", "params": {"conditions": [{
            "rule_type": "not", "params": {"condition": {
                "rule_type": "step_requires_gate",
                "params": {"target_kinds": ["step.exec"], "gate_check_type": "approval"},
            }},
        }]},
    }]}
    with pytest.raises(PolicyLoadError) as caught:
        PolicyEngine().load_policies([nested])
    message = str(caught.value)
    assert "gate_check_type" in message
    assert "gate_kind" in message


@pytest.mark.parametrize(
    ("kind", "output", "expected"),
    [
        pytest.param(None, None, Action.block, id="no-gate"),
        pytest.param(
            "human", {"decision": "pass", "status": "success"}, Action.allow,
            id="passed-human-gate",
        ),
        pytest.param(
            "guardrail", {"decision": "pass", "status": "success"}, Action.block,
            id="passed-wrong-kind",
        ),
        pytest.param(
            "human", {"decision": "deny", "status": "failed"}, Action.block,
            id="denied-human-gate",
        ),
        pytest.param("human", None, Action.block, id="intended-human-gate"),
        pytest.param("human", {"status": "success"}, Action.block, id="missing-decision"),
        pytest.param(
            "human", {"decision": "pass", "status": "blocked"}, Action.block,
            id="blocked-gate",
        ),
        pytest.param(
            "human", {"decision": "pass", "status": "failed"}, Action.block,
            id="failed-gate",
        ),
    ],
)
def test_human_gate_requirement_needs_a_completed_pass(
    kind: str | None, output: dict[str, Any] | None, expected: Action,
) -> None:
    engine = PolicyEngine()
    engine.load_policies([_policy({"gate_kind": "human"})])
    if kind is not None:
        engine.record(_gate(kind, output))
    assert _decision(engine) == expected


@pytest.mark.parametrize(
    "properties",
    [
        pytest.param({}, id="missing-kind"),
        pytest.param(
            {"guard": {"check_type": "human_approval", "result": "pass"}},
            id="legacy-guard-only",
        ),
    ],
)
def test_human_gate_requirement_ignores_gates_without_a_human_kind(
    properties: dict[str, Any],
) -> None:
    engine = PolicyEngine()
    engine.load_policies([_policy({"gate_kind": "human"})])
    engine.record(Behavior(
        agent_id="agent", task_id="task", kind=ActionKind.step_gate,
        step_name="review", properties=properties,
        output={"decision": "pass", "status": "success"},
    ))
    assert _decision(engine) == Action.block


def test_gate_requirement_without_kind_still_needs_a_pass_decision() -> None:
    engine = PolicyEngine()
    engine.load_policies([_policy({})])
    engine.record(_gate("guardrail", {"decision": "deny", "status": "failed"}))
    assert _decision(engine) == Action.block
    engine.record(_gate("human", {"decision": "pass", "status": "success"}))
    assert _decision(engine) == Action.allow
