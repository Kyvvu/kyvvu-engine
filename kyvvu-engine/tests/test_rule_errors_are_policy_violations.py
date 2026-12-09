"""A broken rule contributes its policy's severity without stopping evaluation."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import patch

from kyvvu_engine import PolicyEngine, PolicyRule
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext


def _policy(*, name: str, rule_type: str, severity: str, field: str) -> dict:
    return {
        "id": {"broken": 1, "passing": 2, "denying": 3}[name],
        "name": name,
        "enforcement_point": "step_execution",
        "rule_type": rule_type,
        "params": {"field": field},
        "severity": severity,
        "enabled": True,
    }


def _evaluate(*policies: dict):
    engine = PolicyEngine()
    engine.load_policies(list(policies))
    behavior = Behavior(
        agent_id="agent-1",
        task_id="task-1",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=ActionKind.step_model,
        verb=None,
        step_name="a model call",
    )
    context = EvalContext(
        agent_id="agent-1", task_id="task-1", environment="development"
    )

    def raise_from_rule(*_args, **_kwargs):
        raise RuntimeError("deliberate rule failure")

    with patch.dict(
        PolicyRule._registry["field_matches_regex"], {"function": raise_from_rule}
    ):
        return engine.evaluate(behavior, context)


def _broken(severity: str) -> dict:
    return {
        "id": 1,
        "name": "broken",
        "enforcement_point": "step_execution",
        "rule_type": "field_matches_regex",
        "params": {"field": "step_name", "pattern": ".*"},
        "severity": severity,
        "enabled": True,
    }


def _assert_broken_policy_has_error(result, severity: str) -> None:
    broken = next(policy for policy in result.policies if policy.name == "broken")
    assert broken.violated is True
    assert broken.severity == severity
    assert broken.violation_details is not None
    assert "error" in broken.violation_details
    assert "deliberate rule failure" in str(broken.violation_details["error"])


class TestRuleErrorsBecomePolicyViolations:
    def test_critical_rule_error_blocks_and_preserves_a_passing_policy(self) -> None:
        result = _evaluate(
            _broken("critical"),
            _policy(
                name="passing", rule_type="field_not_empty",
                severity="low", field="step_name",
            ),
        )

        assert result.action == Action.block
        assert result.risk_score == 1.0
        assert [policy.name for policy in result.policies] == ["broken", "passing"]
        _assert_broken_policy_has_error(result, "critical")
        assert result.policies[1].violated is False
        assert result.policies[1].violation_details is None

    def test_low_rule_error_does_not_stop_a_later_critical_denial(self) -> None:
        result = _evaluate(
            _broken("low"),
            _policy(
                name="denying", rule_type="field_not_empty",
                severity="critical", field="input.missing_field",
            ),
        )

        assert result.action == Action.block
        assert result.risk_score == 1.0
        assert [policy.name for policy in result.policies] == ["broken", "denying"]
        _assert_broken_policy_has_error(result, "low")
        assert result.policies[1].violated is True
        assert result.policies[1].severity == "critical"

    def test_low_rule_error_alone_warns_with_its_error_detail(self) -> None:
        result = _evaluate(_broken("low"))

        assert result.action == Action.warn
        assert result.risk_score == 0.25
        assert len(result.policies) == 1
        _assert_broken_policy_has_error(result, "low")
