"""Tests for PolicyEngine.explain() — Phase D.2."""
from __future__ import annotations

from datetime import datetime, timezone

from kyvvu_engine import PolicyEngine
from kyvvu_engine.schemas import ActionKind, Behavior, EvalContext


def _b(kind=ActionKind.step_model, verb=None, **kwargs):
    defaults = dict(
        agent_id="agent-1", task_id="task-1",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=kind, verb=verb,
        step_name="call_llm", properties={},
    )
    defaults.update(kwargs)
    return Behavior(**defaults)


def _ctx():
    return EvalContext(agent_id="agent-1", task_id="task-1", environment="production")


def _pol(rule_type, params, **extra):
    base = {
        "id": extra.pop("id", 1), "name": extra.pop("name", f"test-{rule_type}"),
        "enforcement_point": "step_execution", "rule_type": rule_type, "params": params,
        "severity": extra.pop("severity", "critical"), "enabled": True,
    }
    base.update(extra)
    return base


class TestExplainAllPass:
    def test_all_pass_output(self):
        engine = PolicyEngine()
        engine.load_policies([
            _pol("field_not_empty", {"field": "step_name"}, id=1, name="name-present", severity="low"),
        ])
        output = engine.explain(_b(), _ctx())
        assert "1 policies" in output
        assert "\u2713 name-present" in output
        assert "(low)" in output
        assert "passed" in output
        assert "action=allow" in output

    def test_zero_policies(self):
        engine = PolicyEngine()
        engine.load_policies([])
        output = engine.explain(_b(), _ctx())
        assert "0 policies" in output
        assert "action=allow" in output


class TestExplainSingleViolation:
    def test_single_failure(self):
        engine = PolicyEngine()
        engine.load_policies([
            _pol("field_in_list", {"field": "kind", "values": ["step.unknown"]},
                 id=1, name="must-be-unknown", severity="critical"),
        ])
        output = engine.explain(_b(), _ctx())
        assert "\u2717 must-be-unknown" in output
        assert "(critical)" in output
        assert "FAILED" in output
        assert "action=block" in output

    def test_mixed_pass_and_fail(self):
        engine = PolicyEngine()
        engine.load_policies([
            _pol("field_not_empty", {"field": "step_name"}, id=1, name="has-name", severity="low"),
            _pol("field_in_list", {"field": "kind", "values": ["step.unknown"]},
                 id=2, name="bad-type", severity="critical"),
        ])
        output = engine.explain(_b(), _ctx())
        assert "\u2713 has-name" in output
        assert "\u2717 bad-type" in output


class TestExplainCompoundRule:
    def test_all_of_failure_shows_sub_results(self):
        """all_of with a failing sub-condition should show nested sub-results."""
        engine = PolicyEngine()
        engine.load_policies([
            _pol("all_of", {
                "conditions": [
                    {"rule_type": "field_not_empty", "params": {"field": "step_name"}},
                    {"rule_type": "field_in_list", "params": {
                        "field": "kind", "values": ["step.unknown"],
                    }},
                ],
            }, id=1, name="compound-gate", severity="critical"),
        ])
        output = engine.explain(_b(), _ctx())
        assert "\u2717 compound-gate" in output
        assert "FAILED" in output
        # Sub-results should be nested
        assert "field_not_empty(step_name)" in output
        assert "field_in_list(kind)" in output

    def test_nested_not_failure_shows_reason(self):
        """not(field_not_empty) failing should show the inner reason."""
        engine = PolicyEngine()
        engine.load_policies([
            _pol("all_of", {
                "conditions": [
                    {"rule_type": "not", "params": {"condition": {
                        "rule_type": "field_not_empty", "params": {"field": "step_name"},
                    }}},
                ],
            }, id=1, name="negate-check", severity="critical"),
        ])
        output = engine.explain(_b(), _ctx())
        assert "\u2717 negate-check" in output
        # The not() sub-result should appear
        assert "not(field_not_empty(step_name))" in output

    def test_explain_includes_step_info(self):
        """Output includes kind, verb, step_name, task_id."""
        engine = PolicyEngine()
        engine.load_policies([])
        output = engine.explain(_b(), _ctx())
        assert "step.model/—" in output
        assert '"call_llm"' in output
        assert "task=task-1" in output
