"""Tests for compound / logical rules: all_of, any_of, not."""
from __future__ import annotations

from datetime import datetime, timezone

from kyvvu_engine import PolicyEngine
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext


def _b(step_type=ActionKind.step_model, verb=None, **kwargs):
    defaults = dict(
        agent_id="agent-1", task_id="task-1",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=step_type, verb=verb,
        step_name="test_step", properties={},
    )
    defaults.update(kwargs)
    return Behavior(**defaults)


def _ctx():
    return EvalContext(agent_id="agent-1", task_id="task-1", environment="production")


def _pol(rule_type, params, **extra):
    base = {
        "id": 1, "name": f"test-{rule_type}", "enforcement_point": "step_execution",
        "rule_type": rule_type, "params": params,
        "severity": "critical", "enabled": True,
    }
    base.update(extra)
    return base


# ---------------------------------------------------------------------------
# all_of
# ---------------------------------------------------------------------------

class TestAllOf:
    def test_all_pass(self):
        engine = PolicyEngine()
        engine.load_policies([_pol("all_of", {
            "conditions": [
                {"rule_type": "field_not_empty", "params": {"field": "step_name"}},
                {"rule_type": "field_not_empty", "params": {"field": "kind"}},
            ],
        })])
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.allow

    def test_one_fails(self):
        engine = PolicyEngine()
        engine.load_policies([_pol("all_of", {
            "conditions": [
                {"rule_type": "field_not_empty", "params": {"field": "step_name"}},
                {"rule_type": "field_in_list", "params": {"field": "kind", "values": ["step.unknown"]}},
            ],
        })])
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.block

    def test_empty_conditions_passes(self):
        engine = PolicyEngine()
        engine.load_policies([_pol("all_of", {"conditions": []})])
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# any_of
# ---------------------------------------------------------------------------

class TestAnyOf:
    def test_one_passes(self):
        engine = PolicyEngine()
        engine.load_policies([_pol("any_of", {
            "conditions": [
                {"rule_type": "field_in_list", "params": {"field": "kind", "values": ["step.unknown"]}},
                {"rule_type": "field_not_empty", "params": {"field": "step_name"}},
            ],
        })])
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.allow

    def test_all_fail(self):
        engine = PolicyEngine()
        engine.load_policies([_pol("any_of", {
            "conditions": [
                {"rule_type": "field_in_list", "params": {"field": "kind", "values": ["step.unknown"]}},
                {"rule_type": "field_in_list", "params": {"field": "kind", "values": ["step.gate"]}},
            ],
        })])
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.block

    def test_empty_conditions_fails(self):
        engine = PolicyEngine()
        engine.load_policies([_pol("any_of", {"conditions": []})])
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.block


# ---------------------------------------------------------------------------
# not
# ---------------------------------------------------------------------------

class TestNot:
    def test_negates_passing_rule(self):
        engine = PolicyEngine()
        engine.load_policies([_pol("not", {
            "condition": {"rule_type": "field_not_empty", "params": {"field": "step_name"}},
        })])
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.block

    def test_negates_failing_rule(self):
        engine = PolicyEngine()
        engine.load_policies([_pol("not", {
            "condition": {"rule_type": "field_in_list", "params": {"field": "kind", "values": ["step.unknown"]}},
        })])
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# Nested composition
# ---------------------------------------------------------------------------

class TestNestedComposition:
    def test_all_of_containing_any_of_and_not(self):
        """all_of(any_of(...), not(...)) with nested composition."""
        engine = PolicyEngine()
        engine.load_policies([_pol("all_of", {
            "conditions": [
                {
                    "rule_type": "any_of",
                    "params": {"conditions": [
                        {"rule_type": "field_in_list", "params": {"field": "kind", "values": ["step.model"]}},
                    ]},
                },
                {
                    "rule_type": "not",
                    "params": {"condition": {
                        "rule_type": "field_in_list",
                        "params": {"field": "kind", "values": ["step.unknown"]},
                    }},
                },
            ],
        })])
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.allow

    def test_nested_failure_propagates(self):
        """Inner not(field_not_empty) fails → all_of fails."""
        engine = PolicyEngine()
        engine.load_policies([_pol("all_of", {
            "conditions": [
                {"rule_type": "not", "params": {"condition": {
                    "rule_type": "field_not_empty", "params": {"field": "step_name"},
                }}},
            ],
        })])
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.block
