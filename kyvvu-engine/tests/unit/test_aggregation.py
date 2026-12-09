"""Tests for aggregation strategies — Phase E.1."""
from __future__ import annotations

from datetime import datetime, timezone

from kyvvu_engine import (
    PolicyEngine,
    aggregate_max,
    aggregate_mean,
    aggregate_weighted_sum,
)
from kyvvu_engine.schemas import (
    Action,
    ActionKind,
    Behavior,
    EvalContext,
    PolicyResult,
)


def _results():
    """Three violations with different severities."""
    return [
        PolicyResult(policy_id=1, name="low-rule", severity="low", violated=True),
        PolicyResult(policy_id=2, name="medium-rule", severity="medium", violated=True),
        PolicyResult(policy_id=3, name="pass-rule", severity="high", violated=False),
    ]


class TestAggregators:
    def test_max_takes_highest(self):
        result = aggregate_max(_results())
        assert result.risk_score == 0.5  # medium = 0.5, low = 0.25, max = 0.5
        assert result.action == Action.warn

    def test_mean_averages(self):
        result = aggregate_mean(_results())
        # (0.25 + 0.5) / 2 = 0.375
        assert abs(result.risk_score - 0.375) < 0.001
        assert result.action == Action.warn

    def test_weighted_sum_custom(self):
        result = aggregate_weighted_sum(_results(), weights={1: 0.1, 2: 0.2})
        # 0.1 + 0.2 = 0.3
        assert abs(result.risk_score - 0.3) < 0.001
        assert result.action == Action.warn

    def test_all_three_differ(self):
        """The three aggregators produce different scores on the same input."""
        r = _results()
        max_r = aggregate_max(r)
        mean_r = aggregate_mean(r)
        weighted_r = aggregate_weighted_sum(r, weights={1: 0.1, 2: 0.2})
        scores = {max_r.risk_score, mean_r.risk_score, weighted_r.risk_score}
        assert len(scores) == 3


class TestCustomAggregatorOnEngine:
    def test_engine_uses_custom_aggregator(self):
        """PolicyEngine(aggregator=...) uses the custom function."""
        engine = PolicyEngine(aggregator=aggregate_mean)
        engine.load_policies([
            {"id": 1, "name": "p1", "enforcement_point": "step_execution",
             "rule_type": "field_in_list",
             "params": {"field": "kind", "values": ["step.unknown"]},
             "severity": "low", "enabled": True},
            {"id": 2, "name": "p2", "enforcement_point": "step_execution",
             "rule_type": "field_in_list",
             "params": {"field": "kind", "values": ["step.unknown"]},
             "severity": "medium", "enabled": True},
        ])
        b = Behavior(
            agent_id="a", task_id="t", timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
            kind=ActionKind.step_model, verb=None,
            step_name="x",
        )
        result = engine.evaluate(b, EvalContext(agent_id="a", task_id="t", environment="prod"))
        # Both violate, mean of (0.25, 0.5) = 0.375
        assert abs(result.risk_score - 0.375) < 0.001

    def test_default_aggregator_is_max(self):
        """PolicyEngine() defaults to aggregate_max."""
        engine = PolicyEngine()
        engine.load_policies([
            {"id": 1, "name": "p1", "enforcement_point": "step_execution",
             "rule_type": "field_in_list",
             "params": {"field": "kind", "values": ["step.unknown"]},
             "severity": "low", "enabled": True},
            {"id": 2, "name": "p2", "enforcement_point": "step_execution",
             "rule_type": "field_in_list",
             "params": {"field": "kind", "values": ["step.unknown"]},
             "severity": "medium", "enabled": True},
        ])
        b = Behavior(
            agent_id="a", task_id="t", timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
            kind=ActionKind.step_model, verb=None,
            step_name="x",
        )
        result = engine.evaluate(b, EvalContext(agent_id="a", task_id="t", environment="prod"))
        # max of (0.25, 0.5) = 0.5
        assert result.risk_score == 0.5
