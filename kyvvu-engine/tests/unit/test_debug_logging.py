"""Tests for debug logging structure — Phase D.1."""
from __future__ import annotations

import logging
from datetime import datetime, timezone

import pytest

from kyvvu_engine import PolicyEngine, PolicyLoadError
from kyvvu_engine.schemas import ActionKind, Behavior, EvalContext


def _b(**kwargs):
    defaults = dict(
        agent_id="agent-1", task_id="task-1",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=ActionKind.step_model, verb=None,
        step_name="call_llm", properties={},
    )
    defaults.update(kwargs)
    return Behavior(**defaults)


def _ctx():
    return EvalContext(agent_id="agent-1", task_id="task-1", environment="production")


class TestLoadPoliciesLogging:
    """D.1: load_policies emits INFO summary on kyvvu_engine.engine
    and DEBUG per-policy on kyvvu_engine.engine.load."""

    def test_load_summary_at_debug(self, caplog):
        engine = PolicyEngine()
        with caplog.at_level(logging.DEBUG, logger="kyvvu_engine.engine"):
            engine.load_policies([{
                "id": 1, "name": "p1", "enforcement_point": "step_execution",
                "rule_type": "field_not_empty", "params": {"field": "step_name"},
                "severity": "low", "enabled": True,
            }])
        summary_msgs = [r for r in caplog.records if "load_policies" in r.message]
        assert len(summary_msgs) == 1
        assert "1/1" in summary_msgs[0].message

    def test_per_policy_debug(self, caplog):
        engine = PolicyEngine()
        with caplog.at_level(logging.DEBUG, logger="kyvvu_engine.engine.load"):
            engine.load_policies([
                {
                    "id": 1, "name": "alpha", "enforcement_point": "step_execution",
                    "rule_type": "field_not_empty", "params": {"field": "step_name"},
                    "severity": "low", "enabled": True,
                },
                {
                    "id": 2, "name": "beta", "enforcement_point": "step_execution",
                    "rule_type": "field_in_list",
                    "params": {"field": "kind", "values": ["step.model"]},
                    "severity": "high", "enabled": True,
                },
            ])
        load_msgs = [r for r in caplog.records if r.name == "kyvvu_engine.engine.load"]
        assert len(load_msgs) == 2
        assert "alpha" in load_msgs[0].message
        assert "field_not_empty" in load_msgs[0].message
        assert "beta" in load_msgs[1].message

    def test_a_refused_set_logs_no_per_policy_load_debug(self, caplog):
        engine = PolicyEngine()
        with caplog.at_level(logging.DEBUG, logger="kyvvu_engine.engine.load"), pytest.raises(
            PolicyLoadError
        ):
            engine.load_policies([
                {"id": 1, "name": "valid", "enforcement_point": "step_execution",
                 "rule_type": "field_not_empty", "params": {"field": "input.x"},
                 "severity": "low", "enabled": True},
                {"id": 2, "name": "invalid", "enforcement_point": "step_execution",
                 "rule_type": "no_such_rule", "params": {},
                 "severity": "low", "enabled": True},
            ])
        load_msgs = [r for r in caplog.records if r.name == "kyvvu_engine.engine.load"]
        assert load_msgs == []  # the set was refused before anything loaded


class TestEvaluateLogging:
    """D.1: evaluate emits DEBUG summary on kyvvu_engine.engine
    and per-policy DEBUG on kyvvu_engine.engine.eval."""

    def test_evaluate_summary(self, caplog):
        engine = PolicyEngine()
        engine.load_policies([{
            "id": 1, "name": "p1", "enforcement_point": "step_execution",
            "rule_type": "field_not_empty", "params": {"field": "step_name"},
            "severity": "low", "enabled": True,
        }])
        with caplog.at_level(logging.DEBUG, logger="kyvvu_engine.engine"):
            engine.evaluate(_b(), _ctx())
        summary_msgs = [r for r in caplog.records
                        if r.name == "kyvvu_engine.engine"
                        and "action=" in r.message]
        assert len(summary_msgs) >= 1
        assert "1 policies" in summary_msgs[-1].message

    def test_per_policy_eval_debug(self, caplog):
        engine = PolicyEngine()
        engine.load_policies([
            {"id": 1, "name": "passes", "enforcement_point": "step_execution",
             "rule_type": "field_not_empty", "params": {"field": "step_name"},
             "severity": "low", "enabled": True},
            {"id": 2, "name": "fails", "enforcement_point": "step_execution",
             "rule_type": "field_in_list",
             "params": {"field": "kind", "values": ["step.unknown"]},
             "severity": "critical", "enabled": True},
        ])
        with caplog.at_level(logging.DEBUG, logger="kyvvu_engine.engine.eval"):
            engine.evaluate(_b(), _ctx())
        eval_msgs = [r for r in caplog.records if r.name == "kyvvu_engine.engine.eval"]
        assert len(eval_msgs) == 2
        assert "pass" in eval_msgs[0].message
        assert "FAIL" in eval_msgs[1].message
