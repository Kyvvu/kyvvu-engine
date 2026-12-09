"""Tests for PolicyEngine stateful behavior.

These tests cover the engine's history-management lifecycle:
record(), end_task(), get_history(), and how recorded history feeds
into subsequent evaluate() calls.

The input/output contract of evaluate() itself is covered thoroughly by
test_engine_contract.py; this file focuses on the stateful aspects that
are unique to the extracted, history-owning engine.
"""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.errors import TaskClosedError
from kyvvu_engine.schemas import (
    Action,
    ActionKind,
    Behavior,
    EvalContext,
    Verb,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


_NO_VERB_TYPES = {
    ActionKind.task_start, ActionKind.task_end, ActionKind.task_error, ActionKind.task_idle,
    ActionKind.step_exec, ActionKind.step_gate, ActionKind.step_unknown,
}
_DEFAULT_VERBS = {
    ActionKind.step_model: None,
    ActionKind.step_credential: Verb.GET,
    ActionKind.step_resource: Verb.GET,
    ActionKind.step_message: Verb.POST,
    ActionKind.step_self: Verb.GET,
}


def _b(
    step_type: ActionKind,
    verb: Verb | None = None,  # auto-computed when not provided
    *,
    task_id: str = "task-1",
    agent_id: str = "agent-1",
    properties: dict | None = None,
    output: dict | None = None,
) -> Behavior:
    """Return a minimal Behavior. Verb is auto-computed from step_type when not given."""
    if verb is None and step_type not in _NO_VERB_TYPES:
        verb = _DEFAULT_VERBS.get(step_type, Verb.GET)
    return Behavior(
        agent_id=agent_id,
        task_id=task_id,
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=step_type,
        verb=verb,
        step_name=step_type.value.replace(".", "_"),
        properties=properties or {},
        output=output,
    )


def _ctx(agent_id: str = "agent-1", *, risk_classification=None) -> EvalContext:
    return EvalContext(
        agent_id=agent_id,
        task_id="exec-1",
        environment="production",
        risk_classification=risk_classification,
    )


# ---------------------------------------------------------------------------
# record() — step number assignment and history growth
# ---------------------------------------------------------------------------


class TestRecord:
    """record() appends steps to history and assigns monotonic step numbers."""

    def test_record_assigns_step_number_one(self):
        engine = PolicyEngine()
        b = _b(ActionKind.step_model, None)
        recorded = engine.record(b)
        assert recorded.seq == 1

    def test_second_record_increments_step_number(self):
        engine = PolicyEngine()
        engine.record(_b(ActionKind.step_model, None))
        recorded = engine.record(_b(ActionKind.step_resource, Verb.GET))
        assert recorded.seq == 2

    def test_original_behavior_step_unchanged(self):
        """record() returns a new object; the input Behavior is not mutated."""
        engine = PolicyEngine()
        original = _b(ActionKind.step_model, None)
        assert original.seq is None
        engine.record(original)
        assert original.seq is None  # not mutated in place

    def test_step_numbers_are_per_task(self):
        """Steps in different tasks each start at 1."""
        engine = PolicyEngine()
        r1 = engine.record(_b(ActionKind.step_model, None, task_id="t1"))
        r2 = engine.record(_b(ActionKind.step_model, None, task_id="t2"))
        assert r1.seq == 1
        assert r2.seq == 1

    def test_record_stores_output(self):
        """output set on the behavior is preserved in history."""
        engine = PolicyEngine()
        b = _b(ActionKind.step_model, None, output={"tokens": 42})
        engine.record(b)
        history = engine.get_history("task-1")
        assert history[0].output == {"tokens": 42}


# ---------------------------------------------------------------------------
# get_history() — snapshot reads
# ---------------------------------------------------------------------------


class TestGetHistory:
    """get_history() returns ordered snapshots of completed steps."""

    def test_empty_history_for_unknown_task(self):
        engine = PolicyEngine()
        assert engine.get_history("never-seen") == []

    def test_history_grows_with_records(self):
        engine = PolicyEngine()
        engine.record(_b(ActionKind.step_model, None))
        engine.record(_b(ActionKind.step_resource, Verb.GET))
        history = engine.get_history("task-1")
        assert len(history) == 2
        assert history[0].kind == ActionKind.step_model
        assert history[1].kind == ActionKind.step_resource

    def test_history_is_a_snapshot(self):
        """Mutating the returned list does not affect the tracker's state."""
        engine = PolicyEngine()
        engine.record(_b(ActionKind.step_model, None))
        h1 = engine.get_history("task-1")
        h1.clear()
        h2 = engine.get_history("task-1")
        assert len(h2) == 1


# ---------------------------------------------------------------------------
# end_task() — eviction
# ---------------------------------------------------------------------------


class TestEndTask:
    """end_task() evicts history and resets step counters for a task."""

    def test_end_task_clears_history(self):
        engine = PolicyEngine()
        engine.record(_b(ActionKind.step_model, None))
        engine.end_task("task-1")
        assert engine.get_history("task-1") == []

    def test_end_task_unknown_id_is_noop(self):
        """end_task() on an unknown task ID must not raise."""
        PolicyEngine().end_task("ghost-task")

    def test_end_task_closes_the_task_id(self):
        """After end_task, the engine refuses the same task_id: seq never restarts."""
        engine = PolicyEngine()
        engine.record(_b(ActionKind.step_model, None))
        engine.record(_b(ActionKind.step_resource, Verb.GET))
        engine.end_task("task-1")
        with pytest.raises(TaskClosedError):
            engine.record(_b(ActionKind.step_gate))
        assert engine.get_history("task-1") == []

    def test_end_task_only_affects_named_task(self):
        """end_task('t1') leaves 't2' history intact."""
        engine = PolicyEngine()
        engine.record(_b(ActionKind.step_model, None, task_id="t1"))
        engine.record(_b(ActionKind.step_model, None, task_id="t2"))
        engine.end_task("t1")
        assert engine.get_history("t1") == []
        assert len(engine.get_history("t2")) == 1


# ---------------------------------------------------------------------------
# History feeds into evaluate()
# ---------------------------------------------------------------------------


class TestHistoryFeedsEvaluate:
    """Steps recorded via record() are visible to subsequent evaluate() calls."""

    def test_recorded_step_is_seen_by_predecessor_rule(self):
        """A step recorded as HUMAN_APPROVAL satisfies a predecessor rule."""
        engine = PolicyEngine()
        engine.load_policies([{
            "id": 1,
            "name": "require gate before resource write",
            "enforcement_point": "step_execution",
            "rule_type": "step_directly_preceded_by",
            "params": {
                "required_kind": ActionKind.step_gate.value,
                "target_kinds": [ActionKind.step_resource.value],
                "target_verb": Verb.POST.value,
            },
            "severity": "critical",
            "enabled": True,
        }])
        # Record a gate step that passed: only a passed gate counts
        engine.record(_b(
            ActionKind.step_gate, task_id="t1", agent_id="agent-1",
            output={"decision": "pass"},
        ))
        # Evaluate a resource POST — gate is in history → allow
        result = engine.evaluate(
            _b(ActionKind.step_resource, Verb.POST, task_id="t1", agent_id="agent-1"),
            _ctx(),
        )
        assert result.action == Action.allow

    def test_missing_predecessor_blocks(self):
        """Without a prior gate step in history, resource write is blocked."""
        engine = PolicyEngine()
        engine.load_policies([{
            "id": 1,
            "name": "require gate before resource write",
            "enforcement_point": "step_execution",
            "rule_type": "step_directly_preceded_by",
            "params": {
                "required_kind": ActionKind.step_gate.value,
                "target_kinds": [ActionKind.step_resource.value],
                "target_verb": Verb.POST.value,
            },
            "severity": "critical",
            "enabled": True,
        }])
        # No recorded steps — evaluate resource POST with no history
        result = engine.evaluate(
            _b(ActionKind.step_resource, Verb.POST, task_id="t1", agent_id="agent-1"),
            _ctx(),
        )
        assert result.action == Action.block

    def test_end_task_clears_history_visible_to_evaluate(self):
        """After end_task, a fresh evaluate sees no prior history."""
        engine = PolicyEngine()
        engine.load_policies([{
            "id": 1,
            "name": "gate required",
            "enforcement_point": "step_execution",
            "rule_type": "step_directly_preceded_by",
            "params": {
                "required_kind": ActionKind.step_gate.value,
                "target_kinds": [ActionKind.step_resource.value],
                "target_verb": Verb.POST.value,
            },
            "severity": "critical",
            "enabled": True,
        }])
        engine.record(_b(ActionKind.step_gate, task_id="t1", agent_id="agent-1"))
        engine.end_task("t1")
        # New task — no history → blocked
        result = engine.evaluate(
            _b(ActionKind.step_resource, Verb.POST, task_id="t1", agent_id="agent-1"),
            _ctx(),
        )
        assert result.action == Action.block


# ---------------------------------------------------------------------------
# validate_rule_params
# ---------------------------------------------------------------------------


class TestValidateRuleParams:
    """validate_rule_params returns (True, None) or (False, message)."""

    def test_known_rule_is_valid(self):
        valid, err = PolicyEngine.validate_rule_params("field_not_empty", {"field": "x"})
        assert valid is True
        assert err is None

    def test_unknown_rule_returns_false(self):
        valid, err = PolicyEngine.validate_rule_params("no_such_rule", {})
        assert valid is False
        assert isinstance(err, str)
        assert len(err) > 0


# ---------------------------------------------------------------------------
# Phase C — Performance: data dict identity (C.3)
# ---------------------------------------------------------------------------


class TestDataDictIdentity:
    """C.3: The flat data dict is built once per evaluate() and the same
    object reference is passed to every rule function call."""

    def test_data_dict_is_same_object_across_rules(self):
        """All rule calls within a single evaluate() receive the same data dict."""
        seen_ids: list[int] = []
        # Patch PolicyRule.get_rule_function to return a spy that records data id.
        from kyvvu_engine.rules._registry import PolicyRule
        original_fn = PolicyRule.get_rule_function

        def spy_factory(rule_type):
            real_fn = original_fn(rule_type)
            def spy(data, params, ctx):
                seen_ids.append(id(data))
                return real_fn(data, params, ctx)
            return spy

        engine = PolicyEngine()
        engine.load_policies([
            {
                "id": 1, "name": "p1", "enforcement_point": "step_execution",
                "rule_type": "field_not_empty",
                "params": {"field": "step_name"},
                "severity": "low", "enabled": True,
            },
            {
                "id": 2, "name": "p2", "enforcement_point": "step_execution",
                "rule_type": "field_in_list",
                "params": {"field": "kind", "values": ["step.model"]},
                "severity": "low", "enabled": True,
            },
            {
                "id": 3, "name": "p3", "enforcement_point": "step_execution",
                "rule_type": "field_matches_regex",
                "params": {"field": "step_name", "pattern": ".*"},
                "severity": "low", "enabled": True,
            },
        ])

        with patch.object(PolicyRule, "get_rule_function", side_effect=spy_factory):
            engine.evaluate(
                _b(ActionKind.step_model, None),
                _ctx(),
            )

        assert len(seen_ids) == 3
        assert seen_ids[0] == seen_ids[1] == seen_ids[2], (
            "All rule calls must receive the same data dict object"
        )


# ---------------------------------------------------------------------------
# Phase C — Performance: compiled regex patterns (C.2)
# ---------------------------------------------------------------------------


class TestCompiledPatterns:
    """C.2: Regex patterns are compiled at load time and used during evaluate."""

    def test_compiled_regex_used_in_field_matches_regex(self):
        """field_matches_regex uses pre-compiled pattern from PolicyStore."""
        engine = PolicyEngine()
        engine.load_policies([{
            "id": 10, "name": "regex-test", "enforcement_point": "step_execution",
            "rule_type": "field_matches_regex",
            "params": {"field": "step_name", "pattern": r"call_.*"},
            "severity": "low", "enabled": True,
        }])
        # Verify the pattern was compiled in the store
        compiled = engine._store.get_compiled(10)
        assert compiled is not None
        assert "pattern" in compiled

        # Evaluate — should use compiled pattern
        result = engine.evaluate(
            _b(ActionKind.step_model, None, properties={}),
            _ctx(),
        )
        # step_name is "step_model" which does NOT match "call_.*"
        assert result.policies[0].violated is True

    def test_no_compiled_patterns_for_non_regex_rules(self):
        """Rules without regex params don't populate compiled store."""
        engine = PolicyEngine()
        engine.load_policies([{
            "id": 30, "name": "no-regex", "enforcement_point": "step_execution",
            "rule_type": "field_not_empty",
            "params": {"field": "step_name"},
            "severity": "low", "enabled": True,
        }])
        assert engine._store.get_compiled(30) is None


# ---------------------------------------------------------------------------
# Phase C — Performance: PolicyStore enforcement-point index (C.1)
# ---------------------------------------------------------------------------


class TestPolicyStoreIndex:
    """C.1: PolicyStore enforcement-point indices avoid full linear scans."""

    def test_enforcement_point_index_filters_correctly(self):
        engine = PolicyEngine()
        engine.load_policies([
            {
                "id": 1, "name": "step-pol", "enforcement_point": "step_execution",
                "rule_type": "field_not_empty", "params": {"field": "step_name"},
                "severity": "low", "enabled": True,
            },
            {
                "id": 2, "name": "reg-pol", "enforcement_point": "agent_registration",
                "rule_type": "field_not_empty", "params": {"field": "purpose"},
                "severity": "low", "enabled": True,
            },
        ])
        step_pols = engine._store.get_applicable("step_execution", None, None)
        reg_pols = engine._store.get_applicable("agent_registration", None, None)
        assert len(step_pols) == 1
        assert step_pols[0].name == "step-pol"
        assert len(reg_pols) == 1
        assert reg_pols[0].name == "reg-pol"

    def test_classification_index_narrows_results(self):
        engine = PolicyEngine()
        engine.load_policies([
            {
                "id": 1, "name": "high-only", "enforcement_point": "step_execution",
                "rule_type": "field_not_empty", "params": {"field": "step_name"},
                "severity": "low", "enabled": True, "risk_classification": "high",
            },
            {
                "id": 2, "name": "global", "enforcement_point": "step_execution",
                "rule_type": "field_not_empty", "params": {"field": "step_name"},
                "severity": "low", "enabled": True, "risk_classification": None,
            },
        ])
        # Asking for "high" gets both the high-specific and the global policy
        high_pols = engine._store.get_applicable("step_execution", None, "high")
        assert len(high_pols) == 2

        # Asking for "limited" gets only the global policy
        limited_pols = engine._store.get_applicable("step_execution", None, "limited")
        assert len(limited_pols) == 1
        assert limited_pols[0].name == "global"


class TestPolicyCount:
    """the adapter contract P3: policy_count() uses the public PolicyStore.__len__."""

    def test_policy_count_matches_len(self):
        engine = PolicyEngine()
        assert engine.policy_count() == 0
        assert len(engine._store) == 0

        engine.load_policies([
            {"id": 1, "name": "a", "enforcement_point": "step_execution",
             "rule_type": "field_not_empty", "params": {"field": "step_name"},
             "severity": "low", "enabled": True},
            {"id": 2, "name": "b", "enforcement_point": "step_execution",
             "rule_type": "field_not_empty", "params": {"field": "kind"},
             "severity": "low", "enabled": False},
        ])
        # __len__ counts all loaded policies (enabled or not).
        assert len(engine._store) == 2
        assert engine.policy_count() == 2
