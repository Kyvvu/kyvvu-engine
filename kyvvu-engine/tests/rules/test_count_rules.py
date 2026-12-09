"""Scenario tests for count/rate rules.

Covers: execution_max_steps, max_consecutive_same_type, usage_budget.

Each rule has:
- violation case: triggers the rule → action == block
- clean case: does not trigger the rule → action == allow
- boundary case: exactly at the limit → documented edge behavior

Google Python Style Guide: https://google.github.io/styleguide/pyguide.html
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from kyvvu_engine.engine import PolicyEngine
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


def _policy(rule_type: str, params: dict, **kw) -> dict:
    """Build a minimal policy dict for engine.load_policies()."""
    base = {
        "id": 1,
        "name": f"test-{rule_type}",
        "enforcement_point": "step_execution",
        "rule_type": rule_type,
        "params": params,
        "severity": "critical",
        "enabled": True,
        "agent_id": None,
        "risk_classification": None,
    }
    base.update(kw)
    return base


_NO_VERB = {
    ActionKind.task_start, ActionKind.task_end, ActionKind.task_error, ActionKind.task_idle,
    ActionKind.step_exec, ActionKind.step_gate, ActionKind.step_unknown,
}
_DEFAULT_VERB = {
    ActionKind.step_model: None,
    ActionKind.step_credential: Verb.GET,
    ActionKind.step_resource: Verb.GET,
    ActionKind.step_message: Verb.POST,
    ActionKind.step_self: Verb.GET,
}


def _b(
    step_type: ActionKind,
    verb: Verb | None = None,
    *,
    task_id: str = "t1",
    agent_id: str = "a1",
    step_name: str | None = None,
    properties: dict | None = None,
    input: dict | None = None,
) -> Behavior:
    """Build a Behavior with auto-derived verb.

    ``step_name`` defaults to the step_type value with dots replaced by
    underscores; pass it explicitly to test name-scoped rules.
    """
    if verb is None and step_type not in _NO_VERB:
        verb = _DEFAULT_VERB.get(step_type, Verb.GET)
    return Behavior(
        agent_id=agent_id,
        task_id=task_id,
        timestamp=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        kind=step_type,
        verb=verb,
        step_name=step_name or step_type.value.replace(".", "_"),
        properties=properties or {},
        input=input,
    )


def _ctx(
    agent_id: str = "a1",
    risk_classification: str = "minimal",
) -> EvalContext:
    """Build a minimal EvalContext."""
    return EvalContext(
        agent_id=agent_id,
        task_id="t1",
        environment="development",
        risk_classification=risk_classification,
    )


def _fresh_engine(policies: list[dict]) -> PolicyEngine:
    """Return a PolicyEngine loaded with the given policies."""
    engine = PolicyEngine()
    engine.load_policies(policies)
    return engine


# ---------------------------------------------------------------------------
# execution_max_steps
# ---------------------------------------------------------------------------


class TestExecutionMaxSteps:
    """Scenario tests for execution_max_steps.

    Boundary: 2 prior step.model + 1 current = 3 = max_steps(3) → allow;
    3 prior + 1 current = 4 > max_steps(3) → violation.
    """

    def test_violation_exceeds_max(self):
        """execution_max_steps: 4th step.model when max=3 → violation."""
        engine = _fresh_engine([
            _policy("execution_max_steps", {"kind": "step.model", "max_steps": 3}),
        ])
        for _ in range(3):
            engine.record(_b(ActionKind.step_model, task_id="t1"))
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block
        assert any(pr.violated for pr in result.policies)

    def test_clean_within_max(self):
        """execution_max_steps: 3rd step.model when max=3 → at limit → allow."""
        engine = _fresh_engine([
            _policy("execution_max_steps", {"kind": "step.model", "max_steps": 3}),
        ])
        for _ in range(2):
            engine.record(_b(ActionKind.step_model, task_id="t1"))
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_boundary_exactly_at_limit(self):
        """execution_max_steps: exactly max_steps steps recorded → current is (max+1) → violation."""
        max_steps = 5
        engine = _fresh_engine([
            _policy("execution_max_steps", {"kind": "step.model", "max_steps": max_steps}),
        ])
        for _ in range(max_steps):
            engine.record(_b(ActionKind.step_model, task_id="t1"))
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_clean_no_history(self):
        """execution_max_steps: first step → 1 <= max → allow."""
        engine = _fresh_engine([
            _policy("execution_max_steps", {"kind": "step.model", "max_steps": 3}),
        ])
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_clean_other_step_type_not_counted(self):
        """execution_max_steps: counting step.model; step.exec in history not counted."""
        engine = _fresh_engine([
            _policy("execution_max_steps", {"kind": "step.model", "max_steps": 2}),
        ])
        # Record many step.exec — should not count towards step.model limit
        for _ in range(10):
            engine.record(_b(ActionKind.step_exec, task_id="t1"))
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_violation_with_mixed_history(self):
        """execution_max_steps: 2 model in history + 1 model current = 3, max=2 → violation."""
        engine = _fresh_engine([
            _policy("execution_max_steps", {"kind": "step.model", "max_steps": 2}),
        ])
        for _ in range(2):
            engine.record(_b(ActionKind.step_model, task_id="t1"))
        engine.record(_b(ActionKind.step_exec, task_id="t1"))
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_verb_scoped_ignores_other_verbs(self):
        """verb-scoped limit must not count sibling verbs.

        A prior step.resource GET must NOT count toward a "max 1 POST" limit,
        so a first POST is allowed.
        """
        engine = _fresh_engine([
            _policy("execution_max_steps", {"kind": "step.resource", "verb": "POST", "max_steps": 1}),
        ])
        engine.record(_b(ActionKind.step_resource, Verb.GET, task_id="t1"))
        b = _b(ActionKind.step_resource, Verb.POST)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_verb_scoped_blocks_second_matching_verb(self):
        """verb-scoped limit blocks the second matching-verb step."""
        engine = _fresh_engine([
            _policy("execution_max_steps", {"kind": "step.resource", "verb": "POST", "max_steps": 1}),
        ])
        engine.record(_b(ActionKind.step_resource, Verb.POST, task_id="t1"))
        b = _b(ActionKind.step_resource, Verb.POST)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_step_name_scoped_blocks_second_call(self):
        """step_name-scoped limit blocks the second call of that specific tool."""
        engine = _fresh_engine([
            _policy("execution_max_steps", {"kind": "step.resource", "step_name": "send_email", "max_steps": 1}),
        ])
        engine.record(_b(ActionKind.step_resource, Verb.POST, step_name="send_email", task_id="t1"))
        b = _b(ActionKind.step_resource, Verb.POST, step_name="send_email")
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_step_name_scoped_ignores_other_names(self):
        """step_name-scoped limit must not count other same-typed tools."""
        engine = _fresh_engine([
            _policy("execution_max_steps", {"kind": "step.resource", "step_name": "send_email", "max_steps": 1}),
        ])
        # A different resource tool in history must not count toward send_email.
        engine.record(_b(ActionKind.step_resource, Verb.POST, step_name="get_invoice", task_id="t1"))
        b = _b(ActionKind.step_resource, Verb.POST, step_name="send_email")
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# max_consecutive_same_type
# ---------------------------------------------------------------------------


class TestMaxConsecutiveSameType:
    """Scenario tests for max_consecutive_same_type.

    Boundary: 2 consecutive + current = 3 = max_consecutive(3) → allow (boundary);
    3 consecutive + current = 4 > max_consecutive(3) → violation.
    """

    def test_violation_exceeds_consecutive_limit(self):
        """max_consecutive_same_type: 4th consecutive step.model when max=3 → violation."""
        engine = _fresh_engine([
            _policy("max_consecutive_same_type", {"kind": "step.model", "max_consecutive": 3}),
        ])
        for _ in range(3):
            engine.record(_b(ActionKind.step_model, task_id="t1"))
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_clean_at_consecutive_limit(self):
        """max_consecutive_same_type: 3rd consecutive step.model when max=3 → at limit → allow."""
        engine = _fresh_engine([
            _policy("max_consecutive_same_type", {"kind": "step.model", "max_consecutive": 3}),
        ])
        for _ in range(2):
            engine.record(_b(ActionKind.step_model, task_id="t1"))
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_clean_run_broken_by_other_type(self):
        """max_consecutive_same_type: run broken by step.gate resets counter → passes."""
        engine = _fresh_engine([
            _policy("max_consecutive_same_type", {"kind": "step.model", "max_consecutive": 3}),
        ])
        for _ in range(3):
            engine.record(_b(ActionKind.step_model, task_id="t1"))
        # Reset the consecutive run
        engine.record(_b(ActionKind.step_gate, task_id="t1"))
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_boundary_exactly_three_before_break(self):
        """max_consecutive_same_type: 3 model, then gate, then 3 model → last model is at limit → allow."""
        engine = _fresh_engine([
            _policy("max_consecutive_same_type", {"kind": "step.model", "max_consecutive": 3}),
        ])
        for _ in range(3):
            engine.record(_b(ActionKind.step_model, task_id="t1"))
        engine.record(_b(ActionKind.step_gate, task_id="t1"))
        for _ in range(2):
            engine.record(_b(ActionKind.step_model, task_id="t1"))
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_violation_new_run_after_break_also_blocked(self):
        """max_consecutive_same_type: new run of 4 after a break → still violates."""
        engine = _fresh_engine([
            _policy("max_consecutive_same_type", {"kind": "step.model", "max_consecutive": 3}),
        ])
        for _ in range(3):
            engine.record(_b(ActionKind.step_model, task_id="t1"))
        engine.record(_b(ActionKind.step_gate, task_id="t1"))
        for _ in range(3):
            engine.record(_b(ActionKind.step_model, task_id="t1"))
        # This is the 4th consecutive model after the break
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_clean_no_history(self):
        """max_consecutive_same_type: first call ever → consecutive count = 1 <= max → allow."""
        engine = _fresh_engine([
            _policy("max_consecutive_same_type", {"kind": "step.model", "max_consecutive": 3}),
        ])
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# usage_budget
# ---------------------------------------------------------------------------


class TestUsageBudget:
    """Scenario tests for usage_budget.

    Sums a numeric property across history steps of a given type
    and blocks when the cumulative total exceeds the budget.
    """

    @pytest.mark.parametrize("status", ["blocked", "failed", "abandoned", "ok"])
    def test_only_refused_attempts_free_their_budget(self, status):
        engine = _fresh_engine([_policy("usage_budget", {
            "kind": "step.model", "property_path": "usage.cost_usd", "budget": 5,
        })])
        recorded = _b(ActionKind.step_model, properties={"usage": {"cost_usd": 4}})
        engine.record(recorded.model_copy(update={"seq": 1, "output": {"status": status}}))
        intended = _b(ActionKind.step_model, properties={"usage": {"cost_usd": 2}})
        # A refused attempt never ran. A failed or abandoned call may still
        # have used tokens, so it keeps counting (Maurits, 3 Dec).
        expected = Action.allow if status == "blocked" else Action.block
        assert engine.evaluate(intended, _ctx()).action == expected

    def test_refused_call_does_not_count_but_allowed_ones_do(self):
        engine = _fresh_engine([_policy("usage_budget", {
            "kind": "step.model", "property_path": "usage.cost_usd", "budget": 100,
        })])
        engine.record(_b(ActionKind.step_model, properties={"usage": {"cost_usd": 40}}).model_copy(
            update={"seq": 1, "output": {"status": "ok"}}))
        engine.record(_b(ActionKind.step_model, properties={"usage": {"cost_usd": 70}}).model_copy(
            update={"seq": 2, "output": {"status": "blocked"}}))
        intended = _b(ActionKind.step_model, properties={"usage": {"cost_usd": 50}})
        assert engine.evaluate(intended, _ctx()).action == Action.allow  # 40 + 50 = 90

    def test_in_flight_usage_reserves_budget(self):
        engine = _fresh_engine([_policy("usage_budget", {
            "kind": "step.model", "property_path": "usage.cost_usd", "budget": 5,
        })])
        engine.register_intent(_b(ActionKind.step_model, properties={"usage": {"cost_usd": 4}}).model_copy(
            update={"action_id": "pending"},
        ))
        intended = _b(ActionKind.step_model, properties={"usage": {"cost_usd": 2}})
        assert engine.evaluate(intended, _ctx()).action == Action.block

    def test_below_budget_passes(self):
        """usage_budget: cumulative cost 3.0 <= budget 5.0 → allow."""
        engine = _fresh_engine([
            _policy("usage_budget", {
                "kind": "step.model",
                "property_path": "usage.cost_usd",
                "budget": 5.0,
            }),
        ])
        engine.record(_b(ActionKind.step_model, properties={"usage": {"cost_usd": 1.5}}))
        engine.record(_b(ActionKind.step_model, properties={"usage": {"cost_usd": 1.5}}))
        result = engine.evaluate(_b(ActionKind.step_model), _ctx())
        assert result.action == Action.allow

    def test_above_budget_blocks(self):
        """usage_budget: cumulative cost 6.0 > budget 5.0 → block."""
        engine = _fresh_engine([
            _policy("usage_budget", {
                "kind": "step.model",
                "property_path": "usage.cost_usd",
                "budget": 5.0,
            }),
        ])
        engine.record(_b(ActionKind.step_model, properties={"usage": {"cost_usd": 3.0}}))
        engine.record(_b(ActionKind.step_model, properties={"usage": {"cost_usd": 3.0}}))
        result = engine.evaluate(_b(ActionKind.step_model), _ctx())
        assert result.action == Action.block

    def test_missing_property_passes(self):
        """usage_budget: steps without the property contribute 0 → passes."""
        engine = _fresh_engine([
            _policy("usage_budget", {
                "kind": "step.model",
                "property_path": "usage.cost_usd",
                "budget": 5.0,
            }),
        ])
        engine.record(_b(ActionKind.step_model, properties={}))
        engine.record(_b(ActionKind.step_model, properties={"other": "data"}))
        result = engine.evaluate(_b(ActionKind.step_model), _ctx())
        assert result.action == Action.allow

    def test_zero_history_passes(self):
        """usage_budget: no history → cumulative = 0 → allow."""
        engine = _fresh_engine([
            _policy("usage_budget", {
                "kind": "step.model",
                "property_path": "usage.cost_usd",
                "budget": 5.0,
            }),
        ])
        result = engine.evaluate(_b(ActionKind.step_model), _ctx())
        assert result.action == Action.allow

    def test_other_step_types_not_counted(self):
        """usage_budget: only step.model is accumulated; step.resource is ignored."""
        engine = _fresh_engine([
            _policy("usage_budget", {
                "kind": "step.model",
                "property_path": "usage.cost_usd",
                "budget": 5.0,
            }),
        ])
        engine.record(_b(ActionKind.step_resource, properties={"usage": {"cost_usd": 100.0}}))
        result = engine.evaluate(_b(ActionKind.step_model), _ctx())
        assert result.action == Action.allow

    def test_boundary_exactly_at_budget(self):
        """usage_budget: cumulative == budget → allow (uses <=)."""
        engine = _fresh_engine([
            _policy("usage_budget", {
                "kind": "step.model",
                "property_path": "usage.cost_usd",
                "budget": 5.0,
            }),
        ])
        engine.record(_b(ActionKind.step_model, properties={"usage": {"cost_usd": 5.0}}))
        result = engine.evaluate(_b(ActionKind.step_model), _ctx())
        assert result.action == Action.allow


class TestUsageBudgetScope:
    """type-scoped budgets: the budget applies to steps of the budgeted type only."""

    _PARAMS = {
        "kind": "step.model",
        "property_path": "usage.cost_usd",
        "budget": 5.0,
    }

    def _engine(self, *recorded: float) -> PolicyEngine:
        engine = _fresh_engine([_policy("usage_budget", self._PARAMS)])
        for cost in recorded:
            engine.record(_b(ActionKind.step_model, properties={"usage": {"cost_usd": cost}}))
        return engine

    def test_other_step_type_passes_after_the_budget_is_exceeded(self):
        engine = self._engine(3.0, 3.0)
        assert engine.evaluate(_b(ActionKind.step_message), _ctx()).action == Action.allow
        assert engine.evaluate(_b(ActionKind.step_resource), _ctx()).action == Action.allow

    def test_budgeted_type_is_refused_once_the_recorded_total_exceeds_budget(self):
        engine = self._engine(3.0, 3.0)
        assert engine.evaluate(_b(ActionKind.step_model), _ctx()).action == Action.block

    def test_step_whose_own_declared_value_crosses_is_refused(self):
        engine = self._engine(3.0)
        crossing = _b(ActionKind.step_model, properties={"usage": {"cost_usd": 2.5}})
        assert engine.evaluate(crossing, _ctx()).action == Action.block

    def test_own_declared_value_in_input_does_not_count(self):
        engine = self._engine(3.0)
        crossing = _b(ActionKind.step_model, input={"usage": {"cost_usd": 2.5}})
        assert engine.evaluate(crossing, _ctx()).action == Action.allow

    def test_own_declared_value_exactly_at_budget_passes(self):
        engine = self._engine(3.0)
        at_budget = _b(ActionKind.step_model, properties={"usage": {"cost_usd": 2.0}})
        assert engine.evaluate(at_budget, _ctx()).action == Action.allow

    def test_step_with_no_declared_value_is_refused_only_on_the_next_step(self):
        engine = self._engine(3.0)
        undeclared = _b(ActionKind.step_model)
        assert engine.evaluate(undeclared, _ctx()).action == Action.allow
        # Its cost is only known after the call; once recorded it tips the total.
        engine.record(_b(ActionKind.step_model, properties={"usage": {"cost_usd": 4.0}}))
        assert engine.evaluate(_b(ActionKind.step_model), _ctx()).action == Action.block

    def test_non_numeric_declared_value_is_ignored(self):
        engine = self._engine(3.0)
        odd = _b(ActionKind.step_model, properties={"usage": {"cost_usd": "lots"}})
        assert engine.evaluate(odd, _ctx()).action == Action.allow


class TestUsageBudgetValues:
    """Declared usage comes from properties; invalid usage cannot reduce the total."""

    _PARAMS = {
        "kind": "step.model",
        "property_path": "usage.total_tokens",
        "budget": 1000,
    }

    def _engine(self, *recorded: float) -> PolicyEngine:
        engine = _fresh_engine([_policy("usage_budget", self._PARAMS)])
        for tokens in recorded:
            engine.record(_b(ActionKind.step_model, properties={"usage": {"total_tokens": tokens}}))
        return engine

    def test_negative_input_cannot_offset_recorded_usage(self):
        engine = self._engine(5000)
        intended = _b(ActionKind.step_model, input={"usage": {"total_tokens": -10000}})
        assert engine.evaluate(intended, _ctx()).action == Action.block

    def test_positive_input_does_not_declare_usage(self):
        engine = self._engine(600)
        intended = _b(ActionKind.step_model, input={"usage": {"total_tokens": 500}})
        assert engine.evaluate(intended, _ctx()).action == Action.allow

    def test_negative_recorded_usage_does_not_reduce_total(self):
        engine = self._engine(1200, -5000)
        assert engine.evaluate(_b(ActionKind.step_model), _ctx()).action == Action.block

    def test_positive_declared_property_counts(self):
        engine = self._engine(600)
        intended = _b(ActionKind.step_model, properties={"usage": {"total_tokens": 500}})
        assert engine.evaluate(intended, _ctx()).action == Action.block

    @pytest.mark.parametrize("value", [-5000])
    def test_invalid_declared_property_does_not_reduce_or_poison_total(self, value: float):
        engine = self._engine(1200)
        intended = _b(ActionKind.step_model, properties={"usage": {"total_tokens": value}})
        assert engine.evaluate(intended, _ctx()).action == Action.block

    @pytest.mark.parametrize("value", [-5000])
    def test_invalid_recorded_property_does_not_reduce_or_poison_total(self, value: float):
        engine = self._engine(1200, value)
        assert engine.evaluate(_b(ActionKind.step_model), _ctx()).action == Action.block

    @pytest.mark.parametrize("value", [float("inf"), -float("inf"), float("nan")])
    def test_non_finite_usage_cannot_reach_the_rule(self, value: float):
        # Payloads are I-JSON, so a non-finite usage is refused at construction
        # and can neither be declared nor recorded.
        with pytest.raises(ValueError, match=r"properties\.usage\.total_tokens: float .* is not I-JSON"):
            _b(ActionKind.step_model, properties={"usage": {"total_tokens": value}})
