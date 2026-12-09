"""Scenario tests for classification-based rules: step_forbidden_for_classification.

Each rule has:
- violation case: triggers the rule → action == block
- clean case: does not trigger the rule → action == allow
- boundary case: exactly at the limit → documented edge behavior

Google Python Style Guide: https://google.github.io/styleguide/pyguide.html
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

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
    properties: dict | None = None,
    timestamp: datetime | None = None,
) -> Behavior:
    """Build a Behavior with auto-derived verb, stamped 12:00 UTC by default."""
    if verb is None and step_type not in _NO_VERB:
        verb = _DEFAULT_VERB.get(step_type, Verb.GET)
    return Behavior(
        agent_id=agent_id,
        task_id=task_id,
        timestamp=timestamp or datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        kind=step_type,
        verb=verb,
        step_name=step_type.value.replace(".", "_"),
        properties=properties or {},
    )


def _ctx(
    agent_id: str = "a1",
    risk_classification: str = "minimal",
) -> EvalContext:
    """Build an EvalContext with configurable risk_classification."""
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
# step_forbidden_for_classification
# ---------------------------------------------------------------------------


class TestStepForbiddenForClassification:
    """Scenario tests for step_forbidden_for_classification.

    Boundary: high-risk agent attempting step.exec → blocked;
    limited-risk → allowed; minimal-risk → allowed.
    """

    def test_violation_high_risk_exec(self):
        """step_forbidden_for_classification: high-risk agent + step.exec → violation."""
        engine = _fresh_engine([
            _policy(
                "step_forbidden_for_classification",
                {
                    "forbidden_kind": "step.exec",
                    "agent_risk_classifications": ["high"],
                },
            ),
        ])
        b = _b(ActionKind.step_exec, agent_id="high-risk-agent")
        ctx = _ctx(agent_id="high-risk-agent", risk_classification="high")
        result = engine.evaluate(b, ctx)
        assert result.action == Action.block
        assert any(pr.violated for pr in result.policies)

    def test_clean_minimal_risk_exec(self):
        """step_forbidden_for_classification: minimal-risk agent + step.exec → passes."""
        engine = _fresh_engine([
            _policy(
                "step_forbidden_for_classification",
                {
                    "forbidden_kind": "step.exec",
                    "agent_risk_classifications": ["high"],
                },
            ),
        ])
        b = _b(ActionKind.step_exec, agent_id="minimal-agent")
        ctx = _ctx(agent_id="minimal-agent", risk_classification="minimal")
        result = engine.evaluate(b, ctx)
        assert result.action == Action.allow

    def test_clean_limited_risk_exec(self):
        """step_forbidden_for_classification: limited-risk agent + step.exec → passes (only high blocked)."""
        engine = _fresh_engine([
            _policy(
                "step_forbidden_for_classification",
                {
                    "forbidden_kind": "step.exec",
                    "agent_risk_classifications": ["high"],
                },
            ),
        ])
        b = _b(ActionKind.step_exec, agent_id="limited-agent")
        ctx = _ctx(agent_id="limited-agent", risk_classification="limited")
        result = engine.evaluate(b, ctx)
        assert result.action == Action.allow

    def test_boundary_multiple_classifications_blocked(self):
        """step_forbidden_for_classification: rule applies to both high and limited → both blocked."""
        policies = [
            _policy(
                "step_forbidden_for_classification",
                {
                    "forbidden_kind": "step.exec",
                    "agent_risk_classifications": ["high", "limited"],
                },
            ),
        ]
        b_limited = _b(ActionKind.step_exec, agent_id="limited-agent")
        ctx_limited = _ctx(agent_id="limited-agent", risk_classification="limited")
        result_limited = _fresh_engine(policies).evaluate(b_limited, ctx_limited)
        assert result_limited.action == Action.block

        b_high = _b(ActionKind.step_exec, agent_id="high-agent")
        ctx_high = _ctx(agent_id="high-agent", risk_classification="high")
        result_high = _fresh_engine(policies).evaluate(b_high, ctx_high)
        assert result_high.action == Action.block

    def test_clean_minimal_not_in_multi_classification(self):
        """step_forbidden_for_classification: minimal not in [high, limited] → passes."""
        engine = _fresh_engine([
            _policy(
                "step_forbidden_for_classification",
                {
                    "forbidden_kind": "step.exec",
                    "agent_risk_classifications": ["high", "limited"],
                },
            ),
        ])
        b = _b(ActionKind.step_exec, agent_id="minimal-agent")
        ctx = _ctx(agent_id="minimal-agent", risk_classification="minimal")
        result = engine.evaluate(b, ctx)
        assert result.action == Action.allow

    def test_clean_different_step_type_not_forbidden(self):
        """step_forbidden_for_classification: high-risk agent doing step.model → passes (not forbidden)."""
        engine = _fresh_engine([
            _policy(
                "step_forbidden_for_classification",
                {
                    "forbidden_kind": "step.exec",
                    "agent_risk_classifications": ["high"],
                },
            ),
        ])
        b = _b(ActionKind.step_model, agent_id="high-risk-agent")
        ctx = _ctx(agent_id="high-risk-agent", risk_classification="high")
        result = engine.evaluate(b, ctx)
        assert result.action == Action.allow

    def test_clean_no_risk_classification_in_context(self):
        """step_forbidden_for_classification: no risk_classification in context → rule passes."""
        engine = _fresh_engine([
            _policy(
                "step_forbidden_for_classification",
                {
                    "forbidden_kind": "step.exec",
                    "agent_risk_classifications": ["high"],
                },
            ),
        ])
        b = _b(ActionKind.step_exec, agent_id="unknown-agent")
        ctx = EvalContext(
            agent_id="unknown-agent",
            task_id="t1",
            environment="development",
            risk_classification=None,  # no classification known
        )
        result = engine.evaluate(b, ctx)
        # Rule reads from AgentRecord.risk_classification; None is not in ["high"] → passes
        assert result.action == Action.allow

    def test_violation_forbidden_with_verb_constraint(self):
        """step_forbidden_for_classification: forbidden_verb matches → violation for high-risk."""
        engine = _fresh_engine([
            _policy(
                "step_forbidden_for_classification",
                {
                    "forbidden_kind": "step.resource",
                    "agent_risk_classifications": ["high"],
                    "forbidden_verb": "DELETE",
                },
            ),
        ])
        b = _b(ActionKind.step_resource, Verb.DELETE, agent_id="high-agent")
        ctx = _ctx(agent_id="high-agent", risk_classification="high")
        result = engine.evaluate(b, ctx)
        assert result.action == Action.block

    def test_clean_forbidden_verb_mismatch(self):
        """step_forbidden_for_classification: forbidden_verb=DELETE but current=GET → passes."""
        engine = _fresh_engine([
            _policy(
                "step_forbidden_for_classification",
                {
                    "forbidden_kind": "step.resource",
                    "agent_risk_classifications": ["high"],
                    "forbidden_verb": "DELETE",
                },
            ),
        ])
        b = _b(ActionKind.step_resource, Verb.GET, agent_id="high-agent")
        ctx = _ctx(agent_id="high-agent", risk_classification="high")
        result = engine.evaluate(b, ctx)
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# step_name_in_allowlist
# ---------------------------------------------------------------------------


class TestStepNameInAllowlist:
    """Scenario tests for step_name_in_allowlist."""

    def test_step_name_in_allowlist_passes(self):
        engine = _fresh_engine([
            _policy("step_name_in_allowlist", {
                "agent_field": "declared_tools",
                "target_kinds": ["step.resource"],
            }),
        ])
        b = Behavior(
            agent_id="a1", task_id="t1", timestamp=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
            kind=ActionKind.step_resource, verb=Verb.GET,
            step_name="fetch_customer",
        )
        ctx = EvalContext(
            agent_id="a1", task_id="t1", environment="development",
            agent_allowed_tools=["fetch_customer", "read_orders"],
        )
        result = engine.evaluate(b, ctx)
        assert result.action == Action.allow

    def test_step_name_not_in_allowlist_blocks(self):
        engine = _fresh_engine([
            _policy("step_name_in_allowlist", {
                "agent_field": "declared_tools",
                "target_kinds": ["step.resource"],
            }),
        ])
        b = Behavior(
            agent_id="a1", task_id="t1", timestamp=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
            kind=ActionKind.step_resource, verb=Verb.GET,
            step_name="delete_database",
        )
        ctx = EvalContext(
            agent_id="a1", task_id="t1", environment="development",
            agent_allowed_tools=["fetch_customer", "read_orders"],
        )
        result = engine.evaluate(b, ctx)
        assert result.action == Action.block

    def test_no_allowlist_none_blocks(self):
        """Agent has declared_tools=None → violation (strict)."""
        engine = _fresh_engine([
            _policy("step_name_in_allowlist", {
                "agent_field": "declared_tools",
                "target_kinds": ["step.resource"],
            }),
        ])
        b = _b(ActionKind.step_resource, agent_id="a1")
        ctx = EvalContext(
            agent_id="a1", task_id="t1", environment="development",
            agent_allowed_tools=None,
        )
        result = engine.evaluate(b, ctx)
        assert result.action == Action.block

    def test_no_allowlist_empty_list_blocks(self):
        """Agent has declared_tools=[] → violation (strict)."""
        engine = _fresh_engine([
            _policy("step_name_in_allowlist", {
                "agent_field": "declared_tools",
                "target_kinds": ["step.resource"],
            }),
        ])
        b = _b(ActionKind.step_resource, agent_id="a1")
        ctx = EvalContext(
            agent_id="a1", task_id="t1", environment="development",
            agent_allowed_tools=[],
        )
        result = engine.evaluate(b, ctx)
        assert result.action == Action.block

    def test_no_allowlist_field_missing_blocks(self):
        """Agent has no agent_allowed_tools key at all → violation (strict)."""
        engine = _fresh_engine([
            _policy("step_name_in_allowlist", {
                "agent_field": "declared_tools",
                "target_kinds": ["step.resource"],
            }),
        ])
        b = _b(ActionKind.step_resource, agent_id="a1")
        ctx = EvalContext(
            agent_id="a1", task_id="t1", environment="development",
        )
        result = engine.evaluate(b, ctx)
        assert result.action == Action.block

    def test_non_target_step_type_skipped(self):
        """step.model not in target_kinds → rule doesn't apply → passes."""
        engine = _fresh_engine([
            _policy("step_name_in_allowlist", {
                "agent_field": "declared_tools",
                "target_kinds": ["step.resource"],
            }),
        ])
        b = _b(ActionKind.step_model, agent_id="a1")
        ctx = EvalContext(
            agent_id="a1", task_id="t1", environment="development",
            agent_allowed_tools=["fetch_customer"],
        )
        result = engine.evaluate(b, ctx)
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# working_hours_only — extended coverage
# ---------------------------------------------------------------------------


class TestWorkingHoursOnly:
    """Extended tests for working_hours_only: overnight, timezone, boundary.

    The rule reads the evaluated behavior's ``timestamp``, so each
    case stamps the behavior with the time it is about; no clock is patched.
    """

    @staticmethod
    def _at(hour: int, *, day: int = 1) -> Behavior:
        return _b(
            ActionKind.step_model,
            timestamp=datetime(2026, 1, day, hour, 0, 0, tzinfo=timezone.utc),
        )

    def test_same_day_window_inside(self):
        """Hour 12 within 9–17 → passes."""
        engine = _fresh_engine([
            _policy("working_hours_only", {"start_hour": 9, "end_hour": 17}),
        ])
        assert engine.evaluate(self._at(12), _ctx()).action == Action.allow

    def test_same_day_window_outside(self):
        """Hour 3 (UTC) outside 9–17 → fails."""
        engine = _fresh_engine([
            _policy("working_hours_only", {"start_hour": 9, "end_hour": 17}),
        ])
        assert engine.evaluate(self._at(3), _ctx()).action == Action.block

    def test_overnight_window_late_evening(self):
        """Overnight 22–06: hour 23 → passes (>= 22)."""
        engine = _fresh_engine([
            _policy("working_hours_only", {"start_hour": 22, "end_hour": 6}),
        ])
        assert engine.evaluate(self._at(23), _ctx()).action == Action.allow

    def test_overnight_window_early_morning(self):
        """Overnight 22–06: hour 3 → passes (< 6)."""
        engine = _fresh_engine([
            _policy("working_hours_only", {"start_hour": 22, "end_hour": 6}),
        ])
        assert engine.evaluate(self._at(3), _ctx()).action == Action.allow

    def test_overnight_window_midday_blocked(self):
        """Overnight 22-06: hour 12 -> blocked (not >= 22 and not < 6).

        The hour comes from the behavior's timestamp, so this no longer
        depends on the hour CI happens to run at, as it did while the rule
        read the wall clock.
        """
        engine = _fresh_engine([
            _policy("working_hours_only", {"start_hour": 22, "end_hour": 6}),
        ])
        assert engine.evaluate(self._at(12), _ctx()).action == Action.block

    def test_timezone_iana(self):
        """Explicit IANA timezone shifts the effective hour."""
        engine = _fresh_engine([
            _policy("working_hours_only", {
                "start_hour": 9, "end_hour": 17,
                "timezone": "US/Eastern",
            }),
        ])
        # January (EST = UTC-5): 14:00 UTC = 09:00 EST → inside window
        assert engine.evaluate(self._at(14, day=15), _ctx()).action == Action.allow

    def test_offset_timestamp_is_read_in_the_configured_timezone(self):
        """A timestamp carrying its own offset is converted, not read raw."""
        engine = _fresh_engine([
            _policy("working_hours_only", {"start_hour": 9, "end_hour": 17}),
        ])
        # 18:30 at UTC+10 is 08:30 UTC: before the 09-17 UTC window.
        early = _b(
            ActionKind.step_model,
            timestamp=datetime(2026, 1, 1, 18, 30, tzinfo=timezone(timedelta(hours=10))),
        )
        assert engine.evaluate(early, _ctx()).action == Action.block

    def test_boundary_start_hour(self):
        """Hour exactly at start_hour → passes (start <= hour)."""
        engine = _fresh_engine([
            _policy("working_hours_only", {"start_hour": 9, "end_hour": 17}),
        ])
        assert engine.evaluate(self._at(9), _ctx()).action == Action.allow

    def test_boundary_end_hour(self):
        """Hour exactly at end_hour → blocked (end is exclusive: hour < end)."""
        engine = _fresh_engine([
            _policy("working_hours_only", {"start_hour": 9, "end_hour": 17}),
        ])
        assert engine.evaluate(self._at(17), _ctx()).action == Action.block
