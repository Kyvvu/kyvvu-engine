"""Specification tests for the kyvvu-engine public contract.

These tests document the engine's evaluate() contract as a pure function.
They are independent of any particular rule's logic; they use the simplest
rules available (``field_not_empty``, ``step_directly_preceded_by``) as
vehicles to exercise aggregation, filtering, and history mechanics.

Reading order:
  1. TestEngineContract    — evaluate() input/output shape and basic pass/fail
  2. TestHistoryDependence — path-dependent (sequential) rule evaluation
  3. TestPolicyFiltering   — enforcement_point, agent_id, risk_classification, disabled
  4. TestAggregation       — severity → risk_score mapping, action thresholds
  5. TestEdgeCases         — robustness and sentinel values

Rules enforced here:
  - No DB mocks. No ORM fixtures. No SimpleNamespace agents.
  - Every test constructs input as plain dicts and Pydantic schema objects.
  - evaluate() is the sole SUT; record() is used only to seed history.
  - Assertions target EvalResult.action, .risk_score, and .policies only.
"""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from kyvvu_engine import PolicyEngine, PolicyLoadError, PolicyRule
from kyvvu_engine.schemas import (
    Action,
    ActionKind,
    Behavior,
    EvalContext,
    EvalResult,
    Verb,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _engine(*policy_dicts) -> PolicyEngine:
    e = PolicyEngine()
    e.load_policies(list(policy_dicts))
    return e


def _policy(
    rule_type: str,
    params: dict,
    *,
    id: int = 1,
    name: str | None = None,
    enforcement_point: str = "step_execution",
    severity: str = "high",
    enabled: bool = True,
    agent_id=None,
    risk_classification=None,
) -> dict:
    return {
        "id": id,
        # Unique per id: a set with two policies of one name is refused at load.
        "name": name if name is not None else f"spec-policy-{id}",
        "enforcement_point": enforcement_point,
        "rule_type": rule_type,
        "params": params,
        "severity": severity,
        "enabled": enabled,
        "agent_id": agent_id,
        "risk_classification": risk_classification,
    }


def _ctx(
    agent_id: str = "agent-spec",
    *,
    risk_classification=None,
    task_id: str = "exec-spec",
) -> EvalContext:
    return EvalContext(
        agent_id=agent_id,
        task_id=task_id,
        environment="production",
        risk_classification=risk_classification,
    )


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
    step_type: ActionKind = ActionKind.step_model,
    verb: Verb | None = None,  # auto-computed when not provided
    *,
    task_id: str = "task-spec",
    agent_id: str = "agent-spec",
    properties: dict | None = None,
    input: dict | None = None,
    step_name: str | None = None,
    output: dict | None = None,
) -> Behavior:
    """Return a minimal Behavior for the given step_type.

    When *verb* is not specified, it is auto-computed from the kind:
    - Task and no-verb step types (step.gate, step.exec, step.unknown) → None
    - step.model → None, step.credential → GET, step.resource → GET, etc.
    """
    if verb is None and step_type not in _NO_VERB_TYPES:
        verb = _DEFAULT_VERBS.get(step_type, Verb.GET)
    return Behavior(
        agent_id=agent_id,
        task_id=task_id,
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=step_type,
        verb=verb,
        step_name=step_name or step_type.value.replace(".", "_"),
        properties=properties or {},
        input=input,
        output=output,
    )


def _passed_gate() -> Behavior:
    """Return a ``step.gate`` that recorded ``decision: pass``.

    An immediate-predecessor gate requirement counts only a gate that passed, so the history tests below record one.
    """
    return _b(ActionKind.step_gate, output={"decision": "pass"})


def _seed(engine: PolicyEngine, *behaviors: Behavior) -> None:
    """Record behaviors into engine history to set up predecessor tests."""
    for b in behaviors:
        engine.record(b)


# ---------------------------------------------------------------------------
# 1. TestEngineContract — basic input/output contract
# ---------------------------------------------------------------------------


class TestEngineContract:
    """evaluate() takes (Behavior, EvalContext) and returns EvalResult."""

    def test_no_policies_allows(self):
        """Zero loaded policies → allow with risk_score 0.0 and empty policies list."""
        engine = PolicyEngine()
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.allow
        assert result.risk_score == 0.0
        assert result.policies == []

    def test_evalresult_is_evalresult_instance(self):
        result = PolicyEngine().evaluate(_b(), _ctx())
        assert isinstance(result, EvalResult)

    def test_single_passing_policy_allows(self):
        engine = _engine(_policy("field_not_empty", {"field": "kind"}))
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.allow
        assert result.risk_score == 0.0

    def test_single_violated_policy_produces_violation(self):
        engine = _engine(_policy("field_not_empty", {"field": "input.missing_field"}, severity="high"))
        result = engine.evaluate(_b(), _ctx())
        assert result.action != Action.allow
        assert len(result.policies) == 1
        assert result.policies[0].violated is True

    def test_policies_list_contains_all_evaluated(self):
        """result.policies has one entry per evaluated policy, passing and violated."""
        engine = _engine(
            _policy("field_not_empty", {"field": "kind"}, id=1),       # passes
            _policy("field_not_empty", {"field": "input.missing_a"}, id=2),       # violated
            _policy("field_not_empty", {"field": "input.missing_b"}, id=3),       # violated
        )
        result = engine.evaluate(_b(), _ctx())
        assert len(result.policies) == 3
        assert len([p for p in result.policies if p.violated]) == 2
        assert len([p for p in result.policies if not p.violated]) == 1

    def test_passing_policy_has_violated_false(self):
        engine = _engine(_policy("field_not_empty", {"field": "kind"}))
        result = engine.evaluate(_b(), _ctx())
        assert result.policies[0].violated is False

    def test_violated_policy_has_violated_true(self):
        engine = _engine(_policy("field_not_empty", {"field": "input.missing_field"}))
        result = engine.evaluate(_b(), _ctx())
        assert result.policies[0].violated is True

    def test_policyresult_carries_policy_metadata(self):
        engine = _engine(
            _policy("field_not_empty", {"field": "kind"}, id=42, name="my-policy", severity="medium")
        )
        result = engine.evaluate(_b(), _ctx())
        pr = result.policies[0]
        assert pr.policy_id == 42
        assert pr.name == "my-policy"
        assert pr.severity == "medium"

    def test_load_policies_replaces_previous_batch(self):
        engine = PolicyEngine()
        engine.load_policies([_policy("field_not_empty", {"field": "input.missing"}, id=1)])
        engine.load_policies([_policy("field_not_empty", {"field": "kind"}, id=2)])
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.allow
        assert result.policies[0].policy_id == 2

    def test_load_policies_empty_clears_store(self):
        engine = PolicyEngine()
        engine.load_policies([_policy("field_not_empty", {"field": "input.missing"})])
        engine.load_policies([])
        result = engine.evaluate(_b(), _ctx())
        assert result.policies == []

    def test_evaluate_uses_step_execution_enforcement_point_only(self):
        """evaluate() evaluates step_execution policies; agent_registration is ignored."""
        engine = _engine(
            _policy("field_not_empty", {"field": "description"}, enforcement_point="agent_registration",
                    id=1, severity="critical"),
        )
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.allow
        assert result.policies == []

    def test_unknown_enforcement_point_is_refused_at_load(self):
        """A policy the engine could never evaluate is refused, not loaded.

        ``evaluate()`` only queries ``step_execution`` and
        ``evaluate_registration()`` only ``agent_registration``. A policy at any
        other enforcement point would otherwise load, be indexed, and never be
        evaluated — an operator would see an installed policy enforcing nothing.
        ``task_execution`` is the concrete case exercised here.
        """
        with pytest.raises(PolicyLoadError, match="task_execution"):
            _engine(
                _policy("field_not_empty", {"field": "input.missing"},
                        enforcement_point="task_execution", id=2, severity="critical"),
            )

    def test_one_bad_policy_refuses_the_whole_set(self):
        """A single unloadable policy refuses the load; nothing is half-loaded.

        There is no "dropped policy" state: a set that loads fewer policies
        than it names enforces less than it claims, so the load raises and the
        error names the policy. The previous set stays in force.
        """
        blocking = _policy("field_not_empty", {"field": "input.missing"},
                           id=1, name="blocker", severity="critical")
        engine = _engine(blocking)
        with pytest.raises(PolicyLoadError, match="junk"):
            engine.load_policies([
                blocking,
                _policy("field_not_empty", {"field": "input.missing"},
                        enforcement_point="task_execution", id=2, name="junk"),
            ])
        assert len(engine._store) == 1
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.block
        assert [p.violated for p in result.policies] == [True]

    def test_input_fields_visible_to_rules(self):
        """Fields in Behavior.input are read through their explicit path."""
        engine = _engine(_policy("field_not_empty", {"field": "input.recipient"}))
        result = engine.evaluate(
            _b(input={"recipient": "alice@example.com"}),
            _ctx(),
        )
        assert result.action == Action.allow

    def test_properties_visible_to_rules_via_step_type(self):
        """step_type is always present in the data dict."""
        engine = _engine(_policy("field_not_empty", {"field": "kind"}))
        result = engine.evaluate(_b(ActionKind.step_resource, Verb.GET), _ctx())
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# 2. TestHistoryDependence — path-dependent evaluation via record()
# ---------------------------------------------------------------------------


class TestHistoryDependence:
    """History recorded via engine.record() feeds into evaluate()."""

    def _predecessor_engine(self, required_type: ActionKind, targets: list[ActionKind], verb=None):
        params = {
            "required_kind": required_type.value,
            "target_kinds": [t.value for t in targets],
        }
        if verb:
            params["target_verb"] = verb.value
        return _engine(
            _policy("step_directly_preceded_by", params, severity="critical")
        )

    def test_predecessor_satisfied_by_immediately_prior_step(self):
        engine = self._predecessor_engine(ActionKind.step_gate, [ActionKind.step_resource], Verb.POST)
        _seed(engine, _passed_gate(), _b(ActionKind.step_model, None))
        # Now the previous step is step_model — wait, we need gate as prev
        # Let me rebuild: gate immediately before resource POST
        engine2 = self._predecessor_engine(ActionKind.step_gate, [ActionKind.step_resource], Verb.POST)
        _seed(engine2, _b(ActionKind.step_model, None), _passed_gate())
        result = engine2.evaluate(_b(ActionKind.step_resource, Verb.POST), _ctx())
        assert result.action == Action.allow

    def test_predecessor_violated_when_wrong_immediate_predecessor(self):
        engine = self._predecessor_engine(ActionKind.step_gate, [ActionKind.step_resource], Verb.POST)
        # gate is in history but NOT the immediate predecessor
        _seed(engine,
              _passed_gate(),
              _b(ActionKind.step_model, None))
        result = engine.evaluate(_b(ActionKind.step_resource, Verb.POST), _ctx())
        assert result.action == Action.block

    def test_predecessor_violated_on_empty_history(self):
        engine = self._predecessor_engine(ActionKind.step_gate, [ActionKind.step_resource], Verb.POST)
        result = engine.evaluate(_b(ActionKind.step_resource, Verb.POST), _ctx())
        assert result.action == Action.block

    def test_predecessor_previous_is_last_recorded_step(self):
        engine = self._predecessor_engine(ActionKind.step_gate, [ActionKind.step_resource], Verb.POST)
        # last step = gate → should allow
        _seed(engine, _b(ActionKind.step_model, None), _passed_gate())
        result_allow = engine.evaluate(_b(ActionKind.step_resource, Verb.POST), _ctx())

        engine2 = self._predecessor_engine(ActionKind.step_gate, [ActionKind.step_resource], Verb.POST)
        # last step = model (not gate) → should block
        _seed(engine2, _passed_gate(), _b(ActionKind.step_model, None))
        result_block = engine2.evaluate(_b(ActionKind.step_resource, Verb.POST), _ctx())

        assert result_allow.action == Action.allow
        assert result_block.action == Action.block

    def test_predecessor_rule_does_not_apply_to_non_target_type(self):
        """Rule scoped to step.resource POST does not fire for a model call."""
        engine = self._predecessor_engine(ActionKind.step_gate, [ActionKind.step_resource], Verb.POST)
        # No history — but we're evaluating step.model, not step.resource
        result = engine.evaluate(_b(ActionKind.step_model, None), _ctx())
        assert result.action == Action.allow

    def test_max_steps_within_limit(self):
        """Agent stays within the call budget → allow."""
        engine = _engine(
            _policy("execution_max_steps", {
                "kind": ActionKind.step_model.value,
                "max_steps": 3,
            })
        )
        _seed(engine, _b(ActionKind.step_model, None), _b(ActionKind.step_model, None))
        # 2 prior + 1 current = 3, exactly at limit
        result = engine.evaluate(_b(ActionKind.step_model, None), _ctx())
        assert result.action == Action.allow

    def test_max_steps_exceeded(self):
        engine = _engine(
            _policy("execution_max_steps", {
                "kind": ActionKind.step_model.value,
                "max_steps": 3,
            }, severity="critical")
        )
        _seed(engine,
              _b(ActionKind.step_model, None),
              _b(ActionKind.step_model, None),
              _b(ActionKind.step_model, None))
        # 3 prior + 1 current = 4 → exceeds 3
        result = engine.evaluate(_b(ActionKind.step_model, None), _ctx())
        assert result.action == Action.block

    def test_max_consecutive_no_violation(self):
        engine = _engine(
            _policy("max_consecutive_same_type", {
                "kind": ActionKind.step_model.value,
                "max_consecutive": 3,
            })
        )
        _seed(engine, _b(ActionKind.step_model, None), _b(ActionKind.step_model, None))
        result = engine.evaluate(_b(ActionKind.step_model, None), _ctx())
        assert result.action == Action.allow

    def test_max_consecutive_violation(self):
        engine = _engine(
            _policy("max_consecutive_same_type", {
                "kind": ActionKind.step_model.value,
                "max_consecutive": 3,
            }, severity="high")
        )
        _seed(engine,
              _b(ActionKind.step_model, None),
              _b(ActionKind.step_model, None),
              _b(ActionKind.step_model, None))
        result = engine.evaluate(_b(ActionKind.step_model, None), _ctx())
        assert result.action != Action.allow

    def test_no_intervening_predecessor_passes(self):
        engine = _engine(
            _policy("step_preceded_by_without_intervening", {
                "required_kind": ActionKind.step_gate.value,
                "forbidden_intervening": [ActionKind.step_model.value],
                "target_kinds": [ActionKind.step_resource.value],
                "target_verb": Verb.DELETE.value,
            }, severity="critical")
        )
        _seed(engine, _b(ActionKind.step_gate))
        result = engine.evaluate(_b(ActionKind.step_resource, Verb.DELETE), _ctx())
        assert result.action == Action.allow

    def test_forbidden_intervening_blocks(self):
        engine = _engine(
            _policy("step_preceded_by_without_intervening", {
                "required_kind": ActionKind.step_gate.value,
                "forbidden_intervening": [ActionKind.step_model.value],
                "target_kinds": [ActionKind.step_resource.value],
                "target_verb": Verb.DELETE.value,
            }, severity="critical")
        )
        _seed(engine, _b(ActionKind.step_gate), _b(ActionKind.step_model, None))
        result = engine.evaluate(_b(ActionKind.step_resource, Verb.DELETE), _ctx())
        assert result.action == Action.block

    def test_dedicated_predecessor_consumed_blocks(self):
        engine = _engine(
            _policy("step_requires_dedicated_predecessor", {
                "required_kind": ActionKind.step_gate.value,
                "target_kinds": [ActionKind.step_resource.value],
                "target_verb": Verb.DELETE.value,
            }, severity="critical")
        )
        # gate → resource DELETE (consumes it) → try another resource DELETE
        _seed(engine,
              _b(ActionKind.step_gate),
              _b(ActionKind.step_resource, Verb.DELETE))
        result = engine.evaluate(_b(ActionKind.step_resource, Verb.DELETE), _ctx())
        assert result.action == Action.block

    def test_dedicated_predecessor_fresh_allows(self):
        engine = _engine(
            _policy("step_requires_dedicated_predecessor", {
                "required_kind": ActionKind.step_gate.value,
                "target_kinds": [ActionKind.step_resource.value],
                "target_verb": Verb.DELETE.value,
            })
        )
        _seed(engine, _b(ActionKind.step_gate))
        result = engine.evaluate(_b(ActionKind.step_resource, Verb.DELETE), _ctx())
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# 3. TestPolicyFiltering — enforcement_point, agent_id, risk_classification, enabled
# ---------------------------------------------------------------------------


class TestPolicyFiltering:
    """The engine evaluates only policies that apply to the current context."""

    def test_global_policy_applies_to_all_agents(self):
        policy = _policy("field_not_empty", {"field": "input.missing"}, agent_id=None, severity="high")
        for agent in ("agent-a", "agent-b", "agent-c"):
            engine = _engine(policy)
            result = engine.evaluate(_b(agent_id=agent, task_id=agent), _ctx(agent_id=agent))
            assert result.action != Action.allow, f"Expected violation for {agent}"

    def test_scoped_policy_applies_only_to_named_agent(self):
        policy = _policy("field_not_empty", {"field": "input.missing"},
                         agent_id="agent-x", severity="critical")
        for_x = _engine(policy).evaluate(_b(agent_id="agent-x", task_id="tx"),
                                          _ctx(agent_id="agent-x"))
        for_y = _engine(policy).evaluate(_b(agent_id="agent-y", task_id="ty"),
                                          _ctx(agent_id="agent-y"))
        assert for_x.action == Action.block
        assert for_y.action == Action.allow

    def test_disabled_policy_is_skipped(self):
        engine = _engine(
            _policy("field_not_empty", {"field": "input.missing"}, enabled=False, severity="critical")
        )
        result = engine.evaluate(_b(), _ctx())
        assert result.action == Action.allow
        assert result.policies == []

    def test_risk_classification_scoped_policy_matches(self):
        engine = _engine(
            _policy("field_not_empty", {"field": "input.missing"},
                    risk_classification="high", severity="critical")
        )
        result = engine.evaluate(_b(), _ctx(risk_classification="high"))
        assert result.action == Action.block

    def test_risk_classification_scoped_policy_ignored_for_other_tier(self):
        engine = _engine(
            _policy("field_not_empty", {"field": "input.missing"},
                    risk_classification="high", severity="critical")
        )
        result = engine.evaluate(_b(), _ctx(risk_classification="limited"))
        assert result.action == Action.allow

    def test_global_risk_classification_applies_to_all_tiers(self):
        engine = _engine(
            _policy("field_not_empty", {"field": "input.missing"},
                    risk_classification=None, severity="high")
        )
        for tier in ("high", "limited", "minimal", None):
            result = engine.evaluate(_b(), _ctx(risk_classification=tier))
            assert result.action != Action.allow, f"Expected violation for tier={tier}"

    def test_agent_and_risk_class_both_must_match(self):
        policy = _policy("field_not_empty", {"field": "input.missing"},
                         agent_id="agent-x", risk_classification="high", severity="critical")
        both = _engine(policy).evaluate(_b(agent_id="agent-x", task_id="t1"),
                                        _ctx(agent_id="agent-x", risk_classification="high"))
        wrong_agent = _engine(policy).evaluate(_b(agent_id="agent-y", task_id="t2"),
                                               _ctx(agent_id="agent-y", risk_classification="high"))
        wrong_class = _engine(policy).evaluate(_b(agent_id="agent-x", task_id="t3"),
                                               _ctx(agent_id="agent-x", risk_classification="limited"))
        assert both.action == Action.block
        assert wrong_agent.action == Action.allow
        assert wrong_class.action == Action.allow

    def test_multiple_policies_evaluated_independently(self):
        engine = _engine(
            _policy("field_not_empty", {"field": "input.missing_a"}, id=1),
            _policy("field_not_empty", {"field": "kind"}, id=2),   # passes
            _policy("field_not_empty", {"field": "input.missing_b"}, id=3),
        )
        result = engine.evaluate(_b(), _ctx())
        assert len(result.policies) == 3
        violated_ids = {p.policy_id for p in result.policies if p.violated}
        passing_ids = {p.policy_id for p in result.policies if not p.violated}
        assert violated_ids == {1, 3}
        assert passing_ids == {2}


# ---------------------------------------------------------------------------
# 4. TestAggregation — severity → risk_score, action thresholds
# ---------------------------------------------------------------------------


class TestAggregation:
    """aggregate_max: worst-case violation severity determines the score."""

    def test_no_violation_risk_score_is_zero(self):
        engine = _engine(_policy("field_not_empty", {"field": "kind"}))
        assert engine.evaluate(_b(), _ctx()).risk_score == 0.0

    def test_low_violation_risk_score_is_025(self):
        engine = _engine(_policy("field_not_empty", {"field": "input.missing"}, severity="low"))
        assert engine.evaluate(_b(), _ctx()).risk_score == 0.25

    def test_medium_violation_risk_score_is_050(self):
        engine = _engine(_policy("field_not_empty", {"field": "input.missing"}, severity="medium"))
        assert engine.evaluate(_b(), _ctx()).risk_score == 0.50

    def test_high_violation_risk_score_is_075(self):
        engine = _engine(_policy("field_not_empty", {"field": "input.missing"}, severity="high"))
        assert engine.evaluate(_b(), _ctx()).risk_score == 0.75

    def test_critical_violation_risk_score_is_100(self):
        engine = _engine(_policy("field_not_empty", {"field": "input.missing"}, severity="critical"))
        assert engine.evaluate(_b(), _ctx()).risk_score == 1.0

    def test_action_allow_at_zero(self):
        assert PolicyEngine().evaluate(_b(), _ctx()).action == Action.allow

    def test_action_warn_for_low_violation(self):
        engine = _engine(_policy("field_not_empty", {"field": "input.missing"}, severity="low"))
        assert engine.evaluate(_b(), _ctx()).action == Action.warn

    def test_action_warn_for_high_violation(self):
        engine = _engine(_policy("field_not_empty", {"field": "input.missing"}, severity="high"))
        assert engine.evaluate(_b(), _ctx()).action == Action.warn

    def test_action_block_for_critical_violation(self):
        engine = _engine(_policy("field_not_empty", {"field": "input.missing"}, severity="critical"))
        assert engine.evaluate(_b(), _ctx()).action == Action.block

    def test_aggregate_max_takes_worst_severity(self):
        engine = _engine(
            _policy("field_not_empty", {"field": "input.a"}, id=1, severity="low"),
            _policy("field_not_empty", {"field": "input.b"}, id=2, severity="medium"),
            _policy("field_not_empty", {"field": "input.c"}, id=3, severity="critical"),
        )
        result = engine.evaluate(_b(), _ctx())
        assert result.risk_score == 1.0
        assert result.action == Action.block

    def test_aggregate_max_does_not_sum_severities(self):
        engine = _engine(
            _policy("field_not_empty", {"field": "input.a"}, id=1, severity="medium"),
            _policy("field_not_empty", {"field": "input.b"}, id=2, severity="medium"),
            _policy("field_not_empty", {"field": "input.c"}, id=3, severity="medium"),
        )
        result = engine.evaluate(_b(), _ctx())
        assert result.risk_score == 0.50
        assert result.action == Action.warn

    def test_passing_policy_does_not_lower_risk_score(self):
        engine = _engine(
            _policy("field_not_empty", {"field": "kind"}, id=1, severity="critical"),  # passes
            _policy("field_not_empty", {"field": "input.missing"}, id=2, severity="critical"),    # violated
        )
        result = engine.evaluate(_b(), _ctx())
        assert result.risk_score == 1.0
        assert result.action == Action.block


# ---------------------------------------------------------------------------
# 5. TestEdgeCases — robustness and sentinel values
# ---------------------------------------------------------------------------


class TestEdgeCases:
    """Edge cases that must be handled gracefully."""

    def test_empty_history_does_not_crash(self):
        PolicyEngine().evaluate(_b(), _ctx())  # must not raise

    def test_unknown_rule_type_is_refused_at_load(self):
        """An unknown rule_type raises at load_policies(), naming policy and rule."""
        with pytest.raises(PolicyLoadError, match="this_rule_does_not_exist"):
            _engine(
                _policy("this_rule_does_not_exist", {}, severity="critical")
            )

    def test_a_policy_missing_a_required_param_is_refused_at_load(self):
        """It used to load and then raise ``KeyError`` on the first step."""
        with pytest.raises(PolicyLoadError, match="missing required param 'field'"):
            _engine(
                _policy("field_not_empty", {}, severity="critical")  # missing 'field'
            )

    def test_rule_execution_error_becomes_a_policy_violation(self):
        """An evaluation error remains visible and carries its policy severity."""
        engine = _engine(_policy("field_not_empty", {"field": "step_name"}))

        def boom(*_args, **_kwargs):
            raise RuntimeError("rule blew up")

        with patch.dict(
            PolicyRule._registry["field_not_empty"], {"function": boom}
        ):
            result = engine.evaluate(_b(), _ctx())

        assert result.action == Action.warn
        assert result.risk_score == 0.75
        assert len(result.policies) == 1
        violation = result.policies[0]
        assert violation.violated is True
        assert violation.severity == "high"
        assert violation.violation_details is not None
        assert "rule blew up" in str(violation.violation_details["error"])

    def test_policy_with_none_id_produces_none_policy_id(self):
        engine = PolicyEngine()
        engine.load_policies([{
            "id": None,
            "name": "unpersisted",
            "enforcement_point": "step_execution",
            "rule_type": "field_not_empty",
            "params": {"field": "input.missing"},
            "severity": "high",
            "enabled": True,
        }])
        result = engine.evaluate(_b(), _ctx())
        assert result.policies[0].policy_id is None

    def test_two_policies_same_id_both_evaluated(self):
        engine = _engine(
            _policy("field_not_empty", {"field": "kind"}, id=1, name="passes"),
            _policy("field_not_empty", {"field": "input.missing"}, id=1, name="violated"),
        )
        result = engine.evaluate(_b(), _ctx())
        assert len(result.policies) == 2
        assert all(p.policy_id == 1 for p in result.policies)

    def test_validate_rule_params_known_rule(self):
        valid, err = PolicyEngine.validate_rule_params("field_not_empty", {"field": "x"})
        assert valid is True
        assert err is None

    def test_validate_rule_params_unknown_rule(self):
        valid, err = PolicyEngine.validate_rule_params("no_such_rule", {})
        assert valid is False
        assert isinstance(err, str)
