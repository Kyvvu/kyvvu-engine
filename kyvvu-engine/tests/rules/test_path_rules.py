"""Scenario tests for path/sequence rules.

Covers: step_directly_preceded_by, step_requires_predecessor,
        step_requires_gate, tainted_path_block, sequence_forbidden,
        step_not_after.

Each rule has:
- violation case: triggers the rule → action == block
- clean case: does not trigger the rule → action == allow
- boundary case: exactly at the limit → documented edge behavior

Use engine.record(behavior) to build up task history before evaluating
a rule that depends on history.

Google Python Style Guide: https://google.github.io/styleguide/pyguide.html
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.errors import PolicyLoadError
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
    input: dict | None = None,
    output: dict | None = None,
) -> Behavior:
    """Build a Behavior with auto-derived verb."""
    if verb is None and step_type not in _NO_VERB:
        verb = _DEFAULT_VERB.get(step_type, Verb.GET)
    return Behavior(
        agent_id=agent_id,
        task_id=task_id,
        timestamp=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        kind=step_type,
        verb=verb,
        step_name=step_type.value.replace(".", "_"),
        properties=properties or {},
        input=input,
        output=output,
    )


def _ctx(agent_id: str = "a1", risk_classification: str = "minimal") -> EvalContext:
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
# step_directly_preceded_by
# ---------------------------------------------------------------------------


class TestStepDirectlyPrecededBy:
    """Scenario tests for step_directly_preceded_by.

    Boundary: gate immediately before target → passes; any other step
    between gate and target → violation.
    """

    def test_violation_no_predecessor(self):
        """step_directly_preceded_by: target step with empty history → violation."""
        engine = _fresh_engine([
            _policy(
                "step_directly_preceded_by",
                {
                    "required_kind": "step.gate",
                    "target_kinds": ["step.resource"],
                    "target_verb": "DELETE",
                },
            ),
        ])
        b = _b(ActionKind.step_resource, Verb.DELETE)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_violation_wrong_immediate_predecessor(self):
        """step_directly_preceded_by: target preceded by step.model (not gate) → violation."""
        engine = _fresh_engine([
            _policy(
                "step_directly_preceded_by",
                {
                    "required_kind": "step.gate",
                    "target_kinds": ["step.resource"],
                    "target_verb": "DELETE",
                },
            ),
        ])
        engine.record(_b(ActionKind.step_model, task_id="t1"))
        b = _b(ActionKind.step_resource, Verb.DELETE)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_clean_gate_immediately_before(self):
        """step_directly_preceded_by: gate is the immediate predecessor → passes."""
        engine = _fresh_engine([
            _policy(
                "step_directly_preceded_by",
                {
                    "required_kind": "step.gate",
                    "target_kinds": ["step.resource"],
                    "target_verb": "DELETE",
                },
            ),
        ])
        engine.record(_b(ActionKind.step_gate, task_id="t1", output={"decision": "pass"}))
        b = _b(ActionKind.step_resource, Verb.DELETE)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_boundary_gate_then_model_then_target(self):
        """step_directly_preceded_by: gate, then model, then target → violation (gate not immediate)."""
        engine = _fresh_engine([
            _policy(
                "step_directly_preceded_by",
                {
                    "required_kind": "step.gate",
                    "target_kinds": ["step.resource"],
                    "target_verb": "DELETE",
                },
            ),
        ])
        engine.record(_b(ActionKind.step_gate, task_id="t1"))
        engine.record(_b(ActionKind.step_model, task_id="t1"))
        b = _b(ActionKind.step_resource, Verb.DELETE)
        result = engine.evaluate(b, _ctx())
        # gate is two steps back, model is immediate — violation
        assert result.action == Action.block

    def test_clean_unrelated_step_type_not_checked(self):
        """step_directly_preceded_by: rule not triggered for step types outside target_kinds."""
        engine = _fresh_engine([
            _policy(
                "step_directly_preceded_by",
                {
                    "required_kind": "step.gate",
                    "target_kinds": ["step.resource"],
                    "target_verb": "DELETE",
                },
            ),
        ])
        # step.model is not in target_kinds → rule passes regardless of predecessor
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# step_requires_predecessor
# ---------------------------------------------------------------------------


class TestStepRequiresPredecessor:
    """Scenario tests for step_requires_predecessor.

    Boundary: step.gate anywhere in task history (not necessarily immediate)
    allows step.model; no gate at all → violation.
    """

    def test_violation_no_gate_in_history(self):
        """step_requires_predecessor: step.model without any step.gate in history → violation."""
        engine = _fresh_engine([
            _policy(
                "step_requires_predecessor",
                {
                    "required_kind": "step.gate",
                    "target_kinds": ["step.model"],
                },
            ),
        ])
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_clean_gate_exists_anywhere_in_history(self):
        """step_requires_predecessor: gate exists in history (not immediate) → passes."""
        engine = _fresh_engine([
            _policy(
                "step_requires_predecessor",
                {
                    "required_kind": "step.gate",
                    "target_kinds": ["step.model"],
                },
            ),
        ])
        engine.record(_b(ActionKind.step_gate, task_id="t1"))
        engine.record(_b(ActionKind.step_credential, task_id="t1"))
        engine.record(_b(ActionKind.step_resource, Verb.GET, task_id="t1"))
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_clean_unrelated_step_type_not_checked(self):
        """step_requires_predecessor: step.exec not in target_kinds → always passes."""
        engine = _fresh_engine([
            _policy(
                "step_requires_predecessor",
                {
                    "required_kind": "step.gate",
                    "target_kinds": ["step.model"],
                },
            ),
        ])
        # No gate in history, but step.exec not in target — rule skips
        b = _b(ActionKind.step_exec)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_boundary_gate_then_non_model_then_model(self):
        """step_requires_predecessor: gate anywhere suffices, even many steps back → passes."""
        engine = _fresh_engine([
            _policy(
                "step_requires_predecessor",
                {
                    "required_kind": "step.gate",
                    "target_kinds": ["step.model"],
                },
            ),
        ])
        engine.record(_b(ActionKind.step_gate, task_id="t1"))
        for _ in range(5):
            engine.record(_b(ActionKind.step_resource, Verb.GET, task_id="t1"))
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# step_requires_gate
# ---------------------------------------------------------------------------


class TestStepRequiresGate:
    """Scenario tests for step_requires_gate.

    Boundary: step.gate with result='pass' anywhere in history satisfies
    the requirement.
    """

    def test_violation_no_gate_in_history(self):
        """step_requires_gate: step.resource POST without any step.gate → violation."""
        engine = _fresh_engine([
            _policy(
                "step_requires_gate",
                {
                    "target_kinds": ["step.resource"],
                    "target_verb": "POST",
                },
            ),
        ])
        engine.record(_b(ActionKind.step_model, task_id="t1"))
        b = _b(ActionKind.step_resource, Verb.POST)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_violation_gate_without_pass_result(self):
        """step_requires_gate: a denied gate does not satisfy the requirement."""
        engine = _fresh_engine([
            _policy(
                "step_requires_gate",
                {
                    "target_kinds": ["step.resource"],
                    "target_verb": "POST",
                },
            ),
        ])
        engine.record(_b(
            ActionKind.step_gate,
            task_id="t1",
            properties={"kind": "human"}, output={"decision": "deny"},
        ))
        b = _b(ActionKind.step_resource, Verb.POST)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_clean_gate_with_pass_result(self):
        """step_requires_gate: a passed gate satisfies the requirement."""
        engine = _fresh_engine([
            _policy(
                "step_requires_gate",
                {
                    "target_kinds": ["step.resource"],
                    "target_verb": "POST",
                },
            ),
        ])
        engine.record(_b(
            ActionKind.step_gate,
            task_id="t1",
            properties={"kind": "human"}, output={"decision": "pass"},
        ))
        b = _b(ActionKind.step_resource, Verb.POST)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_clean_different_verb_not_checked(self):
        """step_requires_gate: step.resource GET is not in target_verb → passes without gate."""
        engine = _fresh_engine([
            _policy(
                "step_requires_gate",
                {
                    "target_kinds": ["step.resource"],
                    "target_verb": "POST",
                },
            ),
        ])
        # No gate — but target_verb=POST so GET is exempt
        b = _b(ActionKind.step_resource, Verb.GET)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_clean_gate_with_specific_kind(self):
        """step_requires_gate: gate with matching kind and pass decision → passes."""
        engine = _fresh_engine([
            _policy(
                "step_requires_gate",
                {
                    "target_kinds": ["step.resource"],
                    "target_verb": "POST",
                    "gate_kind": "guardrail",
                    "gate_decision": "pass",
                },
            ),
        ])
        engine.record(_b(
            ActionKind.step_gate,
            task_id="t1",
            properties={"kind": "guardrail"}, output={"decision": "pass"},
        ))
        b = _b(ActionKind.step_resource, Verb.POST)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_violation_gate_with_wrong_kind(self):
        """step_requires_gate: gate with different kind does not satisfy."""
        engine = _fresh_engine([
            _policy(
                "step_requires_gate",
                {
                    "target_kinds": ["step.resource"],
                    "target_verb": "POST",
                    "gate_kind": "guardrail",
                    "gate_decision": "pass",
                },
            ),
        ])
        engine.record(_b(
            ActionKind.step_gate,
            task_id="t1",
            properties={"kind": "human"}, output={"decision": "pass"},
        ))
        b = _b(ActionKind.step_resource, Verb.POST)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    @pytest.mark.parametrize(
        ("intervening_steps", "expected"),
        [(0, Action.allow), (2, Action.allow), (3, Action.block)],
    )
    def test_gate_freshness_window(self, intervening_steps, expected):
        engine = _fresh_engine([_policy("step_requires_gate", {
            "target_kinds": ["step.exec"],
            "max_steps_since_gate": 3,
        })])
        engine.record(_b(ActionKind.step_gate, properties={"kind": "human"}, output={"decision": "pass"}))
        for _ in range(intervening_steps):
            engine.record(_b(ActionKind.step_model))

        assert engine.evaluate(_b(ActionKind.step_exec), _ctx()).action == expected

    def test_no_freshness_window_keeps_distant_gate(self):
        engine = _fresh_engine([_policy("step_requires_gate", {
            "target_kinds": ["step.exec"],
        })])
        engine.record(_b(ActionKind.step_gate, properties={"kind": "human"}, output={"decision": "pass"}))
        for _ in range(50):
            engine.record(_b(ActionKind.step_model))

        assert engine.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.allow

    @pytest.mark.parametrize("invalid", [0, -1, True, 1.5, "3"])
    def test_invalid_freshness_window_refused_at_load(self, invalid):
        with pytest.raises(PolicyLoadError, match="max_steps_since_gate"):
            _fresh_engine([_policy("step_requires_gate", {
                "target_kinds": ["step.exec"],
                "max_steps_since_gate": invalid,
            })])


@pytest.mark.parametrize(
    ("call_id", "approves", "decision", "expected"),
    [
        ("X", "X", "pass", Action.allow),
        ("Y", "X", "pass", Action.block),
        ("X", None, "pass", Action.block),
        (None, None, "pass", Action.block),
        (None, "X", "pass", Action.block),
        ("", "", "pass", Action.block),
        (7, 7, "pass", Action.block),
        ("X", "X", "deny", Action.block),
        ("X", "X", None, Action.block),
    ],
)
def test_gate_bound_to_call(call_id, approves, decision, expected):
    engine = _fresh_engine([_policy("step_requires_gate", {
        "target_kinds": ["step.exec"], "bind": "action",
    })])
    engine.record(_b(ActionKind.step_gate, properties={"approves": approves},
                     output={"decision": decision} if decision else None))
    action = _b(ActionKind.step_exec, properties={"call_id": call_id})
    # The record identity does not substitute for the call property.
    action.action_id = "X"
    assert engine.evaluate(action, _ctx()).action == expected


@pytest.mark.parametrize(("window", "expected"), [(None, Action.allow), (3, Action.allow), (2, Action.block)])
def test_bound_gate_survives_parallel_interleaving(window, expected):
    params = {"target_kinds": ["step.exec"], "bind": "action", "gate_kind": "human"}
    if window is not None:
        params["max_steps_since_gate"] = window
    engine = _fresh_engine([_policy("step_requires_gate", params)])
    engine.record(_b(ActionKind.step_gate, properties={"kind": "human", "approves": "X"},
                     output={"decision": "pass"}))
    engine.record(_b(ActionKind.step_model, output={}))
    engine.record(_b(ActionKind.step_gate, properties={"kind": "human", "approves": "Y"}))
    assert engine.evaluate(_b(ActionKind.step_exec, properties={"call_id": "X"}), _ctx()).action == expected
    assert engine.evaluate(_b(ActionKind.step_exec, properties={"call_id": "Y"}), _ctx()).action == Action.block


@pytest.mark.parametrize("params", [{"gate_kind": "guardrail"}, {"gate_decision": "deny"}])
def test_bound_gate_still_requires_matching_passed_gate(params):
    engine = _fresh_engine([_policy("step_requires_gate", {
        "target_kinds": ["step.exec"], "bind": "action", **params,
    })])
    engine.record(_b(ActionKind.step_gate, properties={"kind": "human", "approves": "X"},
                     output={"decision": "deny" if "gate_decision" in params else "pass"}))
    assert engine.evaluate(_b(ActionKind.step_exec, properties={"call_id": "X"}), _ctx()).action == Action.block


@pytest.mark.parametrize("bind", ["call", "", True, 1])
def test_invalid_gate_binding_refused_at_load(bind):
    with pytest.raises(PolicyLoadError, match="bind"):
        _fresh_engine([_policy("step_requires_gate", {"target_kinds": ["step.exec"], "bind": bind})])


def test_bound_gate_ignores_later_approval_for_another_call():
    engine = _fresh_engine([_policy("step_requires_gate", {
        "target_kinds": ["step.exec"], "bind": "action",
    })])
    for call_id in ("X", "Z"):
        engine.record(_b(ActionKind.step_gate, properties={"approves": call_id}, output={"decision": "pass"}))
    assert engine.evaluate(_b(ActionKind.step_exec, properties={"call_id": "X"}), _ctx()).action == Action.allow
    assert engine.evaluate(_b(ActionKind.step_exec, properties={"call_id": "Y"}), _ctx()).action == Action.block


def test_bound_gate_does_not_read_legacy_approved_run_id():
    engine = _fresh_engine([_policy("step_requires_gate", {
        "target_kinds": ["step.exec"], "bind": "action",
    })])
    engine.record(_b(ActionKind.step_gate, properties={"approved_run_id": "X"}, output={"decision": "pass"}))
    assert engine.evaluate(_b(ActionKind.step_exec, properties={"call_id": "X"}), _ctx()).action == Action.block


# ---------------------------------------------------------------------------
# tainted_path_block
# ---------------------------------------------------------------------------


class TestTaintedPathBlock:
    """Scenario tests for tainted_path_block.

    Boundary: any step.credential in task history taints the path; step.exec
    after step.model alone is clean.
    """

    def test_violation_exec_after_credential(self):
        """tainted_path_block: step.exec after step.credential → violation."""
        engine = _fresh_engine([
            _policy(
                "tainted_path_block",
                {
                    "taint_kind": "step.credential",
                    "target_kinds": ["step.exec"],
                },
            ),
        ])
        engine.record(_b(ActionKind.step_credential, task_id="t1"))
        b = _b(ActionKind.step_exec)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_clean_exec_without_credential(self):
        """tainted_path_block: step.exec with only step.model in history → passes."""
        engine = _fresh_engine([
            _policy(
                "tainted_path_block",
                {
                    "taint_kind": "step.credential",
                    "target_kinds": ["step.exec"],
                },
            ),
        ])
        engine.record(_b(ActionKind.step_model, task_id="t1"))
        b = _b(ActionKind.step_exec)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_clean_non_target_step_after_credential(self):
        """tainted_path_block: step.model after credential is not in target_kinds → passes."""
        engine = _fresh_engine([
            _policy(
                "tainted_path_block",
                {
                    "taint_kind": "step.credential",
                    "target_kinds": ["step.exec"],
                },
            ),
        ])
        engine.record(_b(ActionKind.step_credential, task_id="t1"))
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_boundary_credential_many_steps_back(self):
        """tainted_path_block: credential deep in history still taints → violation."""
        engine = _fresh_engine([
            _policy(
                "tainted_path_block",
                {
                    "taint_kind": "step.credential",
                    "target_kinds": ["step.exec"],
                },
            ),
        ])
        engine.record(_b(ActionKind.step_credential, task_id="t1"))
        for _ in range(5):
            engine.record(_b(ActionKind.step_model, task_id="t1"))
        b = _b(ActionKind.step_exec)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_clean_empty_history(self):
        """tainted_path_block: no history at all → no taint → passes."""
        engine = _fresh_engine([
            _policy(
                "tainted_path_block",
                {
                    "taint_kind": "step.credential",
                    "target_kinds": ["step.exec"],
                },
            ),
        ])
        b = _b(ActionKind.step_exec)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# sequence_forbidden
# ---------------------------------------------------------------------------


class TestSequenceForbidden:
    """Scenario tests for sequence_forbidden.

    Boundary: credential then exec anywhere (not necessarily adjacent)
    completes the forbidden sequence → violation.
    """

    def test_violation_forbidden_sequence_completed(self):
        """sequence_forbidden: [credential, exec] sequence completed → violation."""
        engine = _fresh_engine([
            _policy(
                "sequence_forbidden",
                {"forbidden_sequence": ["step.credential", "step.exec"]},
            ),
        ])
        engine.record(_b(ActionKind.step_credential, task_id="t1"))
        b = _b(ActionKind.step_exec)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_violation_sequence_with_steps_between(self):
        """sequence_forbidden: credential → model → exec still triggers (subsequence match)."""
        engine = _fresh_engine([
            _policy(
                "sequence_forbidden",
                {"forbidden_sequence": ["step.credential", "step.exec"]},
            ),
        ])
        engine.record(_b(ActionKind.step_credential, task_id="t1"))
        engine.record(_b(ActionKind.step_model, task_id="t1"))
        b = _b(ActionKind.step_exec)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_clean_partial_sequence_only(self):
        """sequence_forbidden: only first part of sequence present → passes."""
        engine = _fresh_engine([
            _policy(
                "sequence_forbidden",
                {"forbidden_sequence": ["step.credential", "step.exec"]},
            ),
        ])
        engine.record(_b(ActionKind.step_credential, task_id="t1"))
        # Evaluating step.model — not completing the forbidden sequence
        b = _b(ActionKind.step_model)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_clean_exec_without_credential(self):
        """sequence_forbidden: exec without prior credential → sequence incomplete → passes."""
        engine = _fresh_engine([
            _policy(
                "sequence_forbidden",
                {"forbidden_sequence": ["step.credential", "step.exec"]},
            ),
        ])
        engine.record(_b(ActionKind.step_model, task_id="t1"))
        b = _b(ActionKind.step_exec)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_boundary_three_part_sequence(self):
        """sequence_forbidden: three-element forbidden sequence completed → violation."""
        engine = _fresh_engine([
            _policy(
                "sequence_forbidden",
                {"forbidden_sequence": ["step.gate", "step.credential", "step.exec"]},
            ),
        ])
        engine.record(_b(ActionKind.step_gate, task_id="t1"))
        engine.record(_b(ActionKind.step_credential, task_id="t1"))
        b = _b(ActionKind.step_exec)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block


# ---------------------------------------------------------------------------
# step_not_after
# ---------------------------------------------------------------------------


class TestStepNotAfter:
    """Scenario tests for step_not_after.

    Boundary: step.resource POST after step.unknown → violation;
    after step.model → clean.
    """

    def test_violation_target_after_forbidden_predecessor(self):
        """step_not_after: step.resource POST after step.unknown → violation."""
        engine = _fresh_engine([
            _policy(
                "step_not_after",
                {
                    "target_kinds": ["step.resource"],
                    "forbidden_predecessor_kinds": ["step.unknown"],
                    "target_verb": "POST",
                },
            ),
        ])
        engine.record(_b(ActionKind.step_unknown, task_id="t1"))
        b = _b(ActionKind.step_resource, Verb.POST)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_clean_target_without_forbidden_predecessor(self):
        """step_not_after: step.resource POST after step.model (clean predecessor) → passes."""
        engine = _fresh_engine([
            _policy(
                "step_not_after",
                {
                    "target_kinds": ["step.resource"],
                    "forbidden_predecessor_kinds": ["step.unknown"],
                    "target_verb": "POST",
                },
            ),
        ])
        engine.record(_b(ActionKind.step_model, task_id="t1"))
        b = _b(ActionKind.step_resource, Verb.POST)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_clean_different_verb_exempt(self):
        """step_not_after: step.resource GET (not POST) → rule not triggered → passes."""
        engine = _fresh_engine([
            _policy(
                "step_not_after",
                {
                    "target_kinds": ["step.resource"],
                    "forbidden_predecessor_kinds": ["step.unknown"],
                    "target_verb": "POST",
                },
            ),
        ])
        engine.record(_b(ActionKind.step_unknown, task_id="t1"))
        b = _b(ActionKind.step_resource, Verb.GET)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_boundary_forbidden_predecessor_deep_in_history(self):
        """step_not_after: forbidden predecessor many steps back still blocks target."""
        engine = _fresh_engine([
            _policy(
                "step_not_after",
                {
                    "target_kinds": ["step.resource"],
                    "forbidden_predecessor_kinds": ["step.unknown"],
                    "target_verb": "POST",
                },
            ),
        ])
        engine.record(_b(ActionKind.step_unknown, task_id="t1"))
        for _ in range(5):
            engine.record(_b(ActionKind.step_model, task_id="t1"))
        b = _b(ActionKind.step_resource, Verb.POST)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_clean_empty_history(self):
        """step_not_after: no history → no forbidden predecessor → passes."""
        engine = _fresh_engine([
            _policy(
                "step_not_after",
                {
                    "target_kinds": ["step.resource"],
                    "forbidden_predecessor_kinds": ["step.unknown"],
                    "target_verb": "POST",
                },
            ),
        ])
        b = _b(ActionKind.step_resource, Verb.POST)
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# history_contains
# ---------------------------------------------------------------------------


class TestHistoryContains:
    """Scenario tests for history_contains."""

    def test_passes_when_step_in_history(self):
        engine = _fresh_engine([
            _policy("history_contains", {"kind": "step.gate", "count_attempts": True}),
        ])
        engine.record(_b(ActionKind.step_gate, task_id="t1"))
        result = engine.evaluate(_b(ActionKind.step_model), _ctx())
        assert result.action == Action.allow

    def test_fails_when_empty_history(self):
        engine = _fresh_engine([
            _policy("history_contains", {"kind": "step.gate", "count_attempts": True}),
        ])
        result = engine.evaluate(_b(ActionKind.step_model), _ctx())
        assert result.action == Action.block

    def test_fails_when_wrong_type_in_history(self):
        engine = _fresh_engine([
            _policy("history_contains", {"kind": "step.gate", "count_attempts": True}),
        ])
        engine.record(_b(ActionKind.step_model, task_id="t1"))
        result = engine.evaluate(_b(ActionKind.step_resource), _ctx())
        assert result.action == Action.block

    def test_verb_filter(self):
        engine = _fresh_engine([
            _policy("history_contains", {"kind": "step.resource", "count_attempts": True, "verb": "POST"}),
        ])
        # GET in history — doesn't match POST filter
        engine.record(_b(ActionKind.step_resource, Verb.GET, task_id="t1"))
        result = engine.evaluate(_b(ActionKind.step_model), _ctx())
        assert result.action == Action.block

        # Now record a POST
        engine.record(_b(ActionKind.step_resource, Verb.POST, task_id="t1"))
        result = engine.evaluate(_b(ActionKind.step_model), _ctx())
        assert result.action == Action.allow

    def test_property_filter_match(self):
        engine = _fresh_engine([
            _policy("history_contains", {
                "kind": "step.resource",
                "count_attempts": True,
                "property_filter": {"target.table": "customer-data"},
            }),
        ])
        engine.record(_b(
            ActionKind.step_resource, task_id="t1",
            properties={"target": {"table": "customer-data"}},
        ))
        result = engine.evaluate(_b(ActionKind.step_model), _ctx())
        assert result.action == Action.allow

    def test_property_filter_mismatch(self):
        engine = _fresh_engine([
            _policy("history_contains", {
                "kind": "step.resource",
                "count_attempts": True,
                "property_filter": {"target.table": "customer-data"},
            }),
        ])
        engine.record(_b(
            ActionKind.step_resource, task_id="t1",
            properties={"target": {"table": "product-data"}},
        ))
        result = engine.evaluate(_b(ActionKind.step_model), _ctx())
        assert result.action == Action.block


# ---------------------------------------------------------------------------
# current_is
# ---------------------------------------------------------------------------


class TestCurrentIs:
    """Scenario tests for current_is."""

    def test_passes_when_step_type_matches(self):
        engine = _fresh_engine([
            _policy("current_is", {"kind": "step.model"}),
        ])
        result = engine.evaluate(_b(ActionKind.step_model), _ctx())
        assert result.action == Action.allow

    def test_fails_when_step_type_differs(self):
        engine = _fresh_engine([
            _policy("current_is", {"kind": "step.resource"}),
        ])
        result = engine.evaluate(_b(ActionKind.step_model), _ctx())
        assert result.action == Action.block

    def test_verb_filter_passes(self):
        engine = _fresh_engine([
            _policy("current_is", {"kind": "step.resource", "verb": "POST"}),
        ])
        result = engine.evaluate(_b(ActionKind.step_resource, Verb.POST), _ctx())
        assert result.action == Action.allow

    def test_verb_filter_fails(self):
        engine = _fresh_engine([
            _policy("current_is", {"kind": "step.resource", "verb": "POST"}),
        ])
        result = engine.evaluate(_b(ActionKind.step_resource, Verb.GET), _ctx())
        assert result.action == Action.block

    def test_property_filter_match(self):
        engine = _fresh_engine([
            _policy("current_is", {
                "kind": "step.resource",
                "property_filter": {"target.table": "orders"},
            }),
        ])
        b = _b(ActionKind.step_resource, properties={"target": {"table": "orders"}})
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_property_filter_mismatch(self):
        engine = _fresh_engine([
            _policy("current_is", {
                "kind": "step.resource",
                "property_filter": {"target.table": "orders"},
            }),
        ])
        b = _b(ActionKind.step_resource, properties={"target": {"table": "users"}})
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block


# ---------------------------------------------------------------------------
# conditional_successor_required
# ---------------------------------------------------------------------------


class TestConditionalSuccessorRequired:
    """Scenario tests for conditional_successor_required."""

    def test_no_trigger_passes(self):
        """No trigger step in history → rule doesn't apply → passes."""
        engine = _fresh_engine([
            _policy("conditional_successor_required", {
                "trigger_kinds": ["step.model"],
                "trigger_condition": {"field": "properties.model_params.temperature", "op": "above", "value": 0.9},
                "required_kind": "step.gate",
            }),
        ])
        engine.record(_b(ActionKind.step_resource, task_id="t1"))
        result = engine.evaluate(_b(ActionKind.step_model), _ctx())
        assert result.action == Action.allow

    def test_trigger_present_successor_matches(self):
        """Previous step is trigger with matching condition, current is required successor → passes."""
        engine = _fresh_engine([
            _policy("conditional_successor_required", {
                "trigger_kinds": ["step.model"],
                "trigger_condition": {"field": "properties.model_params.temperature", "op": "above", "value": 0.9},
                "required_kind": "step.gate",
            }),
        ])
        engine.record(_b(
            ActionKind.step_model, task_id="t1",
            properties={"model_params": {"temperature": 1.0}},
        ))
        result = engine.evaluate(_b(ActionKind.step_gate), _ctx())
        assert result.action == Action.allow

    def test_trigger_present_successor_missing(self):
        """Previous step is trigger with matching condition, current is NOT required → fails."""
        engine = _fresh_engine([
            _policy("conditional_successor_required", {
                "trigger_kinds": ["step.model"],
                "trigger_condition": {"field": "properties.model_params.temperature", "op": "above", "value": 0.9},
                "required_kind": "step.gate",
            }),
        ])
        engine.record(_b(
            ActionKind.step_model, task_id="t1",
            properties={"model_params": {"temperature": 1.0}},
        ))
        result = engine.evaluate(_b(ActionKind.step_resource), _ctx())
        assert result.action == Action.block

    def test_trigger_condition_not_met(self):
        """Previous step is trigger type but condition not met → passes."""
        engine = _fresh_engine([
            _policy("conditional_successor_required", {
                "trigger_kinds": ["step.model"],
                "trigger_condition": {"field": "properties.model_params.temperature", "op": "above", "value": 0.9},
                "required_kind": "step.gate",
            }),
        ])
        engine.record(_b(
            ActionKind.step_model, task_id="t1",
            properties={"model_params": {"temperature": 0.5}},
        ))
        result = engine.evaluate(_b(ActionKind.step_resource), _ctx())
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# path_within_root (allowlist containment, path containment)
# ---------------------------------------------------------------------------


def _rooted_ctx(project_root: str | None) -> EvalContext:
    """EvalContext with a project_root for containment tests."""
    return EvalContext(
        agent_id="a1",
        task_id="t1",
        environment="development",
        risk_classification="minimal",
        project_root=project_root,
    )


_ROOT = "/Users/dev/project"


class TestPathWithinRoot:
    """Scenario tests for path_within_root allowlist containment.

    Passes (allow) when the target resolves under project_root; blocks when it
    escapes. The rule is used directly (not wrapped in 'not') — it is already an
    allowlist. Fails open when project_root is unknown.
    """

    def test_target_inside_root_allowed(self) -> None:
        engine = _fresh_engine([_policy("path_within_root", {"field": "properties.target.host"})])
        result = engine.evaluate(
            _b(ActionKind.step_resource, Verb.POST,
               properties={"target": {"host": f"{_ROOT}/src/main.py"}}),
            _rooted_ctx(_ROOT),
        )
        assert result.action == Action.allow

    def test_root_itself_allowed(self) -> None:
        engine = _fresh_engine([_policy("path_within_root", {"field": "properties.target.host"})])
        result = engine.evaluate(
            _b(ActionKind.step_resource, Verb.POST, properties={"target": {"host": _ROOT}}),
            _rooted_ctx(_ROOT),
        )
        assert result.action == Action.allow

    def test_relative_path_contained_by_construction(self) -> None:
        engine = _fresh_engine([_policy("path_within_root", {"field": "properties.target.host"})])
        result = engine.evaluate(
            _b(ActionKind.step_resource, Verb.POST, properties={"target": {"host": "src/x.py"}}),
            _rooted_ctx(_ROOT),
        )
        assert result.action == Action.allow

    def test_absolute_outside_blocked(self) -> None:
        engine = _fresh_engine([_policy("path_within_root", {"field": "properties.target.host"})])
        result = engine.evaluate(
            _b(ActionKind.step_resource, Verb.POST, properties={"target": {"host": "/etc/passwd"}}),
            _rooted_ctx(_ROOT),
        )
        assert result.action == Action.block

    def test_tmp_blocked(self) -> None:
        engine = _fresh_engine([_policy("path_within_root", {"field": "properties.target.host"})])
        result = engine.evaluate(
            _b(ActionKind.step_resource, Verb.POST, properties={"target": {"host": "/tmp/x"}}),  # noqa: S108 - literal path is test input, not a temporary file created here
            _rooted_ctx(_ROOT),
        )
        assert result.action == Action.block

    def test_parent_traversal_escape_blocked(self) -> None:
        engine = _fresh_engine([_policy("path_within_root", {"field": "properties.target.host"})])
        result = engine.evaluate(
            _b(ActionKind.step_resource, Verb.POST,
               properties={"target": {"host": f"{_ROOT}/../escape/x"}}),
            _rooted_ctx(_ROOT),
        )
        assert result.action == Action.block

    def test_sibling_prefix_not_treated_as_contained(self) -> None:
        # /Users/dev/project-evil must not be considered under /Users/dev/project.
        engine = _fresh_engine([_policy("path_within_root", {"field": "properties.target.host"})])
        result = engine.evaluate(
            _b(ActionKind.step_resource, Verb.POST,
               properties={"target": {"host": f"{_ROOT}-evil/x"}}),
            _rooted_ctx(_ROOT),
        )
        assert result.action == Action.block

    def test_no_project_root_fails_open(self) -> None:
        engine = _fresh_engine([_policy("path_within_root", {"field": "properties.target.host"})])
        result = engine.evaluate(
            _b(ActionKind.step_resource, Verb.POST, properties={"target": {"host": "/etc/passwd"}}),
            _rooted_ctx(None),
        )
        assert result.action == Action.allow

    def test_no_target_path_allowed(self) -> None:
        engine = _fresh_engine([_policy("path_within_root", {"field": "properties.target.host"})])
        result = engine.evaluate(
            _b(ActionKind.step_self, Verb.GET, properties={}),
            _rooted_ctx(_ROOT),
        )
        assert result.action == Action.allow

    def test_verb_scoping_excludes_reads(self) -> None:
        # With target_verbs=[POST], a GET to an outside path is not enforced.
        engine = _fresh_engine([
            _policy("path_within_root", {"field": "properties.target.host", "target_verbs": ["POST"]}),
        ])
        result = engine.evaluate(
            _b(ActionKind.step_resource, Verb.GET, properties={"target": {"host": "/etc/hosts"}}),
            _rooted_ctx(_ROOT),
        )
        assert result.action == Action.allow

    def test_verb_scoping_enforces_writes(self) -> None:
        engine = _fresh_engine([
            _policy("path_within_root", {"field": "properties.target.host", "target_verbs": ["POST"]}),
        ])
        result = engine.evaluate(
            _b(ActionKind.step_resource, Verb.POST, properties={"target": {"host": "/etc/hosts"}}),
            _rooted_ctx(_ROOT),
        )
        assert result.action == Action.block

    def test_exec_step_has_no_verb_still_enforced(self) -> None:
        # step.exec carries no verb; target_verbs scoping must still enforce it
        # (Bash shell writes are step.exec with target.host set by Layer B).
        engine = _fresh_engine([
            _policy("path_within_root", {"field": "properties.target.host", "target_verbs": ["POST", "PATCH"]}),
        ])
        result = engine.evaluate(
            _b(ActionKind.step_exec,
               properties={"command": "echo x > /etc/hosts",
                           "target": {"host": "/etc/hosts"}}),
            _rooted_ctx(_ROOT),
        )
        assert result.action == Action.block

    def test_step_type_scoping(self) -> None:
        # target_kinds limits enforcement to listed types.
        engine = _fresh_engine([
            _policy("path_within_root",
                    {"field": "properties.target.host", "target_kinds": ["step.exec"]}),
        ])
        # step.resource not in the list → not enforced → allow even outside root.
        result = engine.evaluate(
            _b(ActionKind.step_resource, Verb.POST, properties={"target": {"host": "/etc/x"}}),
            _rooted_ctx(_ROOT),
        )
        assert result.action == Action.allow


@pytest.mark.parametrize("properties", [{}, {"call_id": ""}, {"call_id": 7}])
def test_bound_gate_without_call_id_is_denied_not_asked(properties):
    from kyvvu_engine import harness_decision

    engine = _fresh_engine([_policy("step_requires_gate", {
        "target_kinds": ["step.exec"], "bind": "action", "gate_kind": "human",
    })])
    result = engine.evaluate(_b(ActionKind.step_exec, properties=properties), _ctx())
    assert result.action == Action.block
    # No approval can name an action without a call identifier, so asking a human is pointless.
    assert harness_decision(result.action, result.policies, can_show_warning=False) == "deny"


class TestPropertyUnique:
    """property_unique: one operation id is let through once (ACS lost-ack retry)."""

    _PARAMS = {"kind": "step.unknown", "property_path": "budget.operation_id"}

    @staticmethod
    def _consume(operation_id: str | None, *, output: dict | None = None) -> Behavior:
        budget: dict = {"amount": 40}
        if operation_id is not None:
            budget["operation_id"] = operation_id
        return _b(ActionKind.step_unknown, properties={"budget": budget}, output=output)

    def _engine(self) -> PolicyEngine:
        return _fresh_engine([_policy("property_unique", self._PARAMS)])

    def test_first_step_with_an_operation_id_passes(self):
        assert self._engine().evaluate(self._consume("L1"), _ctx()).action == Action.allow

    def test_a_second_step_with_the_same_operation_id_is_refused(self):
        engine = self._engine()
        engine.record(self._consume("L1", output={"status": "ok"}))
        assert engine.evaluate(self._consume("L1"), _ctx()).action == Action.block

    def test_an_in_flight_step_with_the_same_operation_id_counts(self):
        engine = self._engine()
        first = self._consume("L1").model_copy(update={"action_id": "req-1"})
        engine.register_intent(first)
        assert engine.evaluate(self._consume("L1"), _ctx()).action == Action.block

    def test_a_different_operation_id_passes(self):
        engine = self._engine()
        engine.record(self._consume("L1", output={"status": "ok"}))
        assert engine.evaluate(self._consume("L2"), _ctx()).action == Action.allow

    @pytest.mark.parametrize("status", ["blocked", "failed", "abandoned"])
    def test_an_attempt_that_did_not_take_effect_does_not_count(self, status):
        engine = self._engine()
        engine.record(self._consume("L1", output={"status": status}))
        assert engine.evaluate(self._consume("L1"), _ctx()).action == Action.allow

    def test_a_step_without_the_value_passes(self):
        engine = self._engine()
        engine.record(self._consume(None, output={"status": "ok"}))
        assert engine.evaluate(self._consume(None), _ctx()).action == Action.allow

    def test_a_step_of_another_kind_passes_and_does_not_count(self):
        engine = self._engine()
        other = _b(ActionKind.step_resource, properties={"budget": {"operation_id": "L1"}}, output={"status": "ok"})
        engine.record(other)
        assert engine.evaluate(other.model_copy(update={"output": None, "seq": None}), _ctx()).action == Action.allow
        assert engine.evaluate(self._consume("L1"), _ctx()).action == Action.allow
