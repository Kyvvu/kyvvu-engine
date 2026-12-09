"""A recorded blocked step in path history.

A policy block never ends the task: the blocked step is recorded with
``output.status == "blocked"`` and the task stays open. The path rules must
therefore read a history that contains blocked attempts. The contract:

* a blocked step counts as an **attempt** for taint, sequence and count rules;
* a blocked step never **satisfies** a requirement (a blocked gate is not an
  approval) and is looked past when finding an immediate predecessor.
"""
from __future__ import annotations

from datetime import datetime, timezone

from kyvvu_engine import PolicyEngine
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext, Verb

_BLOCKED = {"status": "blocked", "error": "blocked by policy"}


def _b(
    step_type: ActionKind,
    verb: Verb | None = None,
    *,
    properties: dict | None = None,
    output: dict | None = None,
) -> Behavior:
    return Behavior(
        agent_id="agent-1",
        task_id="task-1",
        timestamp=datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc),
        kind=step_type,
        verb=verb,
        step_name=step_type.value.replace(".", "_"),
        properties=properties or {},
        output=output,
    )


def _ctx() -> EvalContext:
    return EvalContext(agent_id="agent-1", task_id="exec-1", environment="production")


def _engine(rule_type: str, params: dict) -> PolicyEngine:
    engine = PolicyEngine()
    engine.load_policies([{
        "id": 1,
        "name": "p",
        "enforcement_point": "step_execution",
        "rule_type": rule_type,
        "params": params,
        "severity": "critical",
        "enabled": True,
    }])
    return engine


_PASS_GATE = {"kind": "human"}
_PASSED = {"decision": "pass", "status": "success"}


class TestStepRequiresGate:
    _params = {"target_kinds": ["step.exec"], "gate_kind": "human"}

    def test_gate_then_retry_after_a_block_is_allowed(self) -> None:
        e = _engine("step_requires_gate", self._params)
        assert e.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.block
        e.record(_b(ActionKind.step_exec, output=_BLOCKED))
        e.record(_b(ActionKind.step_gate, properties=_PASS_GATE, output=_PASSED))
        assert e.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.allow

    def test_a_blocked_gate_is_not_an_approval(self) -> None:
        e = _engine("step_requires_gate", self._params)
        e.record(_b(ActionKind.step_gate, properties=_PASS_GATE, output=_BLOCKED))
        assert e.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.block

    def test_blocked_attempt_uses_up_freshness_window(self) -> None:
        e = _engine("step_requires_gate", {**self._params, "max_steps_since_gate": 2})
        e.record(_b(ActionKind.step_gate, properties=_PASS_GATE, output=_PASSED))
        e.record(_b(ActionKind.step_exec, output=_BLOCKED))
        assert e.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.allow
        e.record(_b(ActionKind.step_exec, output=_BLOCKED))
        assert e.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.block


class TestStepDirectlyPrecededBy:
    _params = {"required_kind": "step.gate", "target_kinds": ["step.exec"]}

    def test_a_blocked_attempt_between_gate_and_retry_is_looked_past(self) -> None:
        e = _engine("step_directly_preceded_by", self._params)
        e.record(_b(ActionKind.step_gate, properties=_PASS_GATE, output=_PASSED))
        e.record(_b(ActionKind.step_exec, output=_BLOCKED))
        assert e.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.allow

    def test_a_blocked_gate_is_not_a_predecessor(self) -> None:
        e = _engine("step_directly_preceded_by", self._params)
        e.record(_b(ActionKind.step_gate, output=_BLOCKED))
        assert e.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.block

    def test_only_a_blocked_attempt_in_history_blocks(self) -> None:
        e = _engine("step_directly_preceded_by", self._params)
        e.record(_b(ActionKind.step_exec, output=_BLOCKED))
        assert e.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.block


class TestStepRequiresPredecessor:
    _params = {"required_kind": "step.gate", "target_kinds": ["step.exec"]}

    def test_a_blocked_gate_is_not_a_predecessor(self) -> None:
        e = _engine("step_requires_predecessor", self._params)
        e.record(_b(ActionKind.step_gate, output=_BLOCKED))
        assert e.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.block

    def test_a_passed_gate_before_a_block_still_counts(self) -> None:
        e = _engine("step_requires_predecessor", self._params)
        e.record(_b(ActionKind.step_gate))
        e.record(_b(ActionKind.step_exec, output=_BLOCKED))
        assert e.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.allow


class TestSequenceForbidden:
    _params = {"forbidden_sequence": ["step.credential", "step.exec"]}

    def test_a_blocked_attempt_still_counts_towards_the_sequence(self) -> None:
        e = _engine("sequence_forbidden", self._params)
        e.record(_b(ActionKind.step_credential, Verb.GET, output=_BLOCKED))
        assert e.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.block

    def test_the_path_before_a_block_is_still_seen_after_it(self) -> None:
        e = _engine("sequence_forbidden", self._params)
        e.record(_b(ActionKind.step_credential, Verb.GET))
        e.record(_b(ActionKind.step_model, None, output=_BLOCKED))
        assert e.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.block


class TestTaintedPathBlock:
    _params = {"taint_kind": "step.credential", "target_kinds": ["step.exec"]}

    def test_taint_recorded_before_a_block_still_applies_after_it(self) -> None:
        e = _engine("tainted_path_block", self._params)
        e.record(_b(ActionKind.step_credential, Verb.GET))
        e.record(_b(ActionKind.step_model, None, output=_BLOCKED))
        assert e.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.block

    def test_a_blocked_taint_step_still_taints(self) -> None:
        e = _engine("tainted_path_block", self._params)
        e.record(_b(ActionKind.step_credential, Verb.GET, output=_BLOCKED))
        assert e.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.block

    def test_closing_the_task_is_what_clears_the_taint(self) -> None:
        e = _engine("tainted_path_block", self._params)
        e.record(_b(ActionKind.step_credential, Verb.GET))
        e.end_task("task-1")
        assert e.evaluate(_b(ActionKind.step_exec), _ctx()).action == Action.allow
