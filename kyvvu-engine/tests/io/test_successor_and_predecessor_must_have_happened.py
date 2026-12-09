"""A successor or predecessor must have happened, and a gate counts only if it passed.

``conditional_successor_required`` and ``step_directly_preceded_by`` both read
"the previous step". These traces drive the runner the way an integration
does -- ``evaluate()`` registers an open intent, ``record()`` settles it, a
block records the blocked attempt -- so the history each rule sees has the
real shape of pending, denied, blocked and completed steps.

Google Python Style Guide: https://google.github.io/styleguide/pyguide.html
"""

from __future__ import annotations

from typing import Any

import pytest

from kyvvu_engine.io.exceptions import KyvvuBlockedError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.rules import RuleContext
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext, Verb
from tests._lifecycle import start_task
from tests.fixture_policies import load_fixture_policies

_EXTERNAL = {"target": {"trust": "external", "host": "example.org"}}

#: The issue's example: after an external read, the next step must be a gate.
_GATE_AFTER_EXTERNAL_READ = "gate after external read"

#: A gate that happened but did not pass, in each shape an integration
#: records one: an explicit deny, the decorator's failed ``GateDenied``, and
#: a completed gate that recorded no decision at all.
_UNPASSED_GATE_OUTPUTS = [
    pytest.param({"status": "success", "decision": "deny"}, id="denied"),
    pytest.param(
        {"status": "failed", "decision": "deny", "error": "GateDenied"},
        id="denied-by-exception",
    ),
    pytest.param({"status": "success"}, id="no-decision"),
]


def _policy(name: str, rule_type: str, params: dict[str, Any]) -> dict[str, Any]:
    """Build one critical ``step_execution`` policy."""
    return {
        "name": name,
        "enforcement_point": "step_execution",
        "rule_type": rule_type,
        "params": params,
        "severity": "critical",
        "enabled": True,
    }


def _successor_policy(required_kind: str = "step.gate") -> dict[str, Any]:
    """After an external ``step.resource``, the next step must be *required_kind*."""
    return _policy(_GATE_AFTER_EXTERNAL_READ, "conditional_successor_required", {
        "trigger_kinds": ["step.resource"],
        "trigger_condition": {
            "field": "properties.target.trust", "op": "equals", "value": "external",
        },
        "required_kind": required_kind,
    })


def _predecessor_policy(required_kind: str = "step.gate") -> dict[str, Any]:
    """Every ``step.exec`` must be immediately preceded by *required_kind*."""
    return _policy("exec needs an immediate predecessor", "step_directly_preceded_by", {
        "required_kind": required_kind,
        "target_kinds": ["step.exec"],
    })


def _runner(*policies: dict[str, Any]) -> KyvvuRunner:
    """Return an offline runner with ``task-1`` open."""
    runner = KyvvuRunner(settings=KyvvuSettings(
        policies=list(policies),
        log_location="none",
        incident_location="none",
        sweep_enabled=False,
    ))
    start_task(runner, "task-1", agent_id="agent-1")
    return runner


def _context() -> EvalContext:
    return EvalContext(agent_id="agent-1", task_id="task-1", environment="development")


def _step(
    kind: ActionKind,
    action_id: str,
    *,
    verb: Verb | None = None,
    properties: dict[str, Any] | None = None,
) -> Behavior:
    return Behavior(
        agent_id="agent-1",
        task_id="task-1",
        action_id=action_id,
        kind=kind,
        step_name=kind.value,
        verb=verb,
        properties=properties or {},
    )


def _external_read(action_id: str = "external-read") -> Behavior:
    return _step(ActionKind.step_resource, action_id, verb=Verb.GET, properties=_EXTERNAL)


def _gate(action_id: str) -> Behavior:
    return _step(ActionKind.step_gate, action_id, properties={"kind": "human"})


def _complete(
    runner: KyvvuRunner, intended: Behavior, output: dict[str, Any] | None = None,
) -> Behavior:
    """Evaluate *intended* (allowed), then record its outcome."""
    assert runner.evaluate(intended, _context()).action == Action.allow
    if output is None:
        output = {"status": "success"}
        if intended.kind is ActionKind.step_gate:
            output["decision"] = "pass"
    return runner.record(intended.model_copy(update={"output": output}))


def _violations(runner: KyvvuRunner, intended: Behavior) -> dict[str, bool]:
    """Evaluate a step that must be blocked; return each policy's verdict."""
    with pytest.raises(KyvvuBlockedError) as caught:
        runner.evaluate(intended, _context())
    assert caught.value.result.action == Action.block
    return {policy.name: policy.violated for policy in caught.value.result.policies}


def _allowed(runner: KyvvuRunner, intended: Behavior) -> bool:
    return runner.evaluate(intended, _context()).action == Action.allow


# ---------------------------------------------------------------------------
# conditional_successor_required
# ---------------------------------------------------------------------------


class TestConditionalSuccessorGate:
    """The issue's trace: external read, a gate, then ``curl ... | sh``."""

    def test_pending_gate_does_not_discharge_the_obligation(self) -> None:
        runner = _runner(_successor_policy())
        _complete(runner, _external_read())
        assert _allowed(runner, _gate("gate-proposed"))

        assert _violations(runner, _step(ActionKind.step_exec, "curl-sh")) == {
            _GATE_AFTER_EXTERNAL_READ: True,
        }

    @pytest.mark.parametrize("output", _UNPASSED_GATE_OUTPUTS)
    def test_gate_that_did_not_pass_does_not_discharge_the_obligation(
        self, output: dict[str, Any],
    ) -> None:
        runner = _runner(_successor_policy())
        _complete(runner, _external_read())
        _complete(runner, _gate("gate-answered"), output)

        assert _violations(runner, _step(ActionKind.step_exec, "curl-sh")) == {
            _GATE_AFTER_EXTERNAL_READ: True,
        }

    def test_passed_gate_discharges_the_obligation(self) -> None:
        runner = _runner(_successor_policy())
        _complete(runner, _external_read())
        _complete(runner, _gate("gate-approved"))

        assert _allowed(runner, _step(ActionKind.step_exec, "curl-sh"))

    def test_new_gate_after_a_deny_may_be_requested_and_then_discharges(self) -> None:
        runner = _runner(_successor_policy())
        _complete(runner, _external_read())
        _complete(runner, _gate("gate-denied"), {"status": "success", "decision": "deny"})

        # The trigger is still the previous step, so a second gate is exactly
        # the successor the policy asks for.
        _complete(runner, _gate("gate-retried"))
        assert _allowed(runner, _step(ActionKind.step_exec, "curl-sh"))

    def test_deny_after_a_passed_gate_does_not_reinstate_the_obligation(self) -> None:
        # The pass discharged the obligation; "this action needs a passing
        # gate" is step_directly_preceded_by's and step_requires_gate's job.
        runner = _runner(_successor_policy())
        _complete(runner, _external_read())
        _complete(runner, _gate("gate-approved"))
        _complete(runner, _gate("gate-denied"), {"status": "success", "decision": "deny"})

        assert _allowed(runner, _step(ActionKind.step_exec, "curl-sh"))

    def test_blocked_trigger_creates_no_obligation(self) -> None:
        reads_need_a_gate = _policy("reads need a gate", "step_requires_gate", {
            "target_kinds": ["step.resource"],
        })
        runner = _runner(_successor_policy(), reads_need_a_gate)

        assert _violations(runner, _external_read()) == {
            _GATE_AFTER_EXTERNAL_READ: False,
            "reads need a gate": True,
        }
        # The read never happened, so nothing it returned can reach the exec.
        assert _allowed(runner, _step(ActionKind.step_exec, "exec-after-blocked-read"))

    def test_open_intent_trigger_creates_no_obligation(self) -> None:
        runner = _runner(_successor_policy())
        assert _allowed(runner, _external_read("slow-read"))

        # Proposed in parallel with the pending read, before it returned.
        assert _allowed(runner, _step(ActionKind.step_exec, "exec-beside-open-read"))


class TestConditionalSuccessorNonGate:
    """A non-gate ``required_kind`` must itself have completed."""

    def test_open_successor_intent_does_not_discharge_the_obligation(self) -> None:
        runner = _runner(_successor_policy("step.model"))
        _complete(runner, _external_read())
        assert _allowed(runner, _step(ActionKind.step_model, "model-in-flight"))

        assert _violations(runner, _step(ActionKind.step_exec, "exec")) == {
            _GATE_AFTER_EXTERNAL_READ: True,
        }

    def test_failed_successor_does_not_discharge_the_obligation(self) -> None:
        runner = _runner(_successor_policy("step.model"))
        _complete(runner, _external_read())
        _complete(runner, _step(ActionKind.step_model, "model-failed"), {
            "status": "failed", "error": "timeout",
        })

        assert _violations(runner, _step(ActionKind.step_exec, "exec")) == {
            _GATE_AFTER_EXTERNAL_READ: True,
        }

    def test_completed_successor_discharges_the_obligation(self) -> None:
        runner = _runner(_successor_policy("step.model"))
        _complete(runner, _external_read())
        _complete(runner, _step(ActionKind.step_model, "model-done"))

        assert _allowed(runner, _step(ActionKind.step_exec, "exec"))


# ---------------------------------------------------------------------------
# step_directly_preceded_by
# ---------------------------------------------------------------------------


class TestDirectlyPrecededByGate:
    """With ``required_kind: step.gate``, the predecessor must be a passed gate.

    The predecessor is the most recent step that happened. A gate that
    happened and did not pass is that predecessor, and refuses the target; it
    is not looked past, unlike in ``conditional_successor_required``.
    """

    @pytest.mark.parametrize("output", _UNPASSED_GATE_OUTPUTS)
    def test_gate_that_did_not_pass_does_not_satisfy_it(self, output: dict[str, Any]) -> None:
        runner = _runner(_predecessor_policy())
        _complete(runner, _gate("gate-answered"), output)

        assert _violations(runner, _step(ActionKind.step_exec, "target")) == {
            "exec needs an immediate predecessor": True,
        }

    def test_passed_gate_satisfies_it(self) -> None:
        runner = _runner(_predecessor_policy())
        _complete(runner, _gate("gate-approved"))

        assert _allowed(runner, _step(ActionKind.step_exec, "target"))

    def test_passed_gate_after_a_denied_one_satisfies_it(self) -> None:
        runner = _runner(_predecessor_policy())
        _complete(runner, _gate("gate-denied"), {"status": "success", "decision": "deny"})
        _complete(runner, _gate("gate-retried"))

        assert _allowed(runner, _step(ActionKind.step_exec, "target"))

    def test_denied_gate_after_a_passed_one_withdraws_the_approval(self) -> None:
        # The deny happened, so it is the immediate predecessor: it is not
        # looked past to reach the earlier approval.
        runner = _runner(_predecessor_policy())
        _complete(runner, _gate("gate-approved"))
        _complete(runner, _gate("gate-denied"), {"status": "success", "decision": "deny"})

        assert _violations(runner, _step(ActionKind.step_exec, "target")) == {
            "exec needs an immediate predecessor": True,
        }

    def test_completed_gate_without_a_decision_after_a_passed_one_blocks(self) -> None:
        runner = _runner(_predecessor_policy())
        _complete(runner, _gate("gate-approved"))
        _complete(runner, _gate("gate-undecided"), {"status": "success"})

        assert _violations(runner, _step(ActionKind.step_exec, "target")) == {
            "exec needs an immediate predecessor": True,
        }

    def test_pending_gate_after_a_passed_one_blocks(self) -> None:
        # A gate still awaiting its decision is the immediate predecessor,
        # and it has not passed: it is not looked past to the approval.
        runner = _runner(_predecessor_policy())
        _complete(runner, _gate("gate-approved"))
        assert _allowed(runner, _gate("gate-pending"))

        assert _violations(runner, _step(ActionKind.step_exec, "target")) == {
            "exec needs an immediate predecessor": True,
        }

    @pytest.mark.parametrize(
        "decision,allowed", [("pass", True), ("deny", False)], ids=["passes", "denies"],
    )
    def test_pending_gate_decides_once_it_records_its_outcome(
        self, decision: str, allowed: bool,
    ) -> None:
        runner = _runner(_predecessor_policy())
        _complete(runner, _gate("gate-approved"))
        pending = _gate("gate-pending")
        assert _allowed(runner, pending)
        runner.record(pending.model_copy(
            update={"output": {"status": "success", "decision": decision}},
        ))

        target = _step(ActionKind.step_exec, "target")
        if allowed:
            assert _allowed(runner, target)
        else:
            assert _violations(runner, target) == {
                "exec needs an immediate predecessor": True,
            }

    def test_pending_non_gate_step_after_a_passed_gate_is_looked_past(self) -> None:
        runner = _runner(_predecessor_policy())
        _complete(runner, _gate("gate-approved"))
        assert _allowed(runner, _step(ActionKind.step_model, "model-in-flight"))

        assert _allowed(runner, _step(ActionKind.step_exec, "target"))

    def test_blocked_attempt_after_a_passed_gate_is_looked_past(self) -> None:
        runner = _runner(
            _predecessor_policy(),
            _policy("no messages", "step_not_after", {
                "forbidden_predecessor_kinds": ["step.gate"],
                "target_kinds": ["step.message"],
            }),
        )
        _complete(runner, _gate("gate-approved"))
        _violations(runner, _step(ActionKind.step_message, "message-blocked", verb=Verb.POST))

        assert _allowed(runner, _step(ActionKind.step_exec, "target"))

    def test_non_gate_required_kind_is_unchanged(self) -> None:
        # A completed step of a non-gate kind counts whatever its output says;
        # the decision check applies to gates only.
        runner = _runner(_predecessor_policy("step.model"))
        _complete(runner, _step(ActionKind.step_model, "model-done"), {
            "status": "success", "decision": "deny",
        })

        assert _allowed(runner, _step(ActionKind.step_exec, "target"))


# ---------------------------------------------------------------------------
# RuleContext.get_previous_step
# ---------------------------------------------------------------------------


def test_get_previous_step_skips_open_intents_and_blocked_attempts() -> None:
    runner = _runner(_policy("no exec", "step_not_after", {
        "forbidden_predecessor_kinds": ["step.model"],
        "target_kinds": ["step.exec"],
    }))
    completed = _complete(runner, _step(ActionKind.step_model, "model-done"))
    _violations(runner, _step(ActionKind.step_exec, "exec-blocked"))
    assert _allowed(runner, _step(ActionKind.step_resource, "read-open", verb=Verb.GET))

    history = runner._engine._tracker.get_rule_history("task-1")
    # The model call, the blocked exec, the open read: the last two did not
    # happen (task.start comes first).
    assert [step.action_id for step in history[1:]] == [
        "model-done", "exec-blocked", "read-open",
    ]
    assert history[-1].seq is None
    assert history[-2].output["status"] == "blocked"

    previous = RuleContext(task_history=history).get_previous_step()
    assert previous is not None
    assert previous.action_id == completed.action_id


def test_get_previous_step_looks_past_a_gate_that_did_not_pass_only_when_a_gate_is_required() -> None:
    runner = _runner()
    _complete(runner, _external_read())
    _complete(runner, _gate("gate-denied"), {"status": "success", "decision": "deny"})
    context = RuleContext(task_history=runner._engine._tracker.get_rule_history("task-1"))

    assert context.get_previous_step().action_id == "gate-denied"
    assert context.get_previous_step("step.model").action_id == "gate-denied"
    assert context.get_previous_step("step.gate").action_id == "external-read"


# ---------------------------------------------------------------------------
# The shipped baseline: not(step_directly_preceded_by(step.gate))
# ---------------------------------------------------------------------------

_TAINT_POLICY = "External content taint: high-impact actions require a fresh gate"


def _baseline_taint_policy() -> dict[str, Any]:
    """Return the shipped OWASP external-content taint policy, unchanged."""
    (policy,) = [p for p in load_fixture_policies() if p["name"] == _TAINT_POLICY]
    return policy


@pytest.mark.parametrize(
    "gate_outputs,allowed",
    [
        pytest.param([], False, id="no-gate"),
        pytest.param([{"status": "success", "decision": "pass"}], True, id="passed"),
        pytest.param([{"status": "success", "decision": "deny"}], False, id="denied"),
        pytest.param([{"status": "success"}], False, id="no-decision"),
        pytest.param(
            [{"status": "success", "decision": "pass"}, {"status": "success", "decision": "deny"}],
            False, id="pass-then-deny",
        ),
        pytest.param(
            [{"status": "success", "decision": "deny"}, {"status": "success", "decision": "pass"}],
            True, id="deny-then-pass",
        ),
    ],
)
def test_baseline_taint_policy_needs_a_passed_gate_immediately_before_the_action(
    gate_outputs: list[dict[str, Any]], allowed: bool,
) -> None:
    runner = _runner(_baseline_taint_policy())
    _complete(runner, _external_read())
    for index, output in enumerate(gate_outputs):
        _complete(runner, _gate(f"gate-{index}"), output)

    post = _step(ActionKind.step_message, "send", verb=Verb.POST)
    if allowed:
        assert _allowed(runner, post)
    else:
        assert _violations(runner, post) == {_TAINT_POLICY: True}


def test_baseline_taint_policy_blocks_while_a_gate_awaits_its_decision() -> None:
    runner = _runner(_baseline_taint_policy())
    _complete(runner, _external_read())
    _complete(runner, _gate("gate-approved"))
    assert _allowed(runner, _gate("gate-pending"))

    post = _step(ActionKind.step_message, "send", verb=Verb.POST)
    assert _violations(runner, post) == {_TAINT_POLICY: True}
