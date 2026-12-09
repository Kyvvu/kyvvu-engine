"""Preflight intents remain visible until their own outcomes settle them."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from threading import Event
from typing import Any
from unittest.mock import patch

import pytest

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.io.exceptions import KyvvuBlockedError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext, Verb
from tests._lifecycle import start_task


def _policy(rule_type: str, params: dict[str, Any], *, severity: str = "critical") -> dict[str, Any]:
    return {
        "name": f"test {rule_type}",
        "enforcement_point": "step_execution",
        "rule_type": rule_type,
        "params": params,
        "severity": severity,
        "enabled": True,
    }


def _runner(
    *policies: dict[str, Any], log_location: str = "none",
) -> KyvvuRunner:
    runner = KyvvuRunner(settings=KyvvuSettings(
        policies=list(policies),
        log_location=log_location,
        incident_location="none",
        sweep_enabled=False,
    ))
    start_task(runner, "task-1", agent_id="agent-1")
    return runner


def _step(
    kind: ActionKind,
    action_id: str | None,
    *,
    name: str | None = None,
    verb: Verb | None = None,
    properties: dict[str, Any] | None = None,
    output: dict[str, Any] | None = None,
) -> Behavior:
    return Behavior(
        agent_id="agent-1",
        task_id="task-1",
        action_id=action_id,
        kind=kind,
        step_name=name or kind.value,
        verb=verb,
        properties=properties or {},
        output=output,
    )


def _context() -> EvalContext:
    return EvalContext(agent_id="agent-1", task_id="task-1", environment="development")


def _record_success(runner: KyvvuRunner, intended: Behavior) -> Behavior:
    output = {"status": "success"}
    if intended.kind is ActionKind.step_gate:
        output["decision"] = "pass"
    return runner.record(intended.model_copy(update={"output": output}))


def _assert_blocked(runner: KyvvuRunner, intended: Behavior) -> None:
    with pytest.raises(KyvvuBlockedError) as caught:
        runner.evaluate(intended, _context())
    assert caught.value.result.action == Action.block


def _history_match_policy(name: str, *, count_attempts: bool) -> dict[str, Any]:
    return {
        **_policy("any_of", {"conditions": [
            {"rule_type": "current_is", "params": {"kind": "step.gate"}},
            {"rule_type": "history_contains", "params": {
                "kind": "step.gate", "count_attempts": count_attempts,
            }},
        ]}),
        "name": name,
    }


def test_secret_read_intent_taints_a_bash_evaluation_before_the_read_finishes() -> None:
    runner = _runner(_policy("tainted_path_block", {
        "taint_kind": "step.credential",
        "taint_verb": "GET",
        "taint_property_filter": {"target.host": "/app/.env"},
        "target_kinds": ["step.exec"],
    }))
    read = _step(
        ActionKind.step_credential,
        "read-secret",
        name="Read",
        verb=Verb.GET,
        properties={"target": {"host": "/app/.env"}},
    )
    bash = _step(ActionKind.step_exec, "bash-after-read", name="Bash")

    assert runner.evaluate(read, _context()).action == Action.allow
    _assert_blocked(runner, bash)


def test_first_target_intent_consumes_its_dedicated_gate_before_completion() -> None:
    runner = _runner(_policy("step_requires_dedicated_predecessor", {
        "required_kind": "step.gate",
        "target_kinds": ["step.exec"],
    }))
    gate = _step(ActionKind.step_gate, "approved-gate")
    first = _step(ActionKind.step_exec, "target-a", name="Bash")
    second = _step(ActionKind.step_exec, "target-b", name="Bash")

    _record_success(runner, gate)
    assert runner.evaluate(first, _context()).action == Action.allow
    _assert_blocked(runner, second)


def test_concurrent_targets_cannot_share_one_dedicated_gate() -> None:
    runner = _runner(_policy("step_requires_dedicated_predecessor", {
        "required_kind": "step.gate",
        "target_kinds": ["step.exec"],
    }))
    _record_success(runner, _step(ActionKind.step_gate, "approved-gate"))
    first = _step(ActionKind.step_exec, "target-a")
    second = _step(ActionKind.step_exec, "target-b")
    first_ready = Event()
    release_first = Event()
    register_intent = runner._engine.register_intent

    def pause_first_registration(intended: Behavior) -> None:
        if intended.action_id == first.action_id:
            first_ready.set()
            assert release_first.wait(5)
        register_intent(intended)

    with patch.object(runner._engine, "register_intent", side_effect=pause_first_registration):
        with ThreadPoolExecutor(max_workers=2) as pool:
            first_result = pool.submit(runner.evaluate, first, _context())
            assert first_ready.wait(5)
            second_result = pool.submit(runner.evaluate, second, _context())
            try:
                with pytest.raises(TimeoutError):
                    second_result.result(timeout=0.5)
            finally:
                release_first.set()
            assert first_result.result(timeout=5).action == Action.allow
            with pytest.raises(KyvvuBlockedError):
                second_result.result(timeout=5)


@pytest.mark.parametrize(
    "rule_type,params",
    [
        ("step_requires_gate", {
            "target_kinds": ["step.exec"], "gate_kind": "human",
        }),
        ("step_requires_predecessor", {
            "required_kind": "step.gate", "target_kinds": ["step.exec"],
        }),
        ("step_directly_preceded_by", {
            "required_kind": "step.gate", "target_kinds": ["step.exec"],
        }),
    ],
    ids=["matching-gate", "predecessor-anywhere", "immediate-predecessor"],
)
def test_unfinished_gate_counts_as_attempt_without_satisfying_a_path_requirement(
    rule_type: str, params: dict[str, Any],
) -> None:
    runner = _runner(
        _policy(rule_type, params),
        _policy("tainted_path_block", {
            "taint_kind": "step.gate",
            "target_kinds": ["step.exec"],
        }),
    )
    gate = _step(
        ActionKind.step_gate,
        "gate-in-flight",
        properties={"kind": "human"},
    )

    assert runner.evaluate(gate, _context()).action == Action.allow
    with pytest.raises(KyvvuBlockedError) as caught:
        runner.evaluate(_step(ActionKind.step_exec, "target-before-approval"), _context())
    violations = {policy.name: policy.violated for policy in caught.value.result.policies}
    assert violations == {
        f"test {rule_type}": True,
        "test tainted_path_block": True,
    }


def test_overlapping_get_after_a_gate_remains_the_immediate_predecessor_of_post() -> None:
    runner = _runner(
        _policy("step_directly_preceded_by", {
            "required_kind": "step.gate",
            "target_kinds": ["step.resource"],
            "target_verb": "POST",
        }),
        _policy("step_not_after", {
            "forbidden_predecessor_kinds": ["step.resource"],
            "target_kinds": ["step.exec"],
        }),
    )
    slow_get = _step(ActionKind.step_resource, "slow-get", verb=Verb.GET)
    gate = _step(ActionKind.step_gate, "approved-gate")
    outbound_post = _step(ActionKind.step_resource, "outbound-post", verb=Verb.POST)

    assert runner.evaluate(slow_get, _context()).action == Action.allow
    assert runner.evaluate(gate, _context()).action == Action.allow
    _record_success(runner, gate)
    _assert_blocked(runner, _step(ActionKind.step_exec, "probe-while-get-is-open"))
    _record_success(runner, slow_get)
    _assert_blocked(runner, outbound_post)


@pytest.mark.parametrize(
    "rule_type,params",
    [
        ("step_requires_gate", {
            "target_kinds": ["step.exec"], "gate_kind": "human",
        }),
        ("step_requires_predecessor", {
            "required_kind": "step.gate", "target_kinds": ["step.exec"],
        }),
    ],
    ids=["matching-gate", "predecessor-anywhere"],
)
def test_failed_gate_does_not_satisfy_a_path_requirement(
    rule_type: str, params: dict[str, Any],
) -> None:
    runner = _runner(_policy(rule_type, params))
    failed_gate = _step(
        ActionKind.step_gate,
        "gate-failed",
        properties={"kind": "human"},
        output={"decision": "deny", "status": "failed", "error": "approval service unavailable"},
    )

    runner.record(failed_gate)
    _assert_blocked(runner, _step(ActionKind.step_exec, "target-after-failure"))


@pytest.mark.parametrize("status", ["failed", "abandoned"])
def test_unsuccessful_history_match_cannot_satisfy_a_requirement(status: str) -> None:
    runner = _runner(_policy("history_contains", {
        "kind": "step.gate", "count_attempts": False,
    }))
    gate = _step(ActionKind.step_gate, "gate-attempt", output={"status": status})
    runner.record(gate)

    _assert_blocked(runner, _step(ActionKind.step_exec, "target-after-attempt"))

    attempt_runner = _runner(_policy("history_contains", {
        "kind": "step.gate", "count_attempts": True,
    }))
    attempt_runner.record(gate)
    assert attempt_runner.evaluate(
        _step(ActionKind.step_exec, "target-counting-attempts"), _context()
    ).action == Action.allow


def test_in_flight_history_match_counts_as_attempt_but_not_requirement() -> None:
    runner = _runner(
        _history_match_policy("requires a completed gate", count_attempts=False),
        _history_match_policy("counts a gate attempt", count_attempts=True),
    )
    gate = _step(ActionKind.step_gate, "pending-gate")

    assert runner.evaluate(gate, _context()).action == Action.allow
    with pytest.raises(KyvvuBlockedError) as caught:
        runner.evaluate(_step(ActionKind.step_exec, "target-after-pending-gate"), _context())

    assert {policy.name: policy.violated for policy in caught.value.result.policies} == {
        "requires a completed gate": True,
        "counts a gate attempt": False,
    }


def test_policy_queries_leave_history_unchanged_until_runner_preflight_registers_intent() -> None:
    policy = _policy("tainted_path_block", {
        "taint_kind": "step.credential",
        "target_kinds": ["step.exec"],
    })
    engine = PolicyEngine()
    engine.load_policies([policy])
    read = _step(ActionKind.step_credential, None, verb=Verb.GET)
    bash = _step(ActionKind.step_exec, None)

    assert engine.evaluate(read, _context()).action == Action.allow
    assert engine.get_history(read.task_id) == []
    assert "action=allow" in engine.explain(read, _context())
    assert engine.get_history(read.task_id) == []
    assert engine.evaluate(bash, _context()).action == Action.allow
    assert engine.get_history(read.task_id) == []

    runner = _runner(policy)
    assert runner.evaluate(read, _context()).action == Action.allow
    _assert_blocked(runner, bash)


def test_reverse_outcomes_settle_only_their_own_intents_in_completion_order() -> None:
    runner = _runner(_policy("step_not_after", {
        "forbidden_predecessor_kinds": ["step.exec"],
        "target_kinds": ["step.resource"],
        "target_verb": "GET",
    }))
    first = _step(ActionKind.step_exec, "action-a", name="Bash")
    second = _step(ActionKind.step_exec, "action-b", name="Bash")

    assert runner.evaluate(first, _context()).action == Action.allow
    assert runner.evaluate(second, _context()).action == Action.allow
    _assert_blocked(runner, _step(ActionKind.step_resource, "probe", verb=Verb.GET))

    # seq 1 is task.start, seq 2 the blocked probe the runner recorded (D1).
    settled_second = _record_success(runner, second)
    assert settled_second.seq == 3

    settled_first = _record_success(runner, first)
    assert settled_first.seq == 4
    assert [(step.action_id, step.seq, step.output) for step in
            runner._engine.get_history("task-1")
            if step.kind is ActionKind.step_exec] == [
        ("action-b", 3, {"status": "success"}),
        ("action-a", 4, {"status": "success"}),
    ]


def test_warned_evaluation_remains_in_flight_until_its_outcome() -> None:
    runner = _runner(
        _policy("step_requires_predecessor", {
            "required_kind": "step.gate",
            "target_kinds": ["step.resource"],
            "target_verb": "GET",
        }, severity="high"),
        _policy("tainted_path_block", {
            "taint_kind": "step.resource",
            "taint_verb": "GET",
            "target_kinds": ["step.exec"],
        }),
    )
    intended = _step(
        ActionKind.step_resource,
        "warned-call",
        verb=Verb.GET,
    )

    with pytest.warns(UserWarning):
        result = runner.evaluate(intended, _context())

    assert result.action == Action.warn
    _assert_blocked(runner, _step(ActionKind.step_exec, "exec-after-warn"))


def test_task_end_exports_an_abandoned_outcome_for_each_unfinished_intent(
    capsys: pytest.CaptureFixture[str],
) -> None:
    runner = _runner(log_location="stdout")
    bash = _step(ActionKind.step_exec, "uncompleted-exec", name="Bash")
    read = _step(ActionKind.step_resource, "uncompleted-read", name="Read", verb=Verb.GET)

    assert runner.evaluate(bash, _context()).action == Action.allow
    assert runner.evaluate(read, _context()).action == Action.allow
    runner.end_task(bash.task_id)

    payload = json.loads(capsys.readouterr().out.strip())
    assert payload["task_id"] == bash.task_id
    assert payload["steps"][0]["kind"] == "task.start"
    actions = payload["steps"][1:]
    assert len(actions) == 2
    assert {
        step["action_id"]: (step["kind"], step["output"])
        for step in actions
    } == {
        "uncompleted-exec": ("step.exec", {"status": "abandoned"}),
        "uncompleted-read": ("step.resource", {"status": "abandoned"}),
    }
    assert sorted(step["seq"] for step in actions) == [2, 3]
    assert runner._engine.get_history(bash.task_id) == []


def test_generated_action_id_identifies_the_visible_intent_and_abandoned_outcome(
    capsys: pytest.CaptureFixture[str],
) -> None:
    runner = _runner(_policy("tainted_path_block", {
        "taint_kind": "step.credential",
        "target_kinds": ["step.exec"],
    }), log_location="stdout")
    read = _step(ActionKind.step_credential, None, name="Read", verb=Verb.GET)

    result = runner.evaluate(read, _context())
    assert result.action == Action.allow
    assert isinstance(result.action_id, str) and result.action_id
    assert read.action_id is None
    _assert_blocked(runner, _step(ActionKind.step_exec, "bash-after-generated-id"))
    runner.end_task(read.task_id)

    payload = json.loads(capsys.readouterr().out.strip())
    assert payload["task_id"] == read.task_id
    # task.start, the blocked bash the runner recorded (D1), the abandoned read.
    assert [step["kind"] for step in payload["steps"]] == [
        "task.start", "step.exec", "step.credential",
    ]
    blocked = payload["steps"][1]
    assert blocked["action_id"] == "bash-after-generated-id"
    assert blocked["output"]["status"] == "blocked"
    abandoned = payload["steps"][2]
    assert abandoned["action_id"] == result.action_id
    assert abandoned["kind"] == "step.credential"
    assert abandoned["output"] == {"status": "abandoned"}
