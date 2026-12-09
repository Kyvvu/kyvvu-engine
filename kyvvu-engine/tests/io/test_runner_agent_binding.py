"""A runner's policy set and task history belong to one agent."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from kyvvu_engine.io.exceptions import AgentBindingError, KyvvuConfigError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext
from tests._lifecycle import start_task
from tests.fixture_policies import load_fixture_policies


def _runner() -> KyvvuRunner:
    return KyvvuRunner(
        policies=load_fixture_policies(),
        log_location="none",
        incident_location="none",
        sweep_enabled=False,
    )


def _context(agent_id: str, task_id: str = "shared") -> EvalContext:
    return EvalContext(
        agent_id=agent_id,
        task_id=task_id,
        environment="development",
        risk_classification="minimal",
        agent_allowed_tools=["run_script"],
    )


def _gate(agent_id: str, task_id: str = "shared") -> Behavior:
    return Behavior(
        agent_id=agent_id,
        task_id=task_id,
        action_id=f"{task_id}:{agent_id}:gate",
        kind=ActionKind.step_gate,
        step_name="human_approval",
        properties={"kind": "human"},
    )


def _exec(agent_id: str, task_id: str = "shared") -> Behavior:
    return Behavior(
        agent_id=agent_id,
        task_id=task_id,
        action_id=f"{task_id}:{agent_id}:exec",
        kind=ActionKind.step_exec,
        step_name="run_script",
        input={"code": "id"},
    )


def _start(agent_id: str, task_id: str = "shared") -> Behavior:
    return Behavior(
        agent_id=agent_id, task_id=task_id, kind=ActionKind.task_start, step_name="task.start",
    )


def _assert_foreign_agent(error: KyvvuConfigError) -> None:
    message = str(error)
    assert "agent-A" in message
    assert "agent-B" in message
    assert "one runner" in message.lower()
    assert "one agent" in message.lower()
    assert "run one runner (or one kyvvu-serve) per agent" in message.lower()


def test_foreign_execution_cannot_use_another_agents_gate_or_change_its_history() -> None:
    runner = _runner()
    start_task(runner, "shared", agent_id="agent-A")
    gate = _gate("agent-A")
    assert runner.evaluate(gate, _context("agent-A")).action is Action.allow
    runner.record(gate.model_copy(update={"output": {"decision": "pass", "status": "success"}}))

    with pytest.raises(KyvvuConfigError) as caught:
        runner.evaluate(_exec("agent-B"), _context("agent-B"))
    _assert_foreign_agent(caught.value)

    history = runner._engine.get_history("shared")
    assert [step.kind for step in history] == [ActionKind.task_start, ActionKind.step_gate]
    assert {step.agent_id for step in history} == {"agent-A"}
    assert runner.evaluate(_exec("agent-A"), _context("agent-A")).action is Action.allow


def test_foreign_record_is_refused_before_it_enters_task_history() -> None:
    runner = _runner()
    start_task(runner, "shared", agent_id="agent-A")
    runner.record(_gate("agent-A").model_copy(update={"output": {"decision": "pass", "status": "success"}}))

    with pytest.raises(KyvvuConfigError) as caught:
        runner.record(_gate("agent-B").model_copy(update={"output": {"decision": "pass", "status": "success"}}))
    _assert_foreign_agent(caught.value)
    assert [step.agent_id for step in runner._engine.get_history("shared")] == ["agent-A", "agent-A"]


def test_foreign_agent_is_refused_even_when_it_uses_a_different_task() -> None:
    runner = _runner()
    start_task(runner, "shared", agent_id="agent-A")
    assert runner.evaluate(_gate("agent-A"), _context("agent-A")).action is Action.allow

    with pytest.raises(KyvvuConfigError) as caught:
        runner.evaluate(_gate("agent-B", "other"), _context("agent-B", "other"))
    _assert_foreign_agent(caught.value)
    start_task(runner, "other", agent_id="agent-A")
    assert runner.evaluate(_gate("agent-A", "other"), _context("agent-A", "other")).action is Action.allow


def test_evaluation_refuses_a_behavior_with_a_different_context_agent() -> None:
    runner = _runner()
    with pytest.raises(KyvvuConfigError, match="agent-A.*agent-B|agent-B.*agent-A"):
        runner.evaluate(_gate("agent-A"), _context("agent-B"))
    assert runner._engine.get_history("shared") == []
    start_task(runner, "shared", agent_id="agent-C")
    assert runner.evaluate(_gate("agent-C"), _context("agent-C")).action is Action.allow
    with pytest.raises(KyvvuConfigError):
        runner.evaluate(_gate("agent-A"), _context("agent-A"))


def test_record_refuses_a_behavior_with_a_different_context_agent() -> None:
    runner = _runner()
    with pytest.raises(KyvvuConfigError, match="agent-A.*agent-B|agent-B.*agent-A"):
        runner.record(
            _gate("agent-A").model_copy(update={"output": {"status": "success"}}),
            context=_context("agent-B"),
        )
    assert runner._engine.get_history("shared") == []
    start_task(runner, "shared", agent_id="agent-C")
    runner.record(_gate("agent-C").model_copy(update={"output": {"status": "success"}}))
    assert [step.agent_id for step in runner._engine.get_history("shared")] == ["agent-C", "agent-C"]
    with pytest.raises(KyvvuConfigError):
        runner.record(_gate("agent-A").model_copy(update={"output": {"status": "success"}}))


def test_concurrent_first_records_bind_one_agent_atomically() -> None:
    runner = _runner()
    barrier = Barrier(2)

    # The first write into a task is its task.start, so that is what races.
    def record(agent_id: str) -> str | KyvvuConfigError:
        barrier.wait()
        try:
            runner.record(_start(agent_id))
        except KyvvuConfigError as error:
            return error
        return agent_id

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(record, ("agent-A", "agent-B")))

    winners = [result for result in results if isinstance(result, str)]
    refusals = [result for result in results if isinstance(result, KyvvuConfigError)]
    assert len(winners) == len(refusals) == 1
    assert all(isinstance(r, AgentBindingError) for r in refusals)
    assert [step.agent_id for step in runner._engine.get_history("shared")] == winners


def test_concurrent_first_evaluation_and_record_bind_one_agent_atomically() -> None:
    runner = _runner()
    barrier = Barrier(2)

    # A task.start is the one behavior evaluated and recorded before the task
    # is open, so the race is between evaluating one and recording another.
    def evaluate() -> str | KyvvuConfigError:
        barrier.wait()
        try:
            assert runner.evaluate(_start("agent-A"), _context("agent-A")).action is Action.allow
        except KyvvuConfigError as error:
            return error
        return "agent-A"

    def record() -> str | KyvvuConfigError:
        barrier.wait()
        try:
            runner.record(_start("agent-B"))
        except KyvvuConfigError as error:
            return error
        return "agent-B"

    with ThreadPoolExecutor(max_workers=2) as pool:
        evaluation = pool.submit(evaluate)
        recording = pool.submit(record)
        results = [evaluation.result(), recording.result()]

    winners = [result for result in results if isinstance(result, str)]
    refusals = [result for result in results if isinstance(result, KyvvuConfigError)]
    assert len(winners) == len(refusals) == 1
    assert all(isinstance(r, AgentBindingError) for r in refusals)
    start_task(runner, "other", agent_id=winners[0])
    assert runner.evaluate(_gate(winners[0], "other"), _context(winners[0], "other")).action is Action.allow
