"""A directly used policy engine keeps one agent's decisions and history together."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from kyvvu_engine import PolicyEngine
from kyvvu_engine.errors import AgentBindingError
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext
from tests.fixture_policies import load_fixture_policies


def _behavior(agent_id: str, task_id: str, kind: ActionKind) -> Behavior:
    return Behavior(
        agent_id=agent_id,
        task_id=task_id,
        action_id=f"{task_id}:{agent_id}:{kind.value}",
        kind=kind,
        step_name={
            ActionKind.task_start: "task.start",
            ActionKind.step_gate: "human_approval",
            ActionKind.step_exec: "run_script",
        }[kind],
        properties={"kind": "human"} if kind is ActionKind.step_gate else {},
        output={"decision": "pass", "status": "success"}
        if kind is ActionKind.step_gate else None,
    )


def _context(agent_id: str, task_id: str) -> EvalContext:
    return EvalContext(
        agent_id=agent_id,
        task_id=task_id,
        environment="development",
        risk_classification="minimal",
        agent_allowed_tools=["run_script"],
    )


def test_another_agent_cannot_use_a_recorded_gate_on_the_same_task() -> None:
    engine = PolicyEngine()
    engine.load_policies(load_fixture_policies())
    engine.record(_behavior("agent-A", "shared-task", ActionKind.task_start))
    engine.record(_behavior("agent-A", "shared-task", ActionKind.step_gate))

    own_step = _behavior("agent-A", "shared-task", ActionKind.step_exec)
    assert engine.evaluate(own_step, _context("agent-A", "shared-task")).action is Action.allow
    assert engine.evaluate(
        _behavior("agent-A", "other-task", ActionKind.step_exec),
        _context("agent-A", "other-task"),
    ).action is Action.block

    with pytest.raises(AgentBindingError):
        engine.evaluate(
            _behavior("agent-B", "shared-task", ActionKind.step_exec),
            _context("agent-B", "shared-task"),
        )
    assert [step.agent_id for step in engine.get_history("shared-task")] == [
        "agent-A", "agent-A",
    ]


@pytest.mark.parametrize("operation", ["evaluate", "explain"])
def test_behavior_agent_must_match_the_evaluation_context(operation: str) -> None:
    engine = PolicyEngine()
    behavior = _behavior("agent-A", "shared-task", ActionKind.step_exec)
    context = _context("agent-B", "shared-task")

    with pytest.raises(AgentBindingError):
        getattr(engine, operation)(behavior, context)
    assert engine.evaluate(
        _behavior("agent-B", "shared-task", ActionKind.step_exec),
        context,
    ).action is Action.allow


@pytest.mark.parametrize("operation", ["evaluate", "explain"])
def test_bound_engine_refuses_a_behavior_from_another_agent_despite_matching_context(
    operation: str,
) -> None:
    engine = PolicyEngine()
    engine.record(_behavior("agent-A", "first-task", ActionKind.task_start))

    with pytest.raises(AgentBindingError):
        getattr(engine, operation)(
            _behavior("agent-B", "second-task", ActionKind.step_exec),
            _context("agent-A", "second-task"),
        )
    assert engine.evaluate(
        _behavior("agent-A", "second-task", ActionKind.step_exec),
        _context("agent-A", "second-task"),
    ).action is Action.allow


def test_first_evaluation_binds_the_engine_across_tasks() -> None:
    engine = PolicyEngine()
    first = _behavior("agent-A", "first-task", ActionKind.step_exec)
    assert engine.evaluate(first, _context("agent-A", "first-task")).action is Action.allow

    with pytest.raises(AgentBindingError):
        engine.evaluate(
            _behavior("agent-B", "second-task", ActionKind.step_exec),
            _context("agent-B", "second-task"),
        )


def test_first_registered_intent_binds_the_engine_across_tasks() -> None:
    engine = PolicyEngine()
    engine.register_intent(_behavior("agent-A", "first-task", ActionKind.step_exec))

    with pytest.raises(AgentBindingError):
        engine.evaluate(
            _behavior("agent-B", "second-task", ActionKind.step_exec),
            _context("agent-B", "second-task"),
        )


def test_registered_intent_refuses_another_agent_on_the_same_task() -> None:
    engine = PolicyEngine()
    own_intent = _behavior("agent-A", "shared-task", ActionKind.step_exec)
    engine.register_intent(own_intent)

    with pytest.raises(AgentBindingError):
        engine.register_intent(_behavior("agent-B", "shared-task", ActionKind.step_exec))
    assert [intent.agent_id for intent in engine.get_open_intents("shared-task")] == [
        "agent-A",
    ]


def test_record_refuses_another_agent_even_on_another_task() -> None:
    engine = PolicyEngine()
    engine.record(_behavior("agent-A", "first-task", ActionKind.task_start))

    with pytest.raises(AgentBindingError):
        engine.record(_behavior("agent-B", "second-task", ActionKind.task_start))
    assert [step.agent_id for step in engine.get_history("first-task")] == ["agent-A"]
    assert engine.get_history("second-task") == []


def test_record_refuses_another_agent_after_first_evaluation() -> None:
    engine = PolicyEngine()
    assert engine.evaluate(
        _behavior("agent-A", "first-task", ActionKind.step_exec),
        _context("agent-A", "first-task"),
    ).action is Action.allow

    with pytest.raises(AgentBindingError):
        engine.record(_behavior("agent-B", "second-task", ActionKind.task_start))
    assert engine.get_history("second-task") == []


def test_record_refuses_another_agent_after_first_intent() -> None:
    engine = PolicyEngine()
    engine.register_intent(_behavior("agent-A", "first-task", ActionKind.step_exec))

    with pytest.raises(AgentBindingError):
        engine.record(_behavior("agent-B", "second-task", ActionKind.task_start))
    assert [intent.agent_id for intent in engine.get_open_intents("first-task")] == [
        "agent-A",
    ]
    assert engine.get_history("second-task") == []


def test_intent_refuses_another_agent_after_first_record() -> None:
    engine = PolicyEngine()
    engine.record(_behavior("agent-A", "first-task", ActionKind.task_start))

    with pytest.raises(AgentBindingError):
        engine.register_intent(_behavior("agent-B", "second-task", ActionKind.step_exec))
    assert [step.agent_id for step in engine.get_history("first-task")] == ["agent-A"]
    assert engine.get_open_intents("second-task") == []


def test_foreign_agent_cannot_end_a_task_or_clear_its_history() -> None:
    engine = PolicyEngine()
    engine.record(_behavior("agent-A", "shared-task", ActionKind.task_start))

    with pytest.raises(AgentBindingError):
        engine.end_task("shared-task", agent_id="agent-B")
    assert [step.agent_id for step in engine.get_history("shared-task")] == ["agent-A"]


def test_bound_agent_can_end_tasks_with_or_without_its_agent_id() -> None:
    engine = PolicyEngine()
    engine.record(_behavior("agent-A", "first-task", ActionKind.task_start))
    engine.record(_behavior("agent-A", "second-task", ActionKind.task_start))

    engine.end_task("first-task", agent_id="agent-A")
    assert engine.get_history("first-task") == []
    engine.end_task("second-task")
    assert engine.get_history("second-task") == []


def test_ending_an_unbound_task_does_not_choose_the_engines_agent() -> None:
    engine = PolicyEngine()
    engine.end_task("unknown-task", agent_id="agent-A")

    recorded = engine.record(_behavior("agent-B", "new-task", ActionKind.task_start))
    assert recorded.agent_id == "agent-B"


def test_simultaneous_first_records_accept_only_one_agent() -> None:
    engine = PolicyEngine()
    barrier = Barrier(2)

    def record(agent_id: str) -> str | AgentBindingError:
        barrier.wait()
        try:
            engine.record(_behavior(agent_id, f"{agent_id}-task", ActionKind.task_start))
        except AgentBindingError as error:
            return error
        return agent_id

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(record, ("agent-A", "agent-B")))

    accepted = [result for result in results if isinstance(result, str)]
    refused = [result for result in results if isinstance(result, AgentBindingError)]
    assert len(accepted) == len(refused) == 1
    assert [step.agent_id for step in engine.get_history(f"{accepted[0]}-task")] == accepted
    assert engine.get_history(f"{'agent-B' if accepted[0] == 'agent-A' else 'agent-A'}-task") == []


def test_simultaneous_first_evaluation_and_intent_accept_only_one_agent() -> None:
    engine = PolicyEngine()
    barrier = Barrier(2)

    def evaluate() -> str | AgentBindingError:
        barrier.wait()
        try:
            result = engine.evaluate(
                _behavior("agent-A", "first-task", ActionKind.step_exec),
                _context("agent-A", "first-task"),
            )
        except AgentBindingError as error:
            return error
        assert result.action is Action.allow
        return "agent-A"

    def register_intent() -> str | AgentBindingError:
        barrier.wait()
        try:
            engine.register_intent(_behavior("agent-B", "second-task", ActionKind.step_exec))
        except AgentBindingError as error:
            return error
        return "agent-B"

    with ThreadPoolExecutor(max_workers=2) as pool:
        evaluation = pool.submit(evaluate)
        registration = pool.submit(register_intent)
        results = [evaluation.result(), registration.result()]

    accepted = [result for result in results if isinstance(result, str)]
    refused = [result for result in results if isinstance(result, AgentBindingError)]
    assert len(accepted) == len(refused) == 1
    assert [intent.agent_id for intent in engine.get_open_intents("second-task")] == (
        ["agent-B"] if accepted == ["agent-B"] else []
    )


def test_simultaneous_first_record_and_evaluation_accept_only_one_agent() -> None:
    engine = PolicyEngine()
    barrier = Barrier(2)

    def record() -> str | AgentBindingError:
        barrier.wait()
        try:
            engine.record(_behavior("agent-A", "first-task", ActionKind.task_start))
        except AgentBindingError as error:
            return error
        return "agent-A"

    def evaluate() -> str | AgentBindingError:
        barrier.wait()
        try:
            result = engine.evaluate(
                _behavior("agent-B", "second-task", ActionKind.step_exec),
                _context("agent-B", "second-task"),
            )
        except AgentBindingError as error:
            return error
        assert result.action is Action.allow
        return "agent-B"

    with ThreadPoolExecutor(max_workers=2) as pool:
        recording = pool.submit(record)
        evaluation = pool.submit(evaluate)
        results = [recording.result(), evaluation.result()]

    accepted = [result for result in results if isinstance(result, str)]
    refused = [result for result in results if isinstance(result, AgentBindingError)]
    assert len(accepted) == len(refused) == 1
    assert [step.agent_id for step in engine.get_history("first-task")] == (
        ["agent-A"] if accepted == ["agent-A"] else []
    )
