"""Recorded actions always distinguish a completed step from an intent."""

from __future__ import annotations

import pytest

from kyvvu_engine import VALID_COMBINATIONS, ActionKind, Behavior, KyvvuRunner, KyvvuSettings, Verb


@pytest.mark.parametrize(
    ("kind", "verb"),
    # Sorted: VALID_COMBINATIONS is a set, so its iteration order follows the
    # per-process hash seed. pytest-xdist requires every worker to collect the
    # same tests in the same order, and an unsorted set does not.
    sorted(
        ((kind, verb) for kind, verb in VALID_COMBINATIONS if kind.value.startswith("step.")),
        key=lambda pair: (pair[0].value, pair[1].value if pair[1] else ""),
    ),
)
def test_runner_refuses_completed_steps_without_output(kind: ActionKind, verb: Verb | None) -> None:
    runner = KyvvuRunner(settings=KyvvuSettings(
        policies=[], log_location="none", sweep_enabled=False,
    ))
    step = Behavior(
        agent_id="agent-1", task_id="missing-output", action_id="step-1",
        kind=kind, verb=verb, step_name="call", output=None,
    )

    with pytest.raises(ValueError, match="output"):
        runner.record(step)


def test_rejected_step_does_not_occupy_a_sequence_number() -> None:
    runner = KyvvuRunner(settings=KyvvuSettings(
        policies=[], log_location="none", sweep_enabled=False,
    ))
    start = Behavior(
        agent_id="agent-1", task_id="retry-after-missing-output",
        kind=ActionKind.task_start, step_name="start",
    )
    step = Behavior(
        agent_id="agent-1", task_id="retry-after-missing-output", action_id="step-1",
        kind=ActionKind.step_model, step_name="call", output=None,
    )

    assert runner.record(start).seq == 1
    with pytest.raises(ValueError, match="output"):
        runner.record(step)
    recorded = runner.record(step.model_copy(update={"output": {}}))
    end = Behavior(
        agent_id="agent-1", task_id="retry-after-missing-output",
        kind=ActionKind.task_end, step_name="end",
    )

    assert recorded.seq == 2
    assert recorded.output == {}
    assert runner.record(end).output is None
