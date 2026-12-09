"""Sweeper exports end an expired task's buffer with a non-terminal task.idle.

Eviction is local to the runner: it says the runner stopped tracking the task,
not that the task ended, so the marker is ``task.idle`` (``reason: expired``),
which is not a terminal boundary on the wire. The runner itself still refuses
later writes into the evicted task.
"""

import time
from unittest.mock import patch

import pytest

from kyvvu_engine.errors import TaskClosedError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import ActionKind, Behavior


def test_sweeper_expiry_export_ends_with_task_idle_reason_expired() -> None:
    runner = KyvvuRunner(settings=KyvvuSettings(
        policies=[],
        log_location="stdout",
        log_payloads="full",
        incident_location="none",
        sweep_enabled=False,
        sweep_flush_on_evict=True,
        task_max_age_seconds=10,
    ))
    task_id = "expired-with-terminal-export"
    runner.record(Behavior(
        agent_id="agent-1",
        task_id=task_id,
        kind=ActionKind.task_start,
        step_name="task.start",
        properties={},
    ))
    runner._task_created_at[task_id] = time.monotonic() - 11

    with patch.object(runner._exporters[0], "export_task") as export_task:
        assert runner.sweep_stale_tasks() == 1

    export_task.assert_called_once()
    agent_id, exported_task_id, steps = export_task.call_args.args
    assert agent_id == "agent-1"
    assert exported_task_id == task_id
    assert [step["kind"] for step in steps] == ["task.start", "task.idle"]
    assert "input" not in steps[-1]
    assert "output" not in steps[-1]
    assert steps[-1]["properties"]["task"]["reason"] == "expired"

    # Not terminal on the wire, but this runner refuses the task from now on.
    with pytest.raises(TaskClosedError, match="expired"):
        runner.record(Behavior(
            agent_id="agent-1",
            task_id=task_id,
            kind=ActionKind.task_end,
            step_name="task.end",
        ))


def test_sweeper_adds_no_idle_marker_after_a_recorded_task_end() -> None:
    """A task whose task.end is recorded but never end_task()ed ends with task.end."""
    runner = KyvvuRunner(settings=KyvvuSettings(
        policies=[],
        log_location="stdout",
        incident_location="none",
        sweep_enabled=False,
        task_max_age_seconds=10,
    ))
    task_id = "closing-then-expired"
    for kind in (ActionKind.task_start, ActionKind.task_end):
        runner.record(Behavior(
            agent_id="agent-1", task_id=task_id, kind=kind, step_name=kind.value,
        ))
    runner._task_created_at[task_id] = time.monotonic() - 11

    with patch.object(runner._exporters[0], "export_task") as export_task:
        assert runner.sweep_stale_tasks() == 1

    steps = export_task.call_args.args[2]
    assert [step["kind"] for step in steps] == ["task.start", "task.end"]
