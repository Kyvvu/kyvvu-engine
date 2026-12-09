"""Test helper: open a task the way a real caller does, by recording task.start."""

from __future__ import annotations

from typing import Any

from kyvvu_engine.schemas import ActionKind, Behavior


def start_task(runner: Any, task_id: str, agent_id: str = "", **fields: Any) -> Behavior:
    """Record a ``task.start`` for *task_id* on *runner* and return it.

    ``KyvvuRunner`` refuses every write into a task whose ``task.start`` it
    has not recorded, so a test that evaluates or records steps opens the task
    first. Works for ``PolicyEngine`` too.
    """
    recorded: Behavior = runner.record(
        Behavior(
            agent_id=agent_id,
            task_id=task_id,
            kind=ActionKind.task_start,
            step_name="task.start",
            **fields,
        )
    )
    return recorded
