"""Task markers omit action IDs from exported batches."""

from datetime import datetime, timezone

import pytest

from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import ActionKind, Behavior


@pytest.mark.parametrize(
    "kind",
    [ActionKind.task_start, ActionKind.task_end, ActionKind.task_error, ActionKind.task_idle],
)
def test_exported_task_marker_omits_action_id(kind: ActionKind) -> None:
    runner = KyvvuRunner(settings=KyvvuSettings(policies=[], log_location="none"))
    behavioral_step = Behavior(
        agent_id="agent-1", task_id="task-1", kind=ActionKind.step_exec,
        step_name="run", action_id="tool-use-17",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    marker = Behavior(
        agent_id="agent-1", task_id="task-1", kind=kind,
        step_name=kind.value, timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )

    behavioral_wire, marker_wire = runner._build_step_dicts([behavioral_step, marker])

    assert behavioral_wire["action_id"] == "tool-use-17"
    assert "action_id" not in marker_wire
