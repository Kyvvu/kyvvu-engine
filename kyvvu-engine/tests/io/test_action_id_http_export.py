"""HTTP log batches preserve the action ID assigned to a recorded step."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from io import BytesIO
from unittest.mock import patch

from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import ActionKind, Behavior
from tests._lifecycle import start_task


def test_recorded_step_sends_its_action_id_in_the_http_batch() -> None:
    runner = KyvvuRunner(settings=KyvvuSettings(
        api_url="http://localhost:8000",
        api_key="KvKey-test",
        agent_key="test-agent",
        log_location="http://localhost:8000",
        incident_location=None,
        sweep_enabled=False,
    ))
    runner._engine.load_policies([])
    step = Behavior(
        agent_id="agent-1", task_id="task-1", action_id="tool-use-17",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=ActionKind.step_model, verb=None, step_name="call_model",
        output={"status": "success"},
    )

    with patch("urllib.request.urlopen", return_value=BytesIO(b'{"steps_logged": 1}')) as urlopen:
        start_task(runner, "task-1", agent_id="agent-1")
        runner.record(step)
        runner.end_task("task-1")
        runner.flush()

    request = urlopen.call_args.args[0]
    assert request.full_url == "http://localhost:8000/api/v1/logs/batch"
    steps = json.loads(request.data)["steps"]
    assert steps[0]["kind"] == "task.start" and "action_id" not in steps[0]
    assert steps[1]["action_id"] == "tool-use-17"
