"""The task-end summary counts what was recorded, whatever the log sink.

It used to count the exporter's flush buffer, which is only filled when an
exporter exists, so ``log_location="none"`` always logged ``0 steps``.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import ActionKind, Behavior, Verb

LOGGER = "kyvvu_engine.io.runner"


def _runner(location: str | None, **extra: Any) -> KyvvuRunner:
    return KyvvuRunner(
        settings=KyvvuSettings(
            policies=[], log_location=location, sweep_enabled=False, **extra
        )
    )


def _b(step_type: ActionKind, name: str = "s", task_id: str = "task-summary-1") -> Behavior:
    boundary = step_type in (ActionKind.task_start, ActionKind.task_end, ActionKind.task_error)
    return Behavior(
        agent_id="a1",
        task_id=task_id,
        action_id=f"{task_id}:{name}" if not boundary else None,
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=step_type,
        verb=None if boundary or step_type == ActionKind.step_model else Verb.POST,
        step_name=name,
        properties={},
        input=None if boundary else {"p": 1},
        output=None if boundary else {"t": 2},
    )


def _record_repro_task(runner: KyvvuRunner) -> None:
    """The issue's repro: task.start, two model steps, task.end = 4 steps."""
    runner.record(_b(ActionKind.task_start, "task"))
    runner.record(_b(ActionKind.step_model, "one"))
    runner.record(_b(ActionKind.step_model, "two"))
    runner.record(_b(ActionKind.task_end, "task"))


def _summary(caplog: pytest.LogCaptureFixture) -> str:
    lines = [
        r.getMessage()
        for r in caplog.records
        if r.name == LOGGER and " ended " in r.getMessage()
    ]
    assert len(lines) == 1, lines
    return lines[0]


EXPECTED = "ended — 4 steps (task.start×1, step.model×2, task.end×1)"


def test_none_reports_the_real_count(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger=LOGGER)
    runner = _runner("none")
    _record_repro_task(runner)
    runner.end_task("task-summary-1")
    assert EXPECTED in _summary(caplog)


@pytest.mark.parametrize("location", ["none", "off", "stdout", "file"])
def test_every_log_location_reports_the_same_count(
    location: str,
    caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.INFO, logger=LOGGER)
    target = str(tmp_path / "trace.jsonl") if location == "file" else location
    runner = _runner(target)
    _record_repro_task(runner)
    runner.end_task("task-summary-1")
    assert EXPECTED in _summary(caplog)
    capsys.readouterr()


def test_buffer_stays_empty_without_an_exporter() -> None:
    runner = _runner("none")
    _record_repro_task(runner)
    assert runner._task_buffers == {}
    runner.end_task("task-summary-1")
    assert runner._task_buffers == {}


def test_empty_task_logs_zero_steps(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger=LOGGER)
    runner = _runner("none")
    runner.end_task("task-summary-1")
    assert "ended — 0 steps" in _summary(caplog)


def test_history_is_still_evicted_after_the_summary() -> None:
    runner = _runner("none")
    _record_repro_task(runner)
    assert len(runner._engine.get_history("task-summary-1")) == 4
    runner.end_task("task-summary-1")
    assert runner._engine.get_history("task-summary-1") == []
