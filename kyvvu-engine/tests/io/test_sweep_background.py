"""Integration tests for the background sweeper thread."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import ActionKind, Behavior
from tests._lifecycle import start_task


def _settings(**overrides: object) -> KyvvuSettings:
    defaults: dict[str, object] = dict(
        api_url="http://127.0.0.1:1",
        api_key="KvKey-test",
        agent_key="test-agent",
        log_location="http://127.0.0.1:1/api/v1/logs/batch",
    )
    defaults.update(overrides)
    return KyvvuSettings(**defaults)


def _b(task_id: str = "task-1", **kwargs: object) -> Behavior:
    defaults: dict[str, object] = dict(
        agent_id="agent-1",
        task_id=task_id,
        action_id="background-sweep-step",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=ActionKind.step_model,
        verb=None,
        step_name="call_llm",
        properties={},
        input={"prompt": "hello"},
        output={"text": "world"},
    )
    defaults.update(kwargs)
    return Behavior(**defaults)


class TestBackgroundSweeper:
    """Integration tests for the sweeper daemon thread."""

    def test_background_sweeper_starts_on_record(self) -> None:
        """Recording a step starts the sweeper thread."""
        runner = KyvvuRunner(settings=_settings(sweep_enabled=True, sweep_interval_seconds=60))
        try:
            start_task(runner, "task-1", agent_id="agent-1")
            runner.record(_b())
            assert runner._sweep_thread is not None
            assert runner._sweep_thread.is_alive()
        finally:
            runner.stop()

    def test_background_sweeper_disabled(self) -> None:
        """When sweep_enabled=False, no sweeper thread is started."""
        runner = KyvvuRunner(settings=_settings(sweep_enabled=False))
        start_task(runner, "task-1", agent_id="agent-1")
        runner.record(_b())
        assert runner._sweep_thread is None

    def test_background_sweeper_evicts_after_interval(self) -> None:
        """Sweeper evicts stale tasks after the configured interval."""
        runner = KyvvuRunner(settings=_settings(
            sweep_enabled=True,
            sweep_interval_seconds=0.1,
            task_max_age_seconds=0.05,
            sweep_flush_on_evict=False,
        ))
        try:
            start_task(runner, "to-be-swept", agent_id="agent-1")
            runner.record(_b(task_id="to-be-swept"))
            # Wait for sweeper to run
            time.sleep(0.4)
            assert "to-be-swept" not in runner._task_buffers
        finally:
            runner.stop()

    def test_stop_halts_sweeper(self) -> None:
        """Calling stop() terminates the sweeper thread."""
        runner = KyvvuRunner(settings=_settings(sweep_enabled=True, sweep_interval_seconds=60))
        start_task(runner, "task-1", agent_id="agent-1")
        runner.record(_b())
        assert runner._sweep_thread is not None

        runner.stop()
        assert runner._sweep_thread is None
