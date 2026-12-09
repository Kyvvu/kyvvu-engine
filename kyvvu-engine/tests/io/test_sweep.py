"""Tests for the background task sweeper — unit tests."""
from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from unittest.mock import patch
from uuid import uuid4

from kyvvu_engine.errors import TaskClosedError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import ActionKind, Behavior, Verb
from tests._lifecycle import start_task


def _settings(**overrides: object) -> KyvvuSettings:
    defaults: dict[str, object] = dict(
        api_url="http://127.0.0.1:1",
        api_key="KvKey-test",
        agent_key="test-agent",
        log_location="http://127.0.0.1:1/api/v1/logs/batch",
        sweep_enabled=False,  # Disable background thread in unit tests
        task_max_age_seconds=3600,  # Explicit default — do not inherit from env
    )
    defaults.update(overrides)
    return KyvvuSettings(**defaults)


def _b(task_id: str = "task-1", step_type: ActionKind = ActionKind.step_model, **kwargs: object) -> Behavior:
    defaults: dict[str, object] = dict(
        agent_id="agent-1",
        task_id=task_id,
        action_id=str(uuid4()),
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=step_type,
        verb=None if step_type == ActionKind.step_model else Verb.POST,
        step_name="call_llm",
        properties={},
        input={"prompt": "hello"},
        output={"text": "world"},
    )
    defaults.update(kwargs)
    return Behavior(**defaults)


class TestSweepEviction:
    """Unit tests for sweep_stale_tasks() eviction logic."""

    def test_sweep_evicts_stale_tasks(self) -> None:
        """Tasks older than max_age are evicted."""
        runner = KyvvuRunner(settings=_settings())
        start_task(runner, "stale-1", agent_id="agent-1")
        runner.record(_b(task_id="stale-1"))
        # Force the creation time to be old
        runner._task_created_at["stale-1"] = time.monotonic() - 7200

        count = runner.sweep_stale_tasks()
        assert count == 1
        assert "stale-1" not in runner._task_buffers
        assert "stale-1" not in runner._task_created_at

    def test_sweep_preserves_fresh_tasks(self) -> None:
        """Tasks within max_age are NOT evicted."""
        runner = KyvvuRunner(settings=_settings())
        start_task(runner, "fresh-1", agent_id="agent-1")
        runner.record(_b(task_id="fresh-1"))

        count = runner.sweep_stale_tasks()
        assert count == 0
        assert "fresh-1" in runner._task_buffers

    def test_sweep_resets_ttl_on_idle(self) -> None:
        """Recording task.idle resets the TTL clock."""
        runner = KyvvuRunner(settings=_settings(task_max_age_seconds=100))
        start_task(runner, "idle-task", agent_id="agent-1")
        runner.record(_b(task_id="idle-task", step_type=ActionKind.step_model))
        # Set creation time to 90s ago (would be stale at 100s)
        runner._task_created_at["idle-task"] = time.monotonic() - 90

        # Record task.idle — resets TTL
        runner.record(_b(
            task_id="idle-task",
            step_type=ActionKind.task_idle,
            verb=None,
        ))

        # Should NOT be evicted (TTL just reset)
        count = runner.sweep_stale_tasks()
        assert count == 0
        assert "idle-task" in runner._task_buffers

    def test_sweep_evicts_idle_after_full_ttl(self) -> None:
        """Even idle tasks are evicted if they exceed TTL after the reset."""
        runner = KyvvuRunner(settings=_settings(task_max_age_seconds=100))
        start_task(runner, "idle-task", agent_id="agent-1")
        runner.record(_b(
            task_id="idle-task",
            step_type=ActionKind.task_idle,
            verb=None,
        ))
        # Force creation time to be beyond TTL
        runner._task_created_at["idle-task"] = time.monotonic() - 200

        count = runner.sweep_stale_tasks()
        assert count == 1
        assert "idle-task" not in runner._task_buffers

    def test_sweep_flush_on_evict(self) -> None:
        """When flush_on_evict is enabled, evicted buffers are flushed to exporters."""
        runner = KyvvuRunner(settings=_settings(sweep_flush_on_evict=True))
        start_task(runner, "flush-me", agent_id="agent-1")
        runner.record(_b(task_id="flush-me"))
        runner._task_created_at["flush-me"] = time.monotonic() - 7200

        with patch.object(runner, "_dispatch_to_exporters") as mock_flush:
            runner.sweep_stale_tasks()
            mock_flush.assert_called_once()
            call_args = mock_flush.call_args
            assert call_args[0][0] == "flush-me"
            steps = call_args[0][1]
            assert [step.kind for step in steps] == [
                ActionKind.task_start, ActionKind.step_model, ActionKind.task_idle,
            ]
            # Eviction is runner-local: task.idle, not a terminal boundary.
            assert steps[-1].properties == {"task": {"reason": "expired"}}

    def test_sweep_flush_disabled(self) -> None:
        """When flush_on_evict is disabled, no flush is attempted."""
        runner = KyvvuRunner(settings=_settings(sweep_flush_on_evict=False))
        start_task(runner, "no-flush", agent_id="agent-1")
        runner.record(_b(task_id="no-flush"))
        runner._task_created_at["no-flush"] = time.monotonic() - 7200

        with patch.object(runner, "_dispatch_to_exporters") as mock_flush:
            runner.sweep_stale_tasks()
            mock_flush.assert_not_called()

    def test_sweep_clears_path_tracker(self) -> None:
        """Evicted tasks are also removed from the engine's PathTracker."""
        runner = KyvvuRunner(settings=_settings())
        start_task(runner, "tracked-task", agent_id="agent-1")
        step = _b(task_id="tracked-task")
        runner.record(step)
        runner._task_created_at["tracked-task"] = time.monotonic() - 7200

        # Confirm task exists in tracker
        assert runner._engine._tracker.get_history("tracked-task") != []

        runner.sweep_stale_tasks()

        # Tracker should be cleared
        assert runner._engine._tracker.get_history("tracked-task") == []

    def test_sweep_with_custom_max_age(self) -> None:
        """max_age_seconds parameter overrides the setting."""
        runner = KyvvuRunner(settings=_settings(task_max_age_seconds=3600))
        start_task(runner, "custom-age", agent_id="agent-1")
        runner.record(_b(task_id="custom-age"))
        runner._task_created_at["custom-age"] = time.monotonic() - 10

        # Default TTL (3600) would keep it, but custom 5s evicts
        count = runner.sweep_stale_tasks(max_age_seconds=5)
        assert count == 1

    def test_sweep_thread_safety(self) -> None:
        """Concurrent record + sweep does not crash."""
        runner = KyvvuRunner(settings=_settings())
        errors: list[Exception] = []

        def writer() -> None:
            try:
                for i in range(100):
                    start_task(runner, f"concurrent-{i}", agent_id="agent-1")
                    try:
                        runner.record(_b(task_id=f"concurrent-{i}"))
                    except TaskClosedError:
                        # The sweeper (max age 0) may evict the task between
                        # its start and its step: the refusal is the contract.
                        pass
            except Exception as e:
                errors.append(e)

        def sweeper() -> None:
            try:
                for _ in range(50):
                    runner.sweep_stale_tasks(max_age_seconds=0)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=writer), threading.Thread(target=sweeper)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert errors == []
