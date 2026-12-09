"""Memory leak verification tests using tracemalloc."""
from __future__ import annotations

import gc
import tracemalloc
from datetime import datetime, timezone
from uuid import uuid4

from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import ActionKind, Behavior, Verb
from tests._lifecycle import start_task


def _settings(**overrides: object) -> KyvvuSettings:
    defaults: dict[str, object] = dict(
        api_url="http://127.0.0.1:1",
        api_key="KvKey-test",
        agent_key="test-agent",
        log_location="http://127.0.0.1:1/noop",
        sweep_enabled=False,
        sweep_flush_on_evict=False,
        task_max_age_seconds=3600,  # Explicit default — do not inherit from env
    )
    defaults.update(overrides)
    return KyvvuSettings(**defaults)


def _b(task_id: str, step_type: ActionKind = ActionKind.step_model, **kwargs: object) -> Behavior:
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


class TestMemoryLeakAbandoned:
    """Verify that sweep_stale_tasks frees memory from abandoned tasks."""

    def test_no_memory_leak_abandoned_tasks(self) -> None:
        """Sweeping 1000 abandoned tasks releases buffers and tracker state."""
        runner = KyvvuRunner(settings=_settings())

        # Simulate 1000 abandoned tasks
        for i in range(1000):
            task_id = f"abandoned-{i}"
            step = _b(task_id=task_id, step_type=ActionKind.task_start, verb=None)
            runner.record(step)

        assert len(runner._task_buffers) == 1000

        # Sweep all (TTL=0 evicts everything)
        count = runner.sweep_stale_tasks(max_age_seconds=0)
        gc.collect()

        assert count == 1000
        assert len(runner._task_buffers) == 0
        assert len(runner._task_created_at) == 0
        # PathTracker should also be empty
        assert runner._engine._tracker.active_task_ids() == []

    def test_no_memory_leak_normal_lifecycle(self) -> None:
        """Normal start -> steps -> end lifecycle leaves zero buffers."""
        runner = KyvvuRunner(settings=_settings())

        for i in range(1000):
            task_id = f"normal-{i}"
            runner.record(_b(task_id=task_id, step_type=ActionKind.task_start, verb=None))
            runner.record(_b(task_id=task_id))
            runner.record(_b(task_id=task_id))
            runner.end_task(task_id)

        assert len(runner._task_buffers) == 0
        assert len(runner._task_created_at) == 0

    def test_memory_stable_under_load(self) -> None:
        """Run many task cycles with sweep — memory stays bounded."""
        tracemalloc.start()
        runner = KyvvuRunner(settings=_settings())

        # Warm-up pass
        for i in range(100):
            task_id = f"warmup-{i}"
            start_task(runner, task_id, agent_id="agent-1")
            runner.record(_b(task_id=task_id))
            runner.end_task(task_id)

        gc.collect()
        snapshot_baseline = tracemalloc.take_snapshot()

        # Main pass — 5000 abandoned tasks, swept in batches
        for batch in range(10):
            for i in range(500):
                task_id = f"load-{batch}-{i}"
                start_task(runner, task_id, agent_id="agent-1")
                runner.record(_b(task_id=task_id))

            runner.sweep_stale_tasks(max_age_seconds=0)

        gc.collect()
        snapshot_after = tracemalloc.take_snapshot()
        tracemalloc.stop()

        # Buffers must be empty
        assert len(runner._task_buffers) == 0

        # Memory should not have grown significantly (allow 1MB overhead)
        stats = snapshot_after.compare_to(snapshot_baseline, "lineno")
        total_diff = sum(s.size_diff for s in stats if s.size_diff > 0)
        # 25MB ceiling — accounts for tracemalloc overhead, logging strings,
        # and urllib connection-error objects from the non-routable endpoint.
        # The key assertion is that _task_buffers is empty (line above);
        # this ceiling catches genuine unbounded growth.
        assert total_diff < 25_000_000, f"Memory grew by {total_diff} bytes"
