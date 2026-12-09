"""Task expiry must not turn a previously governed path into a fresh one."""

from __future__ import annotations

import logging
from threading import Event
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from kyvvu_engine.io.exceptions import KyvvuBlockedError, KyvvuConfigError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext, Verb
from tests._lifecycle import start_task


def _runner(
    *, log_location: str = "none", sweep_enabled: bool = False,
    sweep_interval_seconds: float = 60,
) -> KyvvuRunner:
    policy: dict[str, Any] = {
        "name": "credential access taints execution",
        "enforcement_point": "step_execution",
        "rule_type": "tainted_path_block",
        "params": {
            "taint_kind": "step.credential",
            "target_kinds": ["step.exec"],
        },
        "severity": "critical",
        "enabled": True,
    }
    return KyvvuRunner(settings=KyvvuSettings(
        policies=[policy],
        log_location=log_location,
        incident_location="none",
        task_max_age_seconds=10,
        sweep_enabled=sweep_enabled,
        sweep_interval_seconds=sweep_interval_seconds,
        sweep_flush_on_evict=False,
    ))


def _step(task_id: str, step_type: ActionKind, action_id: str) -> Behavior:
    return Behavior(
        agent_id="agent-1",
        task_id=task_id,
        action_id=action_id,
        kind=step_type,
        step_name=step_type.value,
        verb=Verb.GET if step_type == ActionKind.step_credential else None,
        properties={},
    )


def _context(task_id: str) -> EvalContext:
    return EvalContext(agent_id="agent-1", task_id=task_id, environment="development")


def _record_success(runner: KyvvuRunner, step: Behavior) -> None:
    runner.record(step.model_copy(update={"output": {"status": "success"}}))


def test_swept_task_refuses_further_evaluation_instead_of_forgetting_taint() -> None:
    now = [1000.0]
    with patch("kyvvu_engine.io.runner.time", SimpleNamespace(monotonic=lambda: now[0])):
        runner = _runner(log_location="stdout")
        task_id = "tainted-expired-task"
        start_task(runner, task_id, agent_id="agent-1")
        _record_success(runner, _step(task_id, ActionKind.step_credential, "credential-read"))
        with pytest.raises(KyvvuBlockedError):
            runner.evaluate(_step(task_id, ActionKind.step_exec, "before-expiry"), _context(task_id))

        now[0] += 9
        live_task_id = "tainted-live-task"
        start_task(runner, live_task_id, agent_id="agent-1")
        _record_success(runner, _step(live_task_id, ActionKind.step_credential, "live-credential-read"))
        now[0] += 2
        assert runner.sweep_stale_tasks() == 1
        assert runner._engine.get_history(task_id) == []

        with pytest.raises(KyvvuConfigError, match="(?i)expir"):
            runner.evaluate(_step(task_id, ActionKind.step_exec, "after-expiry"), _context(task_id))
        with pytest.raises(KyvvuBlockedError):
            runner.evaluate(_step(live_task_id, ActionKind.step_exec, "live-execution"), _context(live_task_id))

        new_task_id = "never-seen-task"
        start_task(runner, new_task_id, agent_id="agent-1")
        assert runner.evaluate(
            _step(new_task_id, ActionKind.step_exec, "first-execution"), _context(new_task_id)
        ).action == Action.allow


def test_task_idle_renews_expiry_without_clearing_taint() -> None:
    now = [1000.0]
    with patch("kyvvu_engine.io.runner.time", SimpleNamespace(monotonic=lambda: now[0])):
        runner = _runner(log_location="stdout")
        task_id = "tainted-idle-task"
        start_task(runner, task_id, agent_id="agent-1")
        _record_success(runner, _step(task_id, ActionKind.step_credential, "credential-read"))

        now[0] += 9
        _record_success(runner, _step(task_id, ActionKind.task_idle, "idle"))
        now[0] += 2

        assert runner.sweep_stale_tasks() == 0
        with pytest.raises(KyvvuBlockedError):
            runner.evaluate(_step(task_id, ActionKind.step_exec, "after-idle"), _context(task_id))


def test_allowed_preflight_without_an_outcome_expires_and_releases_its_intent() -> None:
    now = [1000.0]
    with patch("kyvvu_engine.io.runner.time", SimpleNamespace(monotonic=lambda: now[0])):
        runner = _runner(log_location="none")
        task_id = "preflight-only-task"
        start_task(runner, task_id, agent_id="agent-1")
        assert runner.evaluate(
            _step(task_id, ActionKind.step_exec, "unsettled-execution"), _context(task_id)
        ).action == Action.allow
        assert len(runner._engine.get_open_intents(task_id)) == 1

        now[0] += 11
        assert runner.sweep_stale_tasks() == 1
        assert runner._engine.get_open_intents(task_id) == []
        with pytest.raises(KyvvuConfigError, match="(?i)expir"):
            runner.evaluate(_step(task_id, ActionKind.step_exec, "after-expiry"), _context(task_id))


def test_sweep_evicts_stale_engine_history_without_a_log_exporter() -> None:
    now = [1000.0]
    with patch("kyvvu_engine.io.runner.time", SimpleNamespace(monotonic=lambda: now[0])):
        runner = _runner(log_location="none", sweep_enabled=True, sweep_interval_seconds=0.01)
        task_id = "unlogged-expired-task"
        swept = Event()
        original_sweep = runner.sweep_stale_tasks

        def observe_sweep() -> int:
            count = original_sweep()
            if count:
                swept.set()
            return count

        try:
            with patch.object(runner, "sweep_stale_tasks", side_effect=observe_sweep):
                start_task(runner, task_id, agent_id="agent-1")
                _record_success(runner, _step(task_id, ActionKind.step_credential, "credential-read"))
                assert len(runner._engine.get_history(task_id)) == 2

                now[0] += 11
                assert swept.wait(timeout=2), "background sweeper did not evict the unlogged task"

            assert runner._engine.get_history(task_id) == []
            with pytest.raises(KyvvuConfigError, match="(?i)expir"):
                runner.evaluate(_step(task_id, ActionKind.step_exec, "after-expiry"), _context(task_id))
        finally:
            runner.stop()


def test_disabled_background_sweeper_warns_at_startup(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        _runner(sweep_enabled=False)
        assert any(
            "sweep" in record.getMessage().lower() and "disable" in record.getMessage().lower()
            for record in caplog.records
            if record.levelno >= logging.WARNING
        )

        caplog.clear()
        runner = _runner(sweep_enabled=True)
        try:
            start_task(runner, "swept-task", agent_id="agent-1")
            _record_success(runner, _step("swept-task", ActionKind.step_credential, "credential-read"))
            assert not any(
                "sweep" in record.getMessage().lower() and "disable" in record.getMessage().lower()
                for record in caplog.records
                if record.levelno >= logging.WARNING
            )
        finally:
            runner.stop()
