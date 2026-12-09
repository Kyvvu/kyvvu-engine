# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The live entrances bound clock skew; the replay paths do not.

``KyvvuRunner.evaluate()`` (and with it ``/evaluate`` on ``kyvvu serve``)
refuses a behavior whose ``timestamp`` is more than ``max_clock_skew_seconds``
from the host's UTC clock, in either direction. ``record()``,
``restore_task()`` and ``restore_intent()`` replay history recorded earlier,
as kyvvu-claude does across processes, and accept any recorded time.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from fastapi.testclient import TestClient

from kyvvu_engine import KyvvuConfigError, KyvvuRunner, KyvvuSettings
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext
from kyvvu_engine.serve.app import create_app

_AGENT = "skew-agent"
_TASK = "skew-task"
_NAMED_STEP = {
    "id": 1,
    "name": "Named step",
    "enforcement_point": "step_execution",
    "rule_type": "field_not_empty",
    "params": {"field": "step_name"},
    "severity": "high",
}


def _runner(**overrides: Any) -> KyvvuRunner:
    return KyvvuRunner(settings=KyvvuSettings(
        api_url="",
        api_key="",
        agent_key="",
        policies=[_NAMED_STEP],
        log_location=None,
        incident_location=None,
        sweep_enabled=False,
        **overrides,
    ))


def _step(timestamp: datetime, **fields: Any) -> Behavior:
    return Behavior(
        agent_id=_AGENT,
        task_id=_TASK,
        timestamp=timestamp,
        kind=ActionKind.step_model,
        step_name="summarize",
        **fields,
    )


def _context() -> EvalContext:
    return EvalContext(agent_id=_AGENT, task_id=_TASK)


def _open(runner: KyvvuRunner) -> None:
    runner.record(Behavior(
        agent_id=_AGENT, task_id=_TASK, kind=ActionKind.task_start, step_name="task.start",
    ))


def _ago(seconds: float) -> datetime:
    return datetime.now(timezone.utc) - timedelta(seconds=seconds)


@pytest.mark.parametrize("offset", [301, -301], ids=["past", "future"])
def test_evaluate_refuses_a_timestamp_beyond_the_default_bound(offset: int) -> None:
    runner = _runner()
    _open(runner)
    stamp = _ago(offset)

    with pytest.raises(ValueError) as excinfo:
        runner.evaluate(_step(stamp), _context())

    message = str(excinfo.value)
    assert "max_clock_skew_seconds" in message
    assert "KV_MAX_CLOCK_SKEW_SECONDS" in message
    # Both times: the behavior's and the host's.
    assert stamp.strftime("%Y-%m-%dT%H:%M:%S") in message
    assert message.count("Z") >= 2
    assert ("behind" if offset > 0 else "ahead of") in message


@pytest.mark.parametrize("offset", [299, -299, 0], ids=["past", "future", "now"])
def test_evaluate_accepts_a_timestamp_within_the_bound(offset: int) -> None:
    runner = _runner()
    _open(runner)

    assert runner.evaluate(_step(_ago(offset)), _context()).action == Action.allow


def test_a_refused_preflight_leaves_no_intent_behind() -> None:
    runner = _runner()
    _open(runner)
    stale = _step(_ago(3600), action_id="stale-intent")

    with pytest.raises(ValueError, match="max_clock_skew_seconds"):
        runner.evaluate(stale, _context())

    # The action_id is still free: the refusal registered nothing.
    fresh = runner.evaluate(_step(_ago(0), action_id="stale-intent"), _context())
    assert fresh.action_id == "stale-intent"


def test_the_bound_is_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KV_MAX_CLOCK_SKEW_SECONDS", "10")
    runner = _runner()
    _open(runner)
    assert runner.settings.max_clock_skew_seconds == 10

    assert runner.evaluate(_step(_ago(5)), _context()).action == Action.allow
    with pytest.raises(ValueError, match=r"max_clock_skew_seconds \(KV_MAX_CLOCK_SKEW_SECONDS\) = 10s"):
        runner.evaluate(_step(_ago(11)), _context())


def test_a_wider_bound_accepts_an_older_timestamp() -> None:
    runner = _runner(max_clock_skew_seconds=7200)
    _open(runner)

    assert runner.evaluate(_step(_ago(3600)), _context()).action == Action.allow


@pytest.mark.parametrize("value", ["0", "-1"])
def test_a_bound_that_is_not_positive_is_refused(
    monkeypatch: pytest.MonkeyPatch, value: str,
) -> None:
    monkeypatch.setenv("KV_MAX_CLOCK_SKEW_SECONDS", value)
    with pytest.raises(KyvvuConfigError, match="KV_MAX_CLOCK_SKEW_SECONDS"):
        KyvvuSettings()


def test_record_and_restore_accept_an_old_timestamp() -> None:
    """A kyvvu-claude-style replay: a fresh runner per hook rebuilds the task.

    The history was recorded hours ago by another process. The fresh runner
    restores the task, replays the settled steps with ``record()`` and the
    open intent with ``restore_intent()``, and then evaluates a new, live
    behavior, which sees that history.
    """
    hours_ago = _ago(6 * 3600)
    runner = _runner()

    runner.restore_task(_TASK, _AGENT)
    recorded = runner.record(_step(
        hours_ago, action_id="settled", output={"status": "success"},
    ))
    runner.restore_intent(_step(hours_ago + timedelta(seconds=1), action_id="in-flight"))

    assert recorded.timestamp == hours_ago
    live = runner.evaluate(_step(_ago(0)), _context())
    assert live.action == Action.allow
    # The restored intent is settled by its own outcome, recorded late.
    runner.record(_step(
        hours_ago + timedelta(seconds=1), action_id="in-flight", output={"status": "success"},
    ))


def test_a_task_start_recorded_long_ago_replays() -> None:
    runner = _runner()
    runner.record(Behavior(
        agent_id=_AGENT, task_id=_TASK, kind=ActionKind.task_start,
        step_name="task.start", timestamp=_ago(86400),
    ))

    assert runner.evaluate(_step(_ago(0)), _context()).action == Action.allow


# ---------------------------------------------------------------------------
# kyvvu serve
# ---------------------------------------------------------------------------


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app(
        policies=[_NAMED_STEP],
        api_url="",
        api_key="",
        agent_key="",
        log_location="none",
        incident_location="none",
        sweep_enabled=False,
    ))


def _wire_step(timestamp: datetime) -> dict[str, str]:
    return {
        "agent_id": _AGENT,
        "task_id": _TASK,
        "kind": "step.model",
        "step_name": "summarize",
        "timestamp": timestamp.isoformat(),
    }


def _wire_context() -> dict[str, str]:
    return {"agent_id": _AGENT, "task_id": _TASK}


def _serve_open(client: TestClient) -> None:
    opened = client.post("/record", json={"step": {
        "agent_id": _AGENT, "task_id": _TASK, "kind": "task.start", "step_name": "task.start",
    }})
    assert opened.status_code == 200, opened.text


def test_serve_refuses_context_now(client: TestClient) -> None:
    _serve_open(client)
    response = client.post("/evaluate", json={
        "intended": _wire_step(_ago(0)),
        "context": {**_wire_context(), "now": _ago(0).isoformat()},
    })

    assert response.status_code == 422
    assert "now" in response.text


@pytest.mark.parametrize("offset", [301, -301], ids=["past", "future"])
def test_serve_answers_422_naming_both_times(client: TestClient, offset: int) -> None:
    _serve_open(client)
    stamp = _ago(offset)
    response = client.post("/evaluate", json={
        "intended": _wire_step(stamp), "context": _wire_context(),
    })

    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert "KV_MAX_CLOCK_SKEW_SECONDS" in detail
    assert stamp.strftime("%Y-%m-%dT%H:%M:%S") in detail
    assert "host's clock" in detail


def test_serve_accepts_a_timestamp_within_the_bound(client: TestClient) -> None:
    _serve_open(client)
    response = client.post("/evaluate", json={
        "intended": _wire_step(_ago(299)), "context": _wire_context(),
    })

    assert response.status_code == 200, response.text
    assert response.json()["action"] == "allow"


def test_serve_record_accepts_an_old_timestamp(client: TestClient) -> None:
    _serve_open(client)
    step = {**_wire_step(_ago(6 * 3600)), "action_id": "old-step", "output": {"status": "success"}}
    response = client.post("/record", json={"step": step, "context": _wire_context()})

    assert response.status_code == 200, response.text
