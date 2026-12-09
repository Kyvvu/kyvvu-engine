# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The sidecar enforces the task lifecycle: a task opens with its task.start.

Before a task's ``task.start`` is recorded the only write accepted is an
``/evaluate`` of that ``task.start``. Anything else, a second start, and an
``/end_task`` for a task never opened are 409; so is any write after the task
ended. Duplicate ``action_id`` and reserved ``kyvvu.`` meta keys are 422.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from kyvvu_engine.serve.app import create_app

AGENT = "life-agent"


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app(
        policies=[],
        api_url="",
        api_key="",
        agent_key="",
        log_location="none",
        incident_location="none",
        sweep_enabled=False,
    ))


def _ctx(task_id: str) -> dict[str, Any]:
    return {"agent_id": AGENT, "task_id": task_id}


def _start(task_id: str) -> dict[str, Any]:
    return {"agent_id": AGENT, "task_id": task_id, "kind": "task.start", "step_name": "start"}


def _model(task_id: str, **extra: Any) -> dict[str, Any]:
    return {"agent_id": AGENT, "task_id": task_id, "kind": "step.model", "step_name": "m", **extra}


def _open(client: TestClient, task_id: str) -> None:
    assert client.post("/evaluate", json={"intended": _start(task_id), "context": _ctx(task_id)}).status_code == 200
    assert client.post("/record", json={"step": _start(task_id)}).status_code == 200


def test_a_step_before_task_start_is_a_conflict(client: TestClient) -> None:
    evaluated = client.post("/evaluate", json={"intended": _model("t"), "context": _ctx("t")})
    recorded = client.post("/record", json={
        "step": _model("t", action_id="a", output={"status": "success"}),
    })
    assert (evaluated.status_code, recorded.status_code) == (409, 409)
    assert "task.start" in evaluated.json()["detail"]


def test_a_second_task_start_is_a_conflict(client: TestClient) -> None:
    _open(client, "t")
    assert client.post("/record", json={"step": _start("t")}).status_code == 409
    again = client.post("/evaluate", json={"intended": _start("t"), "context": _ctx("t")})
    assert again.status_code == 409


def test_end_task_for_a_task_never_opened_is_a_conflict(client: TestClient) -> None:
    resp = client.post("/end_task", json={"task_id": "ghost", "agent_id": AGENT})
    assert resp.status_code == 409


def test_an_ended_task_cannot_be_reopened(client: TestClient) -> None:
    _open(client, "t")
    assert client.post("/end_task", json={"task_id": "t", "agent_id": AGENT}).status_code == 200
    assert client.post("/record", json={"step": _start("t")}).status_code == 409
    resp = client.post("/evaluate", json={"intended": _model("t"), "context": _ctx("t")})
    assert resp.status_code == 409


def test_the_documented_flow_succeeds(client: TestClient) -> None:
    _open(client, "t")
    evaluated = client.post("/evaluate", json={"intended": _model("t"), "context": _ctx("t")})
    action_id = evaluated.json()["action_id"]
    first = client.post("/record", json={
        "step": _model("t", action_id=action_id, output={"status": "success"}),
    })
    end = {"agent_id": AGENT, "task_id": "t", "kind": "task.end", "step_name": "end"}
    assert client.post("/evaluate", json={"intended": end, "context": _ctx("t")}).status_code == 200
    last = client.post("/record", json={"step": end})
    assert first.status_code == last.status_code == 200
    assert last.json()["seq"] > first.json()["seq"]
    assert client.post("/end_task", json={"task_id": "t", "agent_id": AGENT}).status_code == 200


def test_a_duplicate_action_id_is_unprocessable(client: TestClient) -> None:
    _open(client, "t")
    done = _model("t", action_id="dup", output={"status": "success"})
    assert client.post("/record", json={"step": done}).status_code == 200
    assert client.post("/record", json={"step": done}).status_code == 422
    resp = client.post("/evaluate", json={"intended": _model("t", action_id="dup"), "context": _ctx("t")})
    assert resp.status_code == 422


@pytest.mark.parametrize("path,field", [("/evaluate", "intended"), ("/record", "step")])
def test_a_reserved_meta_key_is_unprocessable(client: TestClient, path: str, field: str) -> None:
    _open(client, "t")
    step = _model("t", action_id="m1", meta={"kyvvu.eval": {"action": "allow"}})
    if field == "step":
        step["output"] = {"status": "success"}
    resp = client.post(path, json={field: step, "context": _ctx("t")})
    assert resp.status_code == 422
    assert "reserved" in resp.text
