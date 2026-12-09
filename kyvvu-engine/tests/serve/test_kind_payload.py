# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The local evaluation server accepts kind on the behavior wire shape."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from kyvvu_engine.serve.app import create_app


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


def _step() -> dict[str, str]:
    return {
        "agent_id": "kind-agent",
        "task_id": "kind-task",
        "kind": "step.model",
        "step_name": "generate",
    }


def _context() -> dict[str, str]:
    return {"agent_id": "kind-agent", "task_id": "kind-task"}


def test_evaluate_and_record_accept_kind_payloads(client: TestClient) -> None:
    opened = client.post("/record", json={"step": {
        "agent_id": "kind-agent", "task_id": "kind-task",
        "kind": "task.start", "step_name": "task.start",
    }})
    assert opened.status_code == 200, opened.text
    evaluated = client.post("/evaluate", json={"intended": _step(), "context": _context()})
    assert evaluated.status_code == 200, evaluated.text

    step = {**_step(), "action_id": evaluated.json()["action_id"], "output": {"status": "success"}}
    recorded = client.post("/record", json={"step": step, "context": _context()})
    assert recorded.status_code == 200, recorded.text
    assert recorded.json()["seq"] > opened.json()["seq"]


@pytest.mark.parametrize("path,field", [("/evaluate", "intended"), ("/record", "step")])
def test_serve_rejects_step_type_with_kind_hint(
    client: TestClient, path: str, field: str,
) -> None:
    step = _step()
    step["step_type"] = step.pop("kind")
    step["action_id"] = "legacy-key-action"
    response = client.post(path, json={field: step, "context": _context()})

    assert response.status_code == 422
    assert "step_type" in response.text
    assert "kind" in response.text
