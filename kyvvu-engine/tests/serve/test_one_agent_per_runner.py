"""A serve sidecar refuses requests from agents other than its first caller."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.serve.deps import set_runner
from kyvvu_engine.serve.routes import router
from tests.fixture_policies import load_fixture_policies


@pytest.fixture
def client() -> TestClient:
    runner = KyvvuRunner(
        policies=load_fixture_policies(),
        log_location="none",
        incident_location="none",
        sweep_enabled=False,
    )
    set_runner(runner)
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def _open(client: TestClient, agent_id: str, task_id: str) -> None:
    """Open *task_id* by recording its task.start, as the sidecar requires."""
    resp = client.post("/record", json={"step": {
        "agent_id": agent_id, "task_id": task_id,
        "kind": "task.start", "step_name": "task.start",
    }})
    assert resp.status_code == 200, resp.text


def _gate(agent_id: str) -> dict[str, object]:
    return {
        "agent_id": agent_id,
        "task_id": "shared",
        "action_id": f"{agent_id}:gate",
        "kind": "step.gate",
        "step_name": "human_approval",
        "properties": {"kind": "human"},
    }


def _context(agent_id: str) -> dict[str, object]:
    return {
        "agent_id": agent_id,
        "task_id": "shared",
        "environment": "development",
        "risk_classification": "minimal",
        "agent_allowed_tools": ["run_script"],
    }


def _exec(agent_id: str) -> dict[str, object]:
    return {
        "agent_id": agent_id,
        "task_id": "shared",
        "kind": "step.exec",
        "step_name": "run_script",
        "input": {"code": "id"},
    }


@pytest.mark.parametrize("endpoint", ["evaluate", "record", "end_task"])
def test_second_agent_gets_conflict_and_first_agent_keeps_its_gate(
    client: TestClient, endpoint: str
) -> None:
    _open(client, "agent-A", "shared")
    first = client.post("/evaluate", json={
        "intended": _gate("agent-A"), "context": _context("agent-A"),
    })
    assert first.status_code == 200
    assert first.json()["action"] == "allow"
    first_record = client.post("/record", json={
        "step": {**_gate("agent-A"), "output": {"decision": "pass", "status": "success"}},
    })
    assert first_record.status_code == 200

    payloads = {
        "evaluate": {"intended": _exec("agent-B"), "context": _context("agent-B")},
        "record": {"step": {**_gate("agent-B"), "output": {"decision": "pass", "status": "success"}}},
        "end_task": {"task_id": "shared", "agent_id": "agent-B"},
    }
    refused = client.post(f"/{endpoint}", json=payloads[endpoint])
    assert refused.status_code == 409
    detail = str(refused.json()["detail"])
    assert "agent-A" in detail
    assert "agent-B" in detail

    owner = client.post("/evaluate", json={
        "intended": _exec("agent-A"), "context": _context("agent-A"),
    })
    assert owner.status_code == 200
    assert owner.json()["action"] == "allow"
    assert owner.json()["blocked"] is False
    if endpoint == "end_task":
        completed = client.post("/end_task", json={"task_id": "shared", "agent_id": "agent-A"})
        assert completed.status_code == 200


def test_end_task_without_agent_id_cannot_evict_first_agents_history(client: TestClient) -> None:
    _open(client, "agent-A", "shared")
    first = client.post("/evaluate", json={
        "intended": _gate("agent-A"), "context": _context("agent-A"),
    })
    assert first.status_code == 200
    first_record = client.post("/record", json={
        "step": {**_gate("agent-A"), "output": {"decision": "pass", "status": "success"}},
    })
    assert first_record.status_code == 200

    omitted = client.post("/end_task", json={"task_id": "shared"})
    assert omitted.status_code == 422

    owner = client.post("/evaluate", json={
        "intended": _exec("agent-A"), "context": _context("agent-A"),
    })
    assert owner.status_code == 200
    assert owner.json()["action"] == "allow"


@pytest.mark.parametrize("endpoint", ["evaluate", "record"])
def test_behavior_and_context_agent_mismatch_gets_conflict(
    client: TestClient, endpoint: str
) -> None:
    payloads = {
        "evaluate": {"intended": _gate("agent-A"), "context": _context("agent-B")},
        "record": {
            "step": {**_gate("agent-A"), "output": {"decision": "pass", "status": "success"}},
            "context": _context("agent-B"),
        },
    }
    refused = client.post(f"/{endpoint}", json=payloads[endpoint])
    assert refused.status_code == 409
    detail = str(refused.json()["detail"])
    assert "agent-A" in detail
    assert "agent-B" in detail
    _open(client, "agent-C", "shared")
    owner = client.post("/evaluate", json={
        "intended": _gate("agent-C"), "context": _context("agent-C"),
    })
    assert owner.status_code == 200
    assert owner.json()["action"] == "allow"
