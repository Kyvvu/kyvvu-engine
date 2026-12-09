"""The local HTTP sidecar carries action IDs from evaluation to recording."""

from __future__ import annotations

import time
from datetime import datetime, timezone

from fastapi import FastAPI
from fastapi.testclient import TestClient

from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.serve.deps import set_runner
from kyvvu_engine.serve.routes import router


def _client(*, fail_mode: str = "open") -> tuple[TestClient, KyvvuRunner]:
    runner = KyvvuRunner(settings=KyvvuSettings(
        api_url="http://localhost:9999",
        api_key="KvKey-test",
        agent_key="test-agent",
        log_location=None,
        incident_location=None,
        sweep_enabled=False,
        fail_mode=fail_mode,
    ))
    runner._engine.load_policies([])
    runner._policies_loaded_at = time.monotonic()
    runner._last_fetch_succeeded = True
    runner._last_fetch_wall = datetime.now(timezone.utc)
    set_runner(runner)
    app = FastAPI()
    app.include_router(router)
    return TestClient(app), runner


def _open(client: TestClient, agent_id: str, task_id: str) -> None:
    """Open *task_id* by recording its task.start, as the sidecar requires."""
    resp = client.post("/record", json={"step": {
        "agent_id": agent_id, "task_id": task_id,
        "kind": "task.start", "step_name": "task.start",
    }})
    assert resp.status_code == 200, resp.text


def _step(action_id: str | None = None) -> dict[str, object]:
    step: dict[str, object] = {
        "agent_id": "agent-1",
        "task_id": "task-1",
        "kind": "step.exec",
        "step_name": "Bash",
    }
    if action_id is not None:
        step["action_id"] = action_id
    return step


def _context() -> dict[str, str]:
    return {"agent_id": "agent-1", "task_id": "task-1", "environment": "development"}


class TestServeActionIdRoundTrip:
    def test_evaluate_returns_generated_id_that_record_accepts(self) -> None:
        client, runner = _client()
        _open(client, "agent-1", "task-1")

        evaluated = client.post("/evaluate", json={"intended": _step(), "context": _context()})

        assert evaluated.status_code == 200
        action_id = evaluated.json()["action_id"]
        assert isinstance(action_id, str) and action_id

        outcome = _step(action_id)
        outcome["output"] = {"status": "success"}
        recorded = client.post("/record", json={"step": outcome, "context": _context()})

        assert recorded.status_code == 200
        history = runner._engine.get_history("task-1")
        assert [step.kind.value for step in history] == ["task.start", "step.exec"]
        assert history[-1].action_id == action_id

    def test_evaluate_preserves_caller_supplied_id_on_the_wire(self) -> None:
        client, _ = _client()
        _open(client, "agent-1", "task-1")

        evaluated = client.post("/evaluate", json={
            "intended": _step("external-tool-42"),
            "context": _context(),
        })

        assert evaluated.status_code == 200
        assert evaluated.json()["action_id"] == "external-tool-42"

    def test_blocked_evaluation_returns_its_action_id_on_the_wire(self) -> None:
        client, _ = _client(fail_mode="closed")
        _open(client, "agent-1", "task-1")

        evaluated = client.post("/evaluate", json={
            "intended": _step(),
            "context": _context(),
        })

        assert evaluated.status_code == 200
        data = evaluated.json()
        assert data["action"] == "block"
        assert data["blocked"] is True
        assert isinstance(data["action_id"], str) and data["action_id"]
