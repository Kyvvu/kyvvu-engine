"""kyvvu serve answers 409 to an agent_id the platform does not serve.

``/evaluate`` already mapped :class:`AgentBindingError` to 409; ``/register_agent``
answered it with a 500, and ``/record`` told a wrong caller its task was not
open rather than that it was the wrong agent. Each now answers 409 naming the
served ``agent_id``, and ``/health`` reports it.
"""
from __future__ import annotations

import json
from typing import Any
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.serve.deps import set_runner
from kyvvu_engine.serve.routes import router

SERVED = "agent_0123456789abcdef"
WRONG = "my-agent"


class _Response:
    def __init__(self, policies: list[dict[str, Any]]) -> None:
        self._body = json.dumps(policies).encode()
        self.headers = {"X-Kyvvu-Agent-Id": SERVED}

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


_POLICIES = [{
    "id": 1,
    "name": "owner-required",
    "enforcement_point": "agent_registration",
    "rule_type": "field_not_empty",
    "params": {"field": "owner_id"},
    "severity": "critical",
    "enabled": True,
    "agent_id": SERVED,
}]


@pytest.fixture
def client() -> Any:
    runner = KyvvuRunner(settings=KyvvuSettings(
        api_url="http://localhost:8000",
        api_key="KvKey-test",
        agent_key=WRONG,
        log_location="none",
        incident_location="none",
        sweep_enabled=False,
    ))
    with patch("urllib.request.urlopen", side_effect=lambda *a, **k: _Response(_POLICIES)):
        runner.ensure_policies()
    set_runner(runner)
    app = FastAPI()
    app.include_router(router)
    yield TestClient(app)
    runner.stop()


def _context(agent_id: str) -> dict[str, Any]:
    return {"agent_id": agent_id, "environment": "development"}


def test_health_names_the_served_agent(client: TestClient) -> None:
    health = client.get("/health").json()
    assert health["agent_id"] == SERVED
    assert health["applicable_policy_count"] == health["policy_count"] == 1


def test_register_agent_under_another_id_is_a_409(client: TestClient) -> None:
    resp = client.post("/register_agent", json={
        "agent_data": {"name": "support"}, "context": _context(WRONG),
    })
    assert resp.status_code == 409, resp.text
    assert SERVED in resp.json()["detail"]
    blocked = client.post("/register_agent", json={
        "agent_data": {"name": "support"}, "context": _context(SERVED),
    })
    assert blocked.status_code == 200
    assert blocked.json()["blocked"] is True


@pytest.mark.parametrize("kind", ["task.start", "step.model"])
def test_record_under_another_id_is_refused_as_the_wrong_agent(
    client: TestClient, kind: str,
) -> None:
    """Named as the wrong agent, not as a task that is not open."""
    step: dict[str, Any] = {
        "agent_id": WRONG, "task_id": "t-1", "kind": kind, "step_name": kind,
    }
    if kind != "task.start":
        step.update(action_id="a-1", output={"ok": True})
    resp = client.post("/record", json={"step": step})
    assert resp.status_code == 409, resp.text
    detail = resp.json()["detail"]
    assert SERVED in detail and WRONG in detail
    assert "not open" not in detail


def test_evaluate_under_another_id_is_refused_as_the_wrong_agent(client: TestClient) -> None:
    resp = client.post("/evaluate", json={
        "intended": {
            "agent_id": WRONG, "task_id": "t-1", "action_id": "a-1",
            "kind": "step.model", "step_name": "call_llm",
        },
        "context": _context(WRONG),
    })
    assert resp.status_code == 409, resp.text
    assert SERVED in resp.json()["detail"]
