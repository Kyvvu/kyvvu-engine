"""FastAPI TestClient integration tests for kyvvu-serve.

Covers:
- Health endpoint
- Evaluate (allow + validation errors)
- Register agent (allow + block with violation details)
- Record (step numbering)
- End task (flush + eviction)
- Full agent lifecycle (register → evaluate/record × N → end_task → eviction)
- Policy enforcement (max_steps → block)
- Concurrent task isolation
- Error handling (malformed payloads)
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.serve.deps import set_runner
from kyvvu_engine.serve.routes import router

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _make_client(policies: list[dict]) -> TestClient:
    """Build a TestClient with given policies pre-loaded."""
    settings = KyvvuSettings(
        api_url="http://localhost:9999",
        api_key="KvKey-test",
        agent_key="test-agent",
        log_location=None,
        incident_location=None,
    )
    runner = KyvvuRunner(settings=settings)
    runner._engine.load_policies(policies)
    with runner._policy_lock:
        runner._policies_loaded_at = time.monotonic()
        runner._last_fetch_succeeded = True
        runner._last_fetch_wall = datetime.now(timezone.utc)

    set_runner(runner)
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


@pytest.fixture()
def client():
    """Standard client with kind allowlist and registration name check."""
    return _make_client([
        {
            "id": 1, "name": "block-unknown", "enforcement_point": "step_execution",
            "rule_type": "field_in_list",
            "params": {"field": "kind", "values": [
                "step.model", "step.resource", "step.gate",
                "step.message", "step.credential", "step.self",
                "step.exec", "step.unknown",
                "task.start", "task.end", "task.error", "task.idle",
            ]},
            "severity": "critical", "enabled": True,
        },
        {
            "id": 2, "name": "require-name", "enforcement_point": "agent_registration",
            "rule_type": "field_not_empty",
            "params": {"field": "name"},
            "severity": "critical", "enabled": True,
        },
    ])


@pytest.fixture()
def enforcement_client():
    """Client with execution_max_steps policy for step.model (max 2).

    Uses severity=critical so the aggregator produces action=block (not warn).
    """
    return _make_client([
        {
            "id": 10, "name": "max-model-steps", "enforcement_point": "step_execution",
            "rule_type": "execution_max_steps",
            "params": {"kind": "step.model", "max_steps": 2},
            "severity": "critical", "enabled": True,
        },
    ])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _eval_payload(task_id: str, kind: str, verb: str | None = None, step_name: str = "s"):
    return {
        "intended": {
            "agent_id": "agent-1", "task_id": task_id,
            "action_id": f"{task_id}:{kind}:{step_name}",
            "kind": kind,
            **({"verb": verb} if verb is not None else {}),
            "step_name": step_name,
        },
        "context": {
            "agent_id": "agent-1", "task_id": task_id,
            "environment": "production",
        },
    }


def _record_payload(task_id: str, kind: str, verb: str | None = None, step_name: str = "s"):
    return {
        "step": {
            "agent_id": "agent-1", "task_id": task_id,
            "action_id": f"{task_id}:{kind}:{step_name}",
            "kind": kind,
            **({"verb": verb} if verb is not None else {}),
            "step_name": step_name,
            **({"output": {"status": "success"}} if kind.startswith("step.") else {}),
        },
    }


def _open(client: TestClient, task_id: str, agent_id: str = "agent-1") -> None:
    """Open *task_id* by recording its task.start, as the sidecar requires."""
    resp = client.post("/record", json={"step": {
        "agent_id": agent_id, "task_id": task_id,
        "kind": "task.start", "step_name": "task.start",
    }})
    assert resp.status_code == 200, resp.text


# ---------------------------------------------------------------------------
# GET /health
# ---------------------------------------------------------------------------


class TestHealth:
    def test_health_returns_policy_status(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        data = resp.json()
        assert "policy_count" in data
        assert "instance_id" in data
        assert "last_fetch_succeeded" in data
        assert "ttl_remaining_seconds" in data
        assert data["policy_count"] == 2


# ---------------------------------------------------------------------------
# POST /evaluate
# ---------------------------------------------------------------------------


class TestEvaluate:
    def test_evaluate_allow(self, client):
        _open(client, "task-1")
        resp = client.post("/evaluate", json=_eval_payload("task-1", "step.model"))
        assert resp.status_code == 200
        data = resp.json()
        assert data["action"] == "allow"
        assert data["blocked"] is False

    def test_evaluate_missing_fields(self, client):
        resp = client.post("/evaluate", json={
            "intended": {"agent_id": "a"},
            "context": {"agent_id": "a"},
        })
        assert resp.status_code == 422


# ---------------------------------------------------------------------------
# POST /register_agent
# ---------------------------------------------------------------------------


class TestRegisterAgent:
    def test_register_allow(self, client):
        resp = client.post("/register_agent", json={
            "agent_data": {"name": "my-agent", "purpose": "testing"},
            "context": {"agent_id": "agent-1", "environment": "production"},
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["action"] == "allow"
        assert data["blocked"] is False

    def test_register_block_empty_name(self, client):
        resp = client.post("/register_agent", json={
            "agent_data": {"name": "", "purpose": "testing"},
            "context": {"agent_id": "agent-1", "environment": "production"},
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["action"] == "block"
        assert data["blocked"] is True

    def test_register_block_carries_violation_details(self, client):
        """Blocked registration response includes policy name and violated flag."""
        resp = client.post("/register_agent", json={
            "agent_data": {"name": "", "purpose": "testing"},
            "context": {"agent_id": "agent-1", "environment": "production"},
        })
        data = resp.json()
        assert data["blocked"] is True
        policies = data["policies"]
        assert len(policies) >= 1
        violated = [p for p in policies if p["violated"]]
        assert len(violated) >= 1
        assert violated[0]["name"] == "require-name"


# ---------------------------------------------------------------------------
# POST /record
# ---------------------------------------------------------------------------


class TestRecord:
    def test_record_step(self, client):
        _open(client, "task-1")
        resp = client.post("/record", json=_record_payload("task-1", "step.model"))
        assert resp.status_code == 200
        data = resp.json()
        assert data["seq"] == 2
        assert data["task_id"] == "task-1"

    def test_record_increments(self, client):
        _open(client, "task-rec")
        first = client.post("/record", json=_record_payload("task-rec", "step.model", step_name="s1"))
        resp = client.post("/record", json=_record_payload("task-rec", "step.resource", verb="GET", step_name="s2"))
        assert resp.json()["seq"] > first.json()["seq"]


# ---------------------------------------------------------------------------
# POST /end_task
# ---------------------------------------------------------------------------


class TestEndTask:
    def test_end_task(self, client):
        _open(client, "task-end")
        client.post("/record", json=_record_payload("task-end", "step.model"))
        resp = client.post("/end_task", json={"task_id": "task-end", "agent_id": "agent-1"})
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"

    def test_end_task_unknown_is_conflict(self, client):
        resp = client.post("/end_task", json={"task_id": "never-existed", "agent_id": "agent-1"})
        assert resp.status_code == 409

    def test_end_task_twice_is_conflict(self, client):
        _open(client, "task-twice")
        assert client.post("/end_task", json={"task_id": "task-twice", "agent_id": "agent-1"}).status_code == 200
        resp = client.post("/end_task", json={"task_id": "task-twice", "agent_id": "agent-1"})
        assert resp.status_code == 409


# ---------------------------------------------------------------------------
# Full agent lifecycle
# ---------------------------------------------------------------------------


class TestFullAgentLifecycle:
    """Register → evaluate/record × N → end_task → verify history eviction."""

    def test_lifecycle(self, client):
        tid = "lifecycle-001"

        # 1. Register agent
        resp = client.post("/register_agent", json={
            "agent_data": {"name": "lifecycle-agent", "purpose": "test"},
            "context": {"agent_id": "agent-1", "environment": "production"},
        })
        assert resp.json()["action"] == "allow"

        # 2. Evaluate + record task.start (task steps have no verb)
        resp = client.post("/evaluate", json={
            "intended": {
                "agent_id": "agent-1", "task_id": tid,
                "kind": "task.start",
                "step_name": "begin",
            },
            "context": {"agent_id": "agent-1", "task_id": tid, "environment": "production"},
        })
        assert resp.json()["action"] == "allow"
        resp = client.post("/record", json={
            "step": {
                "agent_id": "agent-1", "task_id": tid,
                "kind": "task.start",
                "step_name": "begin",
            },
        })
        assert resp.json()["seq"] == 1

        # 3. Evaluate + record step.model
        resp = client.post("/evaluate", json=_eval_payload(tid, "step.model", step_name="llm_call"))
        assert resp.json()["action"] == "allow"
        resp = client.post("/record", json=_record_payload(tid, "step.model", step_name="llm_call"))
        assert resp.json()["seq"] == 2

        # 4. Evaluate + record step.resource
        resp = client.post("/evaluate", json=_eval_payload(tid, "step.resource", verb="GET", step_name="fetch_data"))
        assert resp.json()["action"] == "allow"
        resp = client.post("/record", json=_record_payload(tid, "step.resource", verb="GET", step_name="fetch_data"))
        assert resp.json()["seq"] == 3

        # 5. Evaluate + record task.end (task steps have no verb)
        resp = client.post("/evaluate", json={
            "intended": {
                "agent_id": "agent-1", "task_id": tid,
                "kind": "task.end",
                "step_name": "finish",
            },
            "context": {"agent_id": "agent-1", "task_id": tid, "environment": "production"},
        })
        assert resp.json()["action"] == "allow"
        resp = client.post("/record", json={
            "step": {
                "agent_id": "agent-1", "task_id": tid,
                "kind": "task.end",
                "step_name": "finish",
            },
        })
        assert resp.json()["seq"] == 4

        # 6. End task
        resp = client.post("/end_task", json={"task_id": tid, "agent_id": "agent-1"})
        assert resp.json()["status"] == "ok"
        assert resp.json()["task_id"] == tid

        # 7. The ended task_id is never reused: no write restarts its seq
        resp = client.post("/record", json=_record_payload(tid, "step.model", step_name="new_task"))
        assert resp.status_code == 409
        resp = client.post("/record", json={"step": {
            "agent_id": "agent-1", "task_id": tid, "kind": "task.start", "step_name": "again",
        }})
        assert resp.status_code == 409


# ---------------------------------------------------------------------------
# Policy enforcement (block propagation)
# ---------------------------------------------------------------------------


class TestPolicyEnforcement:
    """Verify that policies actually block steps via the HTTP API."""

    def test_max_steps_blocks_third_model_step(self, enforcement_client):
        """execution_max_steps(max=2) blocks the 3rd step.model."""
        tid = "enforce-001"
        _open(enforcement_client, tid)

        # Record 2 step.model steps (within budget)
        enforcement_client.post("/record", json=_record_payload(tid, "step.model", step_name="m1"))
        enforcement_client.post("/record", json=_record_payload(tid, "step.model", step_name="m2"))

        # 3rd step.model should be blocked
        resp = enforcement_client.post("/evaluate", json=_eval_payload(tid, "step.model", step_name="m3"))
        data = resp.json()
        assert data["action"] == "block"
        assert data["blocked"] is True

        # Verify policy details in response
        policies = data["policies"]
        violated = [p for p in policies if p["violated"]]
        assert len(violated) == 1
        assert violated[0]["name"] == "max-model-steps"
        assert violated[0]["severity"] == "critical"

    def test_different_step_type_not_blocked(self, enforcement_client):
        """step.resource is not affected by the step.model budget."""
        tid = "enforce-002"
        _open(enforcement_client, tid)
        enforcement_client.post("/record", json=_record_payload(tid, "step.model", step_name="m1"))
        enforcement_client.post("/record", json=_record_payload(tid, "step.model", step_name="m2"))

        # step.resource is unaffected by step.model max
        resp = enforcement_client.post("/evaluate", json=_eval_payload(tid, "step.resource", verb="GET", step_name="r1"))
        assert resp.json()["action"] == "allow"


# ---------------------------------------------------------------------------
# Concurrent tasks
# ---------------------------------------------------------------------------


class TestConcurrentTasks:
    """Two tasks running simultaneously have independent histories."""

    def test_independent_histories(self, enforcement_client):
        """Steps in task-A don't affect policy evaluation for task-B."""
        _open(enforcement_client, "task-A")
        _open(enforcement_client, "task-B")
        # Fill task-A to max budget (2 step.model)
        enforcement_client.post("/record", json=_record_payload("task-A", "step.model", step_name="a1"))
        enforcement_client.post("/record", json=_record_payload("task-A", "step.model", step_name="a2"))

        # task-B should still be allowed its own step.model steps
        enforcement_client.post("/record", json=_record_payload("task-B", "step.model", step_name="b1"))
        resp = enforcement_client.post("/evaluate", json=_eval_payload("task-B", "step.model", step_name="b2"))
        assert resp.json()["action"] == "allow"

        # task-A should be blocked
        resp = enforcement_client.post("/evaluate", json=_eval_payload("task-A", "step.model", step_name="a3"))
        assert resp.json()["action"] == "block"

    def test_end_task_only_affects_own_history(self, enforcement_client):
        """Ending task-A doesn't evict task-B's history."""
        _open(enforcement_client, "task-X")
        _open(enforcement_client, "task-Y")
        enforcement_client.post("/record", json=_record_payload("task-X", "step.model", step_name="x1"))
        first_y = enforcement_client.post("/record", json=_record_payload("task-Y", "step.model", step_name="y1"))

        # End task-X
        enforcement_client.post("/end_task", json={"task_id": "task-X", "agent_id": "agent-1"})

        # task-Y still has its history (seq keeps increasing)
        resp = enforcement_client.post("/record", json=_record_payload("task-Y", "step.model", step_name="y2"))
        assert resp.json()["seq"] > first_y.json()["seq"]

        # task-X is closed: it is never reopened
        resp = enforcement_client.post("/record", json=_record_payload("task-X", "step.model", step_name="x2"))
        assert resp.status_code == 409


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------


class TestErrorHandling:
    """Malformed payloads return clear errors, not 500 tracebacks."""

    def test_evaluate_invalid_step_type(self, client):
        """Invalid kind returns 422, not 500."""
        resp = client.post("/evaluate", json={
            "intended": {
                "agent_id": "a", "task_id": "t",
                "kind": "not.a.valid.type", "verb": "POST",
                "step_name": "x",
            },
            "context": {"agent_id": "a", "task_id": "t", "environment": "dev"},
        })
        assert resp.status_code == 422

    def test_record_rejects_unknown_field(self, client):
        """An unknown Behavior field returns 422 (Behavior forbids extras)."""
        resp = client.post("/record", json={
            "step": {
                "agent_id": "a", "task_id": "t",
                "scope": "step", "kind": "step.model",
                "step_name": "x",
            },
        })
        assert resp.status_code == 422

    def test_register_missing_context(self, client):
        """Register without context returns 422."""
        resp = client.post("/register_agent", json={
            "agent_data": {"name": "agent"},
        })
        assert resp.status_code == 422

    def test_evaluate_empty_body(self, client):
        """Empty JSON body returns 422."""
        resp = client.post("/evaluate", json={})
        assert resp.status_code == 422


class TestContextStrictness:
    """``context`` rejects unknown keys and bad enum values with a 422."""

    _INTENDED = {
        "agent_id": "a", "task_id": "t", "kind": "step.model",
        "step_name": "x",
    }

    def _post(self, client, path, context):
        if path == "/evaluate":
            body = {"intended": self._INTENDED, "context": context}
        else:
            body = {"agent_data": {"name": "agent"}, "context": context}
        return client.post(path, json=body)

    @pytest.mark.parametrize("path", ["/evaluate", "/register_agent"])
    def test_misspelt_key_is_422_naming_the_key(self, client, path):
        resp = self._post(client, path, {"agent_id": "a", "agent_allowed_tool": ["x"]})
        assert resp.status_code == 422
        assert "agent_allowed_tool" in resp.text

    @pytest.mark.parametrize("path", ["/evaluate", "/register_agent"])
    @pytest.mark.parametrize(
        ("key", "value"),
        [("environment", "dev"), ("risk_classification", "super")],
    )
    def test_bad_enum_value_is_422(self, client, path, key, value):
        resp = self._post(client, path, {"agent_id": "a", key: value})
        assert resp.status_code == 422
        assert key in resp.text

    @pytest.mark.parametrize("path", ["/evaluate", "/register_agent"])
    def test_valid_context_still_accepted(self, client, path):
        _open(client, "t", agent_id="a")
        resp = self._post(client, path, {
            "agent_id": "a", "task_id": "t", "environment": "qa",
            "risk_classification": "unclassified", "agent_name": "n",
            "agent_allowed_tools": ["x"],
        })
        assert resp.status_code == 200


def test_unknown_or_lower_case_verb_message_names_the_step_type(client):
    """A verb outside the vocabulary says which step type it was given to."""
    resp = client.post("/record", json={"step": {
        "agent_id": "a", "task_id": "t", "kind": "step.model",
        "verb": "post", "step_name": "x",
    }})
    assert resp.status_code == 422
    assert "step.model" in resp.text and "upper case" in resp.text
