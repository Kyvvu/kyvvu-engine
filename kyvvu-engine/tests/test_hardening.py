"""Hardening tests — thread safety, exception handling, serve routes, path_tracker.

Covers gaps identified in the kyvvu-engine review:
- gap 18: Thread safety — concurrent record/evaluate/end_task
- gap 19: Rule exception recovery — a logged violation at the policy's severity
- gap 20: Serve layer — record and end_task routes
- gap 21: path_tracker — empty task_id validation
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone

import pytest

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.path_tracker import PathTracker
from kyvvu_engine.schemas import (
    Action,
    ActionKind,
    Behavior,
    EvalContext,
    PolicyDefinition,
)


def _behavior(task_id: str = "task_1", step_type=ActionKind.step_model) -> Behavior:
    return Behavior(
        agent_id="agent_test",
        task_id=task_id,
        timestamp=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        kind=step_type,
        step_name="test_step",
    )


def _context(task_id: str = "task_1") -> EvalContext:
    return EvalContext(
        agent_id="agent_test",
        task_id=task_id,
        environment="development",
    )


# ---------------------------------------------------------------------------
# gap 18: Thread safety
# ---------------------------------------------------------------------------


class TestConcurrentRecordEvaluate:
    """Verify record() and evaluate() can run concurrently without crashing."""

    def test_concurrent_record_and_evaluate(self):
        """Multiple threads record and evaluate on different tasks without error."""
        engine = PolicyEngine()
        engine.load_policies([
            PolicyDefinition(
                id=1, name="field_check", enforcement_point="step_execution",
                rule_type="field_not_empty", params={"field": "step_name"},
                severity="medium",
            ).model_dump()
        ])

        errors = []

        def _worker(task_id: str, n: int):
            try:
                for _i in range(n):
                    b = _behavior(task_id=task_id)
                    engine.record(b)
                    engine.evaluate(b, _context(task_id=task_id))
                engine.end_task(task_id)
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=_worker, args=(f"task_{i}", 20))
            for i in range(5)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors, f"Concurrent access raised: {errors}"

    def test_concurrent_end_task_is_safe(self):
        """Multiple threads calling end_task on same ID doesn't crash."""
        engine = PolicyEngine()
        engine.record(_behavior(task_id="shared"))
        engine.record(_behavior(task_id="shared"))

        errors = []

        def _end():
            try:
                engine.end_task("shared")
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_end) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors


# ---------------------------------------------------------------------------
# Rule exceptions are logged and returned as policy violations
# ---------------------------------------------------------------------------


class TestRuleErrorsAreLoggedViolations:
    """Both enforcement points retain error logs and policy decisions."""

    def test_step_rule_error_warns_and_logs_its_policy(self, caplog):
        """A high-severity step rule error warns and names its rule in the log."""
        from kyvvu_engine.rules import PolicyRule

        @PolicyRule.register(
            name="_test_broken_rule",
            description="Always raises for testing",
            params_schema={},
            enforcement_points=["step_execution"],
        )
        def _broken(data, params, context):
            raise RuntimeError("intentional test failure")

        engine = PolicyEngine()
        engine.load_policies([
            PolicyDefinition(
                id=99, name="Broken Policy", enforcement_point="step_execution",
                rule_type="_test_broken_rule", params={}, severity="high",
            ).model_dump()
        ])

        with caplog.at_level(logging.ERROR, logger="kyvvu_engine.engine"):
            result = engine.evaluate(_behavior(), _context())

        assert result.action == Action.warn
        assert result.risk_score == 0.75
        assert len(result.policies) == 1
        violation = result.policies[0]
        assert violation.name == "Broken Policy"
        assert violation.violated is True
        assert violation.violation_details is not None
        assert "intentional test failure" in str(violation.violation_details["error"])
        assert any("_test_broken_rule" in r.message for r in caplog.records), (
            "Expected rule type in error log"
        )

    def test_registration_rule_error_warns_and_logs_its_policy(self, caplog):
        """A high-severity registration rule error warns and names its rule."""
        from kyvvu_engine.rules import PolicyRule

        @PolicyRule.register(
            name="_test_broken_reg_rule",
            description="Always raises for testing",
            params_schema={},
            enforcement_points=["agent_registration"],
        )
        def _broken(data, params, context):
            raise RuntimeError("intentional registration failure")

        engine = PolicyEngine()
        engine.load_policies([
            PolicyDefinition(
                id=98, name="Broken Reg Policy", enforcement_point="agent_registration",
                rule_type="_test_broken_reg_rule", params={}, severity="high",
            ).model_dump()
        ])

        with caplog.at_level(logging.ERROR, logger="kyvvu_engine.engine"):
            result = engine.evaluate_registration({"name": "x"}, _context())

        assert result.action == Action.warn
        assert result.risk_score == 0.75
        assert len(result.policies) == 1
        violation = result.policies[0]
        assert violation.name == "Broken Reg Policy"
        assert violation.violated is True
        assert violation.violation_details is not None
        assert "intentional registration failure" in str(violation.violation_details["error"])
        assert any("_test_broken_reg_rule" in r.message for r in caplog.records), (
            "Expected rule type in error log for the agent_registration enforcement point"
        )
        assert any("agent_registration" in r.message for r in caplog.records), (
            "Expected the enforcement point label in the error log"
        )


# ---------------------------------------------------------------------------
# gap 20: Serve routes — record and end_task
# ---------------------------------------------------------------------------


class TestServeRecordAndEndTask:
    """Test POST /record and POST /end_task serve endpoints."""

    @pytest.fixture
    def client(self):
        """Build a test client with a minimal runner (no API connectivity)."""
        try:
            from fastapi.testclient import TestClient
        except ImportError:
            pytest.skip("fastapi not installed")

        from kyvvu_engine.serve.app import create_app

        app = create_app(
            agent_key="test-agent",
            api_key="test-key",
            api_url="http://127.0.0.1:1",
            log_location=None,
            incident_location=None,
        )
        return TestClient(app)

    @staticmethod
    def _open(client, task_id):
        resp = client.post("/record", json={"step": {
            "agent_id": "agent_x", "task_id": task_id,
            "kind": "task.start", "step_name": "task.start",
        }})
        assert resp.status_code == 200, resp.text

    def test_record_returns_step_and_task_id(self, client):
        """POST /record returns a RecordResponse with step number and task_id."""
        self._open(client, "task_abc")
        resp = client.post("/record", json={
            "step": {
                "agent_id": "agent_x",
                "task_id": "task_abc",
                "timestamp": "2026-01-01T12:00:00Z",
                "kind": "step.model",
                "step_name": "llm_call",
                "action_id": "record-action",
                "output": {"status": "success"},
            }
        })
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["seq"] == 2
        assert data["task_id"] == "task_abc"

    def test_end_task_returns_ok(self, client):
        """POST /end_task returns EndTaskResponse with status ok."""
        # Open the task first so there's something to end
        self._open(client, "task_xyz")
        client.post("/record", json={
            "step": {
                "agent_id": "agent_x",
                "task_id": "task_xyz",
                "timestamp": "2026-01-01T12:00:00Z",
                "kind": "step.model",
                "step_name": "llm_call",
                "action_id": "end-task-action",
            }
        })
        resp = client.post("/end_task", json={"task_id": "task_xyz", "agent_id": "agent_x"})
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["status"] == "ok"
        assert data["task_id"] == "task_xyz"


# ---------------------------------------------------------------------------
# gap 21: PathTracker — empty task_id validation
# ---------------------------------------------------------------------------


class TestPathTrackerValidation:
    """Verify that PathTracker rejects empty task_id."""

    def test_empty_task_id_raises(self):
        tracker = PathTracker()
        b = _behavior(task_id="valid")
        # model_copy to set task_id="" since Behavior might validate
        b_empty = b.model_copy(update={"task_id": ""})
        with pytest.raises(ValueError, match="non-empty"):
            tracker.record(b_empty)

    def test_none_task_id_raises(self):
        tracker = PathTracker()
        b = _behavior(task_id="valid")
        b_none = b.model_copy(update={"task_id": None})
        with pytest.raises((ValueError, TypeError)):
            tracker.record(b_none)
