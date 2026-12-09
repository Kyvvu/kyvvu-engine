"""Tests for KyvvuRunner I/O behavior — Phase E."""
from __future__ import annotations

import json
import urllib.error
from datetime import datetime, timezone
from unittest.mock import patch

from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import (
    Action,
    ActionKind,
    Behavior,
    EvalResult,
    PolicyResult,
    PolicyStatus,
)
from tests._lifecycle import start_task


def _settings(**overrides):
    defaults = dict(
        api_url="http://localhost:8000",
        api_key="KvKey-test",
        agent_key="test-agent",
        log_location=None,  # Prevent stdout trace in tests by default
    )
    defaults.update(overrides)
    return KyvvuSettings(**defaults)


def _b(task_id="task-1", **kwargs):
    defaults = dict(
        agent_id="agent-1", task_id=task_id,
        action_id="test-runner-step",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=ActionKind.step_model, verb=None,
        step_name="call_llm", properties={},
        input={"prompt": "hello"}, output={"text": "world"},
    )
    defaults.update(kwargs)
    return Behavior(**defaults)


# ---------------------------------------------------------------------------
# E.2: stdout sinks
# ---------------------------------------------------------------------------


class TestStdoutSinks:
    def test_log_location_none_skips_post(self):
        """log_location=None → end_task does not POST or print."""
        runner = KyvvuRunner(settings=_settings(log_location=None))
        runner._engine.load_policies([])

        # Buffer a step manually
        start_task(runner, "task-1", agent_id="agent-1")
        runner.record(_b())
        with patch("builtins.print") as mock_print:
            runner.end_task("task-1")
        mock_print.assert_not_called()

    def test_log_location_stdout_writes_json(self, capsys):
        """log_location='stdout' → end_task prints JSON to stdout."""
        runner = KyvvuRunner(settings=_settings(log_location="stdout"))
        runner._engine.load_policies([])
        start_task(runner, "task-1", agent_id="agent-1")
        runner.record(_b())
        runner.end_task("task-1")

        captured = capsys.readouterr()
        payload = json.loads(captured.out.strip())
        assert payload["task_id"] == "task-1"
        assert [s["kind"] for s in payload["steps"]] == ["task.start", "step.model"]

    def test_incident_sink_disabled_skips(self):
        """Disabled incident sink (no exporter) → no incident reporting."""
        # log_location=None and incident_location unset → inherit → None.
        runner = KyvvuRunner(settings=_settings(incident_location=None))
        assert runner._incident_exporter is None
        # Should not raise or print
        result = EvalResult(
            risk_score=1.0, action=Action.block,
            policies=[PolicyResult(policy_id=1, name="p", severity="critical", violated=True)],
        )
        runner._maybe_report_incident(_b(), result)
        # No assertion needed — just verifying no error

    def test_incident_location_stdout_writes_json(self, capsys):
        """incident_location='stdout' → incident prints JSON to stdout."""
        runner = KyvvuRunner(settings=_settings(incident_location="stdout"))
        result = EvalResult(
            risk_score=1.0, action=Action.block,
            policies=[PolicyResult(
                policy_id=1, name="p", rule_type="field_not_empty",
                severity="critical", violated=True,
            )],
        )
        runner._maybe_report_incident(_b(), result)

        captured = capsys.readouterr()
        payload = json.loads(captured.out.strip())
        assert payload["enforcement_point"] == "step_execution"
        assert payload["action"] == "block"
        assert len(payload["violations"]) == 1
        assert payload["violations"][0]["rule_type"] == "field_not_empty"

    def test_incident_inherits_trace_stdout_sink(self, capsys):
        """Unset incident_location with log_location='stdout' → incidents print."""
        runner = KyvvuRunner(settings=_settings(log_location="stdout"))
        result = EvalResult(
            risk_score=1.0, action=Action.block,
            policies=[PolicyResult(policy_id=1, name="p", severity="critical", violated=True)],
        )
        runner._maybe_report_incident(_b(), result)

        captured = capsys.readouterr()
        payload = json.loads(captured.out.strip())
        assert payload["enforcement_point"] == "step_execution"
        assert payload["action"] == "block"


# ---------------------------------------------------------------------------
# E.4: Payload redaction
# ---------------------------------------------------------------------------


class TestPayloadRedaction:
    def test_full_payloads_preserved(self):
        """log_payloads='full' → input/output sent as-is."""
        runner = KyvvuRunner(settings=_settings(log_location="stdout", log_payloads="full"))
        runner._engine.load_policies([])
        start_task(runner, "task-1", agent_id="agent-1")
        runner.record(_b(input={"prompt": "hello"}, output={"text": "world"}))
        steps = runner._build_step_dicts(runner._task_buffers["task-1"])
        step = steps[-1]
        assert step["input"] == {"prompt": "hello"}
        assert step["output"] == {"text": "world"}

    def test_metadata_only_redacts(self):
        """log_payloads='metadata_only' → input/output redacted."""
        runner = KyvvuRunner(settings=_settings(log_location="stdout", log_payloads="metadata_only"))
        runner._engine.load_policies([])
        start_task(runner, "task-1", agent_id="agent-1")
        runner.record(_b(input={"prompt": "hello", "ctx": "data"}, output={"text": "world"}))
        steps = runner._build_step_dicts(runner._task_buffers["task-1"])
        step = steps[-1]

        assert step["input"]["redacted"] is True
        assert set(step["input"]["keys"]) == {"prompt", "ctx"}
        assert step["input"]["length"] == 2

        assert step["output"]["redacted"] is True
        assert step["output"]["keys"] == ["text"]
        assert step["output"]["length"] == 1

    def test_metadata_only_none_input(self):
        """An absent payload stays absent in metadata_only mode."""
        runner = KyvvuRunner(settings=_settings(log_location="stdout", log_payloads="metadata_only"))
        steps = runner._build_step_dicts([_b(input=None, output={"text": "world"})])
        step = steps[0]
        assert "input" not in step
        assert step["output"]["redacted"] is True
        assert KyvvuRunner._redact(None) is None


# ---------------------------------------------------------------------------
# E.3: Instance identification
# ---------------------------------------------------------------------------


class TestInstanceId:
    def test_instance_id_set_on_runner(self):
        runner = KyvvuRunner(settings=_settings(instance_id="my-worker"))
        assert runner.instance_id.startswith("my-worker-")

    def test_instance_id_uuid_fallback(self):
        runner = KyvvuRunner(settings=_settings())
        assert len(runner.instance_id) == 36  # UUID format


# ---------------------------------------------------------------------------
# E.6: policy_status()
# ---------------------------------------------------------------------------


class TestPolicyStatus:
    def test_initial_status(self):
        runner = KyvvuRunner(settings=_settings())
        status = runner.policy_status()
        assert isinstance(status, PolicyStatus)
        assert status.policy_count == 0
        assert status.last_fetch_at is None
        assert status.last_fetch_succeeded is False
        assert status.instance_id == runner.instance_id
        assert status.ttl_remaining_seconds == 0.0

    def test_status_after_successful_load(self):
        runner = KyvvuRunner(settings=_settings())
        # Manually load policies to simulate a successful fetch
        runner._engine.load_policies([{
            "id": 1, "name": "p1", "enforcement_point": "step_execution",
            "rule_type": "field_not_empty", "params": {"field": "step_name"},
            "severity": "low", "enabled": True,
        }])
        import time
        with runner._policy_lock:
            runner._policies_loaded_at = time.monotonic()
            runner._last_fetch_succeeded = True
            runner._last_fetch_wall = datetime.now(timezone.utc)

        status = runner.policy_status()
        assert status.policy_count == 1
        assert status.last_fetch_at is not None
        assert status.last_fetch_succeeded is True
        assert status.ttl_remaining_seconds > 0

    def test_status_after_failed_fetch(self):
        runner = KyvvuRunner(settings=_settings())
        import time
        with runner._policy_lock:
            runner._policies_loaded_at = time.monotonic()
            runner._last_fetch_succeeded = False

        status = runner.policy_status()
        assert status.last_fetch_succeeded is False
        assert status.last_fetch_at is None  # only set on success

    def test_ttl_expired(self):
        runner = KyvvuRunner(settings=_settings(policy_ttl_seconds=1))
        import time
        with runner._policy_lock:
            runner._policies_loaded_at = time.monotonic() - 10  # expired
            runner._last_fetch_succeeded = True

        status = runner.policy_status()
        assert status.ttl_remaining_seconds == 0.0


# ---------------------------------------------------------------------------
# Auth warning on log flush 401/403
# ---------------------------------------------------------------------------


class TestAuthWarningOnFlush:
    """Test auth warnings emitted by the HTTP exporter."""

    def _make_http_exporter(self):
        from kyvvu_engine.io.exporters.http import HttpExporter
        from tests._report_client import report_client
        url = "http://localhost:8000/api/v1/logs/batch"
        return HttpExporter(
            url=url, client=report_client(url, "KvKey-test", instance_id="test"),
        )

    def test_401_emits_stderr_warning(self, capfd):
        """401 during log flush emits a warning to stderr."""
        exporter = self._make_http_exporter()
        exc = urllib.error.HTTPError(
            "http://localhost:8000/api/v1/logs/batch",
            401, "Unauthorized", {}, None,
        )
        with patch("urllib.request.urlopen", side_effect=exc):
            exporter.export_task("agent-1", "task-1", [{"kind": "step.model"}])

        captured = capfd.readouterr()
        assert "[kyvvu] Warning: log flush failed (401 Unauthorized)" in captured.err
        assert "KV_API_KEY" in captured.err

    def test_auth_warning_emitted_only_once(self, capfd):
        """Second 401 does not repeat the stderr warning."""
        exporter = self._make_http_exporter()
        exc = urllib.error.HTTPError(
            "http://localhost:8000/api/v1/logs/batch",
            401, "Unauthorized", {}, None,
        )
        with patch("urllib.request.urlopen", side_effect=exc):
            exporter.export_task("agent-1", "task-1", [{"kind": "step.model"}])
            exporter.export_task("agent-1", "task-1", [{"kind": "step.model"}])

        captured = capfd.readouterr()
        assert captured.err.count("[kyvvu] Warning") == 1

    def test_403_also_warns(self, capfd):
        """403 during log flush also triggers the warning."""
        exporter = self._make_http_exporter()
        exc = urllib.error.HTTPError(
            "http://localhost:8000/api/v1/logs/batch",
            403, "Forbidden", {}, None,
        )
        with patch("urllib.request.urlopen", side_effect=exc):
            exporter.export_task("agent-1", "task-1", [{"kind": "step.model"}])

        captured = capfd.readouterr()
        assert "[kyvvu] Warning: log flush failed (403 Forbidden)" in captured.err

    def test_500_does_not_warn_stderr(self, capfd):
        """Non-auth errors (500) do not emit stderr warning."""
        exporter = self._make_http_exporter()
        exc = urllib.error.HTTPError(
            "http://localhost:8000/api/v1/logs/batch",
            500, "Internal Server Error", {}, None,
        )
        with patch("urllib.request.urlopen", side_effect=exc):
            exporter.export_task("agent-1", "task-1", [{"kind": "step.model"}])

        captured = capfd.readouterr()
        assert "[kyvvu] Warning" not in captured.err
