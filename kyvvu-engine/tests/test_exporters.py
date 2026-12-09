# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Tests for the exporter abstraction (Phase 2, audit export)."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from opentelemetry.sdk.trace.export import SpanExportResult

from kyvvu_engine.io.exporters import build_exporter_from_settings
from kyvvu_engine.io.exporters.callback import CallbackExporter
from kyvvu_engine.io.exporters.file import FileExporter
from kyvvu_engine.io.exporters.http import HttpExporter
from kyvvu_engine.io.exporters.stdout import StdoutExporter
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import AUTO_LOG_LOCATION, KyvvuSettings
from kyvvu_engine.schemas import ActionKind, Behavior
from tests._lifecycle import start_task


def _runner_settings(**overrides: object) -> KyvvuSettings:
    """Settings for a runner that only exercises the exporter path.

    The credentials are inert (nothing here performs a fetch) but they are
    required: a ``KyvvuRunner`` that names no policy source at all now refuses
    to be constructed, because it could never enforce anything.
    """
    defaults: dict[str, object] = dict(
        api_url="http://localhost:8000",
        api_key="KvKey-test",
        agent_key="test-agent",
        log_location=None,
        sweep_enabled=False,
    )
    defaults.update(overrides)
    return KyvvuSettings(**defaults)  # type: ignore[arg-type]



class _InMemorySpanExporter:
    """Lightweight in-memory span exporter for tests."""

    def __init__(self) -> None:
        self._spans: list[Any] = []

    def export(self, spans: Any) -> SpanExportResult:
        self._spans.extend(spans)
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        pass

    def force_flush(self, timeout_millis: int = 0) -> bool:
        return True

    def get_finished_spans(self) -> list[Any]:
        return list(self._spans)


def _steps() -> list[dict[str, Any]]:
    return [
        {
            "kind": "step.exec",
            "verb": None,
            "step_name": "Bash",
            "properties": {"command": "ls -la"},
            "meta": {
                "kyvvu.eval": {
                    "action": "allow",
                    "risk_score": 0.0,
                    "policies": [{"name": "p1", "rule_type": "field_not_empty", "severity": "medium", "violated": False}],
                }
            },
            "input": {"command": "ls -la"},
            "output": {"result": "file1.txt"},
            "timestamp": "2026-01-01T00:00:00",
        }
    ]


class TestStdoutExporter:
    def test_stdout_exporter_prints_json(self) -> None:
        exporter = StdoutExporter()
        captured = StringIO()
        old_stdout = sys.stdout
        sys.stdout = captured
        try:
            exporter.export_task("agent-1", "task-1", _steps())
        finally:
            sys.stdout = old_stdout

        output = captured.getvalue()
        payload = json.loads(output)
        assert payload["agent_id"] == "agent-1"
        assert payload["task_id"] == "task-1"
        assert len(payload["steps"]) == 1


class TestFileExporter:
    def test_file_exporter_writes_jsonl(self, tmp_path: Path) -> None:
        output_file = tmp_path / "traces.jsonl"
        exporter = FileExporter(output_file)
        steps = _steps()
        exporter.export_task("agent-1", "task-1", steps)

        lines = output_file.read_text().strip().split("\n")
        assert len(lines) == 1
        line = json.loads(lines[0])
        assert line["agent_id"] == "agent-1"
        assert line["task_id"] == "task-1"
        assert line["kind"] == "step.exec"


class TestHttpExporter:
    def test_http_exporter_posts_batch(self) -> None:
        from tests._report_client import report_client
        url = "http://test:8000/api/v1/logs/batch"
        exporter = HttpExporter(
            url=url, client=report_client(url, "KvKey-test", instance_id="test-instance"),
        )

        with patch("urllib.request.urlopen") as mock_urlopen:
            mock_resp = MagicMock()
            mock_resp.status = 201
            mock_resp.read.return_value = json.dumps({"steps_logged": 1, "hash_tail": "abc"}).encode()
            mock_resp.__enter__ = MagicMock(return_value=mock_resp)
            mock_resp.__exit__ = MagicMock(return_value=False)
            mock_urlopen.return_value = mock_resp

            exporter.export_task("agent-1", "task-1", _steps())

            mock_urlopen.assert_called_once()
            req = mock_urlopen.call_args[0][0]
            body = json.loads(req.data.decode())
            assert body["agent_id"] == "agent-1"
            assert body["task_id"] == "task-1"
            assert len(body["steps"]) == 1


class TestOtlpExporter:
    def test_otlp_exporter_creates_spans(self) -> None:
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import SimpleSpanProcessor

        from kyvvu_engine.io.exporters.otlp import OtlpExporter

        exporter = OtlpExporter.__new__(OtlpExporter)
        in_memory = _InMemorySpanExporter()
        provider = TracerProvider(resource=Resource.create({"service.name": "test"}))
        provider.add_span_processor(SimpleSpanProcessor(in_memory))
        exporter._provider = provider
        exporter._tracer = provider.get_tracer("test")

        steps = _steps()
        steps[0]["timestamp"] = "2026-01-01T01:00:00.123456+01:00"
        exporter.export_task("agent-1", "task-1", steps)
        provider.force_flush()

        spans = in_memory.get_finished_spans()
        # Expect: 1 task root span + 1 step span = 2
        assert len(spans) == 2

        # Step span is first (innermost finishes first)
        step_span = spans[0]
        assert step_span.name == "step.exec"
        assert step_span.attributes is not None
        assert step_span.attributes["aag.kind"] == "step.exec"
        assert step_span.attributes["aag.step_name"] == "Bash"
        assert step_span.start_time == step_span.end_time == 1_767_225_600_123_456_000

        # Task span is second
        task_span = spans[1]
        assert "kyvvu.task" in task_span.name
        assert task_span.context.trace_id == 0xC146B6AD38277B931D94D82F20703136
        assert task_span.attributes is not None
        assert task_span.attributes["aag.agent_id"] == "agent-1"
        assert task_span.attributes["aag.task_id"] == "task-1"

    def test_property_attributes_preserve_nested_values_and_distinct_paths(self) -> None:
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import SimpleSpanProcessor

        from kyvvu_engine.io.exporters.otlp import OtlpExporter

        exporter = OtlpExporter.__new__(OtlpExporter)
        in_memory = _InMemorySpanExporter()
        provider = TracerProvider(resource=Resource.create({"service.name": "test"}))
        provider.add_span_processor(SimpleSpanProcessor(in_memory))
        exporter._provider = provider
        exporter._tracer = provider.get_tracer("test")

        steps = _steps()
        steps[0]["properties"] = {
            "target": {"host": "h", "meta": {"zone": "eu"}, "a.b": 1},
            "data": {"classification": ["pii", "secret"]},
            "tags": ["a"],
            "items": [{"id": 1}],
        }
        second = dict(steps[0], properties={"target.a": {"b": 2}})
        assert exporter.export_task("agent-1", "task-1", [steps[0], second])
        provider.force_flush()

        spans = in_memory.get_finished_spans()
        assert len(spans) == 3
        first_attrs = spans[0].attributes
        second_attrs = spans[1].attributes
        assert first_attrs is not None
        assert second_attrs is not None
        assert first_attrs["aag.properties.target.host"] == "h"
        assert first_attrs["aag.properties.target.meta.zone"] == "eu"
        assert first_attrs["aag.properties.data.classification"] == ("pii", "secret")
        assert first_attrs["aag.properties.tags"] == ("a",)
        assert first_attrs['aag.properties.target."a.b"'] == 1
        assert second_attrs['aag.properties."target.a".b'] == 2
        assert first_attrs["aag.properties.items"] == json.dumps([{"id": 1}])

    def test_other_property_shapes_are_json_strings(self) -> None:
        from kyvvu_engine.io.exporters.otlp import OtlpExporter

        attrs = OtlpExporter._step_attributes({
            "properties": {
                "mixed": [1, True],
                "nested": [[1]],
                "empty": [],
                "object": {},
                "null": None,
                "bracket[key]": "literal",
            },
        })
        assert attrs["aag.properties.mixed"] == "[1, true]"
        assert attrs["aag.properties.nested"] == "[[1]]"
        assert attrs["aag.properties.empty"] == "[]"
        assert attrs["aag.properties.object"] == "{}"
        assert attrs["aag.properties.null"] == "null"
        assert attrs['aag.properties."bracket[key]"'] == "literal"


class TestCallbackExporter:
    def test_callback_exporter_calls_function(self) -> None:
        mock_fn = MagicMock()
        exporter = CallbackExporter(mock_fn)
        steps = _steps()
        exporter.export_task("agent-1", "task-1", steps)

        mock_fn.assert_called_once_with("agent-1", "task-1", steps)


class TestMultipleExporters:
    def test_multiple_exporters_all_called(self) -> None:
        mock_fn1 = MagicMock()
        mock_fn2 = MagicMock()
        exp1 = CallbackExporter(mock_fn1)
        exp2 = CallbackExporter(mock_fn2)

        runner = KyvvuRunner(settings=_runner_settings())
        runner._exporters = [exp1, exp2]  # type: ignore[list-item]

        b = Behavior(
            agent_id="a", task_id="t", timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
            action_id="exported-step",
            kind=ActionKind.step_exec, step_name="Bash",
            output={"ok": True},
        )
        start_task(runner, "t", agent_id="a")
        runner.record(b)
        runner.end_task("t")

        mock_fn1.assert_called_once()
        mock_fn2.assert_called_once()

    def test_exporter_failure_doesnt_block_others(self) -> None:
        failing_fn = MagicMock(side_effect=RuntimeError("boom"))
        ok_fn = MagicMock()
        exp1 = CallbackExporter(failing_fn)
        exp2 = CallbackExporter(ok_fn)

        runner = KyvvuRunner(settings=_runner_settings())
        runner._exporters = [exp1, exp2]  # type: ignore[list-item]

        b = Behavior(
            agent_id="a", task_id="t", timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
            action_id="exported-step",
            kind=ActionKind.step_exec, step_name="Bash",
            output={"ok": True},
        )
        start_task(runner, "t", agent_id="a")
        runner.record(b)
        runner.end_task("t")

        failing_fn.assert_called_once()
        ok_fn.assert_called_once()


class TestEffectiveLogLocation:
    """Tests for KyvvuSettings.effective_log_location property."""

    def test_log_location_url(self) -> None:
        s = KyvvuSettings(log_location="https://platform.kyvvu.com")
        assert s.effective_log_location == "https://platform.kyvvu.com"

    def test_log_location_stdout(self) -> None:
        s = KyvvuSettings(log_location="stdout")
        assert s.effective_log_location == "stdout"

    def test_log_location_file(self) -> None:
        s = KyvvuSettings(log_location="/var/log/kyvvu.jsonl")
        assert s.effective_log_location == "/var/log/kyvvu.jsonl"

    def test_log_location_none_disables(self) -> None:
        s = KyvvuSettings(log_location="none")
        assert s.effective_log_location is None

    def test_log_location_off_disables(self) -> None:
        s = KyvvuSettings(log_location="off")
        assert s.effective_log_location is None

    def test_log_location_empty_disables(self) -> None:
        s = KyvvuSettings(log_location="")
        assert s.effective_log_location is None

    def test_explicit_none_disables(self) -> None:
        s = KyvvuSettings(log_location=None)
        assert s.effective_log_location is None


class TestEffectiveLogFormat:
    """Tests for KyvvuSettings.effective_log_format property."""

    def test_log_format_kv(self) -> None:
        s = KyvvuSettings(log_location="https://api.example.com", log_format="kv")
        assert s.effective_log_format == "kv"

    def test_log_format_otlp(self) -> None:
        s = KyvvuSettings(log_location="https://otlp.example.com", log_format="otlp")
        assert s.effective_log_format == "otlp"

    def test_log_format_defaults_to_kv(self) -> None:
        s = KyvvuSettings(log_location="stdout")
        assert s.effective_log_format == "kv"


class TestBuildExporterFromSettings:
    """Tests for the build_exporter_from_settings factory."""

    def test_url_kv_returns_http_exporter(self) -> None:
        s = KyvvuSettings(log_location="https://platform.kyvvu.com", log_format="kv", api_key="KvKey-test")
        exporters = build_exporter_from_settings(s)
        assert len(exporters) == 1
        assert isinstance(exporters[0], HttpExporter)

    def test_url_otlp_returns_otlp_exporter(self) -> None:
        from kyvvu_engine.io.exporters.otlp import OtlpExporter
        s = KyvvuSettings(log_location="https://otlp.example.com", log_format="otlp")
        exporters = build_exporter_from_settings(s)
        assert len(exporters) == 1
        assert isinstance(exporters[0], OtlpExporter)

    def test_stdout_returns_stdout_exporter(self) -> None:
        s = KyvvuSettings(log_location="stdout", log_format="json")
        exporters = build_exporter_from_settings(s)
        assert len(exporters) == 1
        assert isinstance(exporters[0], StdoutExporter)

    def test_file_path_returns_file_exporter(self) -> None:
        s = KyvvuSettings(log_location="/var/log/kyvvu.jsonl", log_format="json")
        exporters = build_exporter_from_settings(s)
        assert len(exporters) == 1
        assert isinstance(exporters[0], FileExporter)

    def test_none_location_returns_empty(self) -> None:
        s = KyvvuSettings(log_location="none", log_format="kv")
        exporters = build_exporter_from_settings(s)
        assert len(exporters) == 0

    def test_empty_location_returns_empty(self) -> None:
        s = KyvvuSettings(log_location="", log_format="kv")
        exporters = build_exporter_from_settings(s)
        assert len(exporters) == 0

    def test_explicit_none_returns_empty(self) -> None:
        s = KyvvuSettings(log_location=None)
        exporters = build_exporter_from_settings(s)
        assert len(exporters) == 0


class TestConfigCleanupRegressions:
    """Regression tests for export configuration (config-surface cleanup/hardening)."""

    @staticmethod
    def _clear_log_env(monkeypatch: Any) -> None:
        for var in ("KV_LOG_LOCATION", "KV_LOG_FORMAT"):
            monkeypatch.delenv(var, raising=False)

    # --- A1: effective_log_format must honor an explicit log_format kwarg ---

    def test_a1_log_format_kwarg_wins_over_env(self, monkeypatch: Any) -> None:
        monkeypatch.setenv("KV_LOG_FORMAT", "otlp")
        s = KyvvuSettings(log_format="json", log_location="https://platform.example.com")
        assert s.effective_log_format == "json"

    def test_a1_log_format_env_used_when_no_kwarg(self, monkeypatch: Any) -> None:
        monkeypatch.setenv("KV_LOG_FORMAT", "otlp")
        s = KyvvuSettings(log_location="https://platform.example.com")
        assert s.effective_log_format == "otlp"

    # --- A2: log_location defaults to "auto" ---

    def test_a2_nothing_set_defaults_to_auto_and_resolves_to_stdout(
        self, monkeypatch: Any
    ) -> None:
        """No policy source configured -> the trace has nowhere but stdout."""
        self._clear_log_env(monkeypatch)
        for var in ("KV_API_KEY", "KV_AGENT_KEY", "KV_POLICY_FILE"):
            monkeypatch.delenv(var, raising=False)
        s = KyvvuSettings()
        assert s.log_location == AUTO_LOG_LOCATION
        assert s.effective_log_location == "stdout"

    def test_a2_env_location_respected(self, monkeypatch: Any) -> None:
        self._clear_log_env(monkeypatch)
        monkeypatch.setenv("KV_LOG_LOCATION", "https://logs.example.com")
        s = KyvvuSettings()
        assert s.effective_log_location == "https://logs.example.com"

    def test_a2_kwarg_location_wins_over_env(self, monkeypatch: Any) -> None:
        self._clear_log_env(monkeypatch)
        monkeypatch.setenv("KV_LOG_LOCATION", "https://env.example.com")
        s = KyvvuSettings(log_location="stdout")
        assert s.effective_log_location == "stdout"

    def test_a2_explicit_none_disables(self, monkeypatch: Any) -> None:
        self._clear_log_env(monkeypatch)
        s = KyvvuSettings(log_location=None)
        assert s.effective_log_location is None

    # --- A3: KV_ENVIRONMENT is the sole environment variable ---

    def test_a3_kv_environment_canonical(self, monkeypatch: Any) -> None:
        monkeypatch.delenv("KV_ENV", raising=False)
        monkeypatch.setenv("KV_ENVIRONMENT", "staging")
        assert KyvvuSettings().environment == "staging"

    def test_a3_kv_env_is_no_longer_supported(self, monkeypatch: Any) -> None:
        # Only KV_ENVIRONMENT is read.
        monkeypatch.delenv("KV_ENVIRONMENT", raising=False)
        monkeypatch.setenv("KV_ENV", "development")
        assert KyvvuSettings().environment == "production"


class TestEvalDataInOtlpSpan:
    def test_eval_data_in_otlp_span_attributes(self) -> None:
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import SimpleSpanProcessor

        from kyvvu_engine.io.exporters.otlp import OtlpExporter

        exporter = OtlpExporter.__new__(OtlpExporter)
        in_memory = _InMemorySpanExporter()
        provider = TracerProvider(resource=Resource.create({"service.name": "test"}))
        provider.add_span_processor(SimpleSpanProcessor(in_memory))
        exporter._provider = provider
        exporter._tracer = provider.get_tracer("test")

        exporter.export_task("agent-1", "task-1", _steps())
        provider.force_flush()

        spans = in_memory.get_finished_spans()
        step_span = spans[0]
        assert step_span.attributes is not None
        assert step_span.attributes["aag.policy.decision"] == "allow"
        assert step_span.attributes["kyvvu.eval.risk_score"] == 0.0
        assert step_span.attributes["aag.policy.rules"] == ("p1",)
        assert step_span.attributes["aag.policy.violations"] == ()


# ---------------------------------------------------------------------------
# Incident sink
# ---------------------------------------------------------------------------


def _incident_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "agent_id": "agent-1",
        "enforcement_point": "step_execution",
        "task_id": "task-1",
        "step_name": "Bash",
        "kind": "step.exec",
        "action": "block",
        "risk_score": 1.0,
        "violations": [
            {"policy_name": "no-secrets", "severity": "critical", "details": {}},
        ],
        "timestamp": "2026-01-01T00:00:00+00:00",
    }
    payload.update(overrides)
    return payload


class TestEffectiveIncidentSink:
    """Tests for effective_incident_location / effective_incident_format."""

    def test_format_explicit_wins(self) -> None:
        s = KyvvuSettings(log_format="kv", incident_format="otlp")
        assert s.effective_incident_format == "otlp"

    def test_format_inherits_trace_when_unset(self) -> None:
        s = KyvvuSettings(log_format="json")
        assert s.effective_incident_format == "json"

    def test_location_explicit_wins(self) -> None:
        s = KyvvuSettings(log_location="stdout", incident_location="https://inc.example.com")
        assert s.effective_incident_location == "https://inc.example.com"

    def test_location_explicit_none_disables(self) -> None:
        s = KyvvuSettings(log_location="stdout", incident_location="none")
        assert s.effective_incident_location is None

    def test_location_explicit_off_disables(self) -> None:
        s = KyvvuSettings(log_location="stdout", incident_location="off")
        assert s.effective_incident_location is None

    def test_location_explicit_empty_disables(self) -> None:
        s = KyvvuSettings(log_location="stdout", incident_location="")
        assert s.effective_incident_location is None

    def test_location_inherits_stdout(self) -> None:
        s = KyvvuSettings(log_location="stdout")
        assert s.effective_incident_location == "stdout"

    def test_location_inherits_file(self) -> None:
        s = KyvvuSettings(log_location="/var/log/kyvvu.jsonl")
        assert s.effective_incident_location == "/var/log/kyvvu.jsonl"

    def test_location_inherits_base_url_verbatim(self) -> None:
        s = KyvvuSettings(log_location="http://api:8000")
        assert s.effective_incident_location == "http://api:8000"

    def test_location_strips_logs_batch_path(self) -> None:
        # Full trace URL → base recovered (exporter re-appends incidents path).
        s = KyvvuSettings(log_location="http://api:8000/api/v1/logs/batch")
        assert s.effective_incident_location == "http://api:8000"

    def test_location_disabled_when_trace_disabled(self) -> None:
        s = KyvvuSettings(log_location="none")
        assert s.effective_incident_location is None


class TestBuildIncidentExporterFromSettings:
    """Tests for the build_incident_exporter_from_settings factory."""

    def test_kv_url_returns_http_exporter_with_incidents_path(self) -> None:
        from kyvvu_engine.io.exporters import (
            HttpIncidentExporter,
            build_incident_exporter_from_settings,
        )
        s = KyvvuSettings(
            log_location="http://api:8000", log_format="kv", api_key="KvKey-test"
        )
        exp = build_incident_exporter_from_settings(s)
        assert isinstance(exp, HttpIncidentExporter)
        assert exp._url == "http://api:8000/api/v1/incidents"

    def test_kv_url_does_not_double_append(self) -> None:
        from kyvvu_engine.io.exporters import (
            HttpIncidentExporter,
            build_incident_exporter_from_settings,
        )
        s = KyvvuSettings(
            incident_location="http://api:8000/api/v1/incidents",
            log_format="kv",
            api_key="KvKey-test",
        )
        exp = build_incident_exporter_from_settings(s)
        assert isinstance(exp, HttpIncidentExporter)
        assert exp._url == "http://api:8000/api/v1/incidents"

    def test_json_url_uses_location_verbatim(self) -> None:
        from kyvvu_engine.io.exporters import (
            HttpIncidentExporter,
            build_incident_exporter_from_settings,
        )
        s = KyvvuSettings(incident_location="https://hook.example.com/in", incident_format="json")
        exp = build_incident_exporter_from_settings(s)
        assert isinstance(exp, HttpIncidentExporter)
        assert exp._url == "https://hook.example.com/in"

    def test_json_http_reports_use_the_custom_endpoint(self) -> None:
        from kyvvu_engine.io.exporters import build_incident_exporter_from_settings

        url = "https://hook.example.com/in"
        settings = KyvvuSettings(
            log_location=url, log_format="json", incident_location=url,
            incident_format="json", api_key=None,
        )
        trace = build_exporter_from_settings(settings)[0]
        incident = build_incident_exporter_from_settings(settings)
        response = MagicMock(status=200)
        response.read.return_value = b"{}"
        response.__enter__.return_value = response
        with patch("urllib.request.urlopen", return_value=response) as send:
            assert trace.export_task("agent-1", "task-1", _steps())
            assert incident is not None
            incident.export_incident(_incident_payload())
        assert [call.args[0].full_url for call in send.call_args_list] == [url, url]
        assert all(call.args[0].get_header("Authorization") is None for call in send.call_args_list)

    def test_stdout_returns_stdout_exporter(self) -> None:
        from kyvvu_engine.io.exporters import (
            StdoutIncidentExporter,
            build_incident_exporter_from_settings,
        )
        s = KyvvuSettings(incident_location="stdout")
        exp = build_incident_exporter_from_settings(s)
        assert isinstance(exp, StdoutIncidentExporter)

    def test_file_path_returns_file_exporter(self, tmp_path: Path) -> None:
        from kyvvu_engine.io.exporters import (
            FileIncidentExporter,
            build_incident_exporter_from_settings,
        )
        s = KyvvuSettings(incident_location=str(tmp_path / "inc.jsonl"))
        exp = build_incident_exporter_from_settings(s)
        assert isinstance(exp, FileIncidentExporter)

    def test_otlp_url_returns_otlp_exporter(self) -> None:
        from kyvvu_engine.io.exporters import (
            OtlpIncidentExporter,
            build_incident_exporter_from_settings,
        )
        s = KyvvuSettings(incident_location="http://collector:4318", incident_format="otlp")
        exp = build_incident_exporter_from_settings(s)
        assert isinstance(exp, OtlpIncidentExporter)

    def test_disabled_returns_none(self) -> None:
        from kyvvu_engine.io.exporters import build_incident_exporter_from_settings
        s = KyvvuSettings(log_location="none")
        assert build_incident_exporter_from_settings(s) is None


class TestIncidentExporterBehavior:
    """Behavioral tests for concrete incident exporters."""

    def test_stdout_exporter_prints_json(self, capsys: Any) -> None:
        from kyvvu_engine.io.exporters import StdoutIncidentExporter
        StdoutIncidentExporter().export_incident(_incident_payload())
        out = capsys.readouterr().out.strip()
        payload = json.loads(out)
        assert payload["enforcement_point"] == "step_execution"
        assert payload["violations"][0]["policy_name"] == "no-secrets"

    def test_file_exporter_appends_jsonl(self, tmp_path: Path) -> None:
        from kyvvu_engine.io.exporters import FileIncidentExporter
        path = tmp_path / "incidents.jsonl"
        exp = FileIncidentExporter(path)
        exp.export_incident(_incident_payload())
        exp.export_incident(_incident_payload(action="warn"))
        lines = path.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 2
        assert json.loads(lines[1])["action"] == "warn"

    def test_otlp_exporter_emits_incident_span(self) -> None:
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import SimpleSpanProcessor

        from kyvvu_engine.io.exporters import OtlpIncidentExporter

        exporter = OtlpIncidentExporter.__new__(OtlpIncidentExporter)
        in_memory = _InMemorySpanExporter()
        provider = TracerProvider(resource=Resource.create({"service.name": "test"}))
        provider.add_span_processor(SimpleSpanProcessor(in_memory))
        exporter._provider = provider
        exporter._tracer = provider.get_tracer("test")

        exporter.export_incident(_incident_payload())
        provider.force_flush()

        spans = in_memory.get_finished_spans()
        assert len(spans) == 1
        span = spans[0]
        assert span.name == "kyvvu.incident"
        assert span.attributes is not None
        assert span.attributes["kyvvu.incident.policy_name"] == "no-secrets"
        assert span.attributes["kyvvu.incident.severity"] == "critical"
        assert span.attributes["kyvvu.incident.risk_score"] == 1.0
        assert span.attributes["kyvvu.incident.action"] == "block"
        assert span.attributes["kyvvu.incident.enforcement_point"] == "step_execution"
        assert span.attributes["kyvvu.incident.task_id"] == "task-1"

    def test_otlp_exporter_registration_incident_has_no_task_id(self) -> None:
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import SimpleSpanProcessor

        from kyvvu_engine.io.exporters import OtlpIncidentExporter

        exporter = OtlpIncidentExporter.__new__(OtlpIncidentExporter)
        in_memory = _InMemorySpanExporter()
        provider = TracerProvider(resource=Resource.create({"service.name": "test"}))
        provider.add_span_processor(SimpleSpanProcessor(in_memory))
        exporter._provider = provider
        exporter._tracer = provider.get_tracer("test")

        payload = {
            "agent_id": "agent-1",
            "enforcement_point": "agent_registration",
            "action": "block",
            "risk_score": 0.9,
            "violations": [{"policy_name": "p", "severity": "high", "details": {}}],
            "timestamp": "2026-01-01T00:00:00+00:00",
        }
        exporter.export_incident(payload)
        provider.force_flush()

        span = in_memory.get_finished_spans()[0]
        assert span.attributes is not None
        assert "kyvvu.incident.task_id" not in span.attributes
        assert span.attributes["kyvvu.incident.enforcement_point"] == "agent_registration"


class TestHttpIncidentExporter:
    """Direct tests for the primary kv/json HTTP incident sink."""

    @staticmethod
    def _captured_request(mock_urlopen: Any) -> Any:
        """Return the urllib Request passed to the (mocked) urlopen call."""
        return mock_urlopen.call_args[0][0]

    def test_kv_path_append_via_factory(self) -> None:
        from kyvvu_engine.io.exporters import build_incident_exporter_from_settings
        s = KyvvuSettings(incident_location="http://api:8000", incident_format="kv", api_key="KvKey-x")
        exp = build_incident_exporter_from_settings(s)
        assert exp._url == "http://api:8000/api/v1/incidents"

    def test_no_double_append_via_factory(self) -> None:
        from kyvvu_engine.io.exporters import build_incident_exporter_from_settings
        s = KyvvuSettings(
            incident_location="http://api:8000/api/v1/incidents", incident_format="kv", api_key="KvKey-x"
        )
        exp = build_incident_exporter_from_settings(s)
        assert exp._url == "http://api:8000/api/v1/incidents"

    def test_json_format_uses_location_verbatim(self) -> None:
        from kyvvu_engine.io.exporters import build_incident_exporter_from_settings
        s = KyvvuSettings(incident_location="https://hook.example.com/x", incident_format="json")
        exp = build_incident_exporter_from_settings(s)
        assert exp._url == "https://hook.example.com/x"

    def test_request_shape_with_api_key(self) -> None:
        from kyvvu_engine.io.exporters import HttpIncidentExporter
        from tests._report_client import report_client
        url = "http://api:8000/api/v1/incidents"
        exp = HttpIncidentExporter(
            url=url, client=report_client(url, "KvKey-x", instance_id="inst-1", timeout=7),
        )
        with patch("kyvvu_engine.io.exporters.incident.urllib.request.urlopen") as mock_open:
            response = MagicMock(status=201)
            response.read.return_value = b"{}"
            mock_open.return_value.__enter__ = lambda self_: response
            mock_open.return_value.__exit__ = lambda *a: False
            exp.export_incident(_incident_payload())

        req = self._captured_request(mock_open)
        assert req.method == "POST"
        assert req.full_url == "http://api:8000/api/v1/incidents"
        assert req.get_header("Content-type") == "application/json"
        assert req.get_header("Authorization") == "Bearer KvKey-x"
        assert req.get_header("X-kyvvu-instance-id").startswith("inst-1-")
        # Body is the JSON payload
        sent = json.loads(req.data.decode("utf-8"))
        assert sent["violations"][0]["policy_name"] == "no-secrets"
        # Timeout forwarded
        assert mock_open.call_args[1]["timeout"] == 7

    def test_request_is_skipped_when_no_platform_client(self) -> None:
        from kyvvu_engine.io.exporters import HttpIncidentExporter
        exp = HttpIncidentExporter(url="http://api:8000/api/v1/incidents", client=None)
        with patch("kyvvu_engine.io.exporters.incident.urllib.request.urlopen") as mock_open:
            exp.export_incident(_incident_payload())
        mock_open.assert_not_called()

    def test_http_error_swallowed(self, caplog: Any) -> None:
        import urllib.error

        from kyvvu_engine.io.exporters import HttpIncidentExporter
        from tests._report_client import report_client
        url = "http://api:8000/api/v1/incidents"
        exp = HttpIncidentExporter(url=url, client=report_client(url))
        err = urllib.error.HTTPError("http://api:8000", 500, "Server Error", {}, None)  # type: ignore[arg-type]
        with patch("kyvvu_engine.io.exporters.incident.urllib.request.urlopen", side_effect=err):
            with caplog.at_level("WARNING"):
                exp.export_incident(_incident_payload())  # must not raise
        assert any("HTTP error 500" in r.message for r in caplog.records)

    def test_url_error_swallowed(self, caplog: Any) -> None:
        import urllib.error

        from kyvvu_engine.io.exporters import HttpIncidentExporter
        from tests._report_client import report_client
        url = "http://api:8000/api/v1/incidents"
        exp = HttpIncidentExporter(url=url, client=report_client(url))
        with patch(
            "kyvvu_engine.io.exporters.incident.urllib.request.urlopen",
            side_effect=urllib.error.URLError("unreachable"),
        ):
            with caplog.at_level("WARNING"):
                exp.export_incident(_incident_payload())  # must not raise
        assert any("network error" in r.message for r in caplog.records)

    def test_generic_error_swallowed(self, caplog: Any) -> None:
        from kyvvu_engine.io.exporters import HttpIncidentExporter
        from tests._report_client import report_client
        url = "http://api:8000/api/v1/incidents"
        exp = HttpIncidentExporter(url=url, client=report_client(url))
        with patch(
            "kyvvu_engine.io.exporters.incident.urllib.request.urlopen",
            side_effect=RuntimeError("boom"),
        ):
            with caplog.at_level("WARNING"):
                exp.export_incident(_incident_payload())  # must not raise
        assert any("unexpected error" in r.message for r in caplog.records)


class TestIncidentExporterErrorBranches:
    """Best-effort error/shutdown branches for the non-HTTP incident sinks."""

    def test_stdout_error_swallowed(self, caplog: Any) -> None:
        from kyvvu_engine.io.exporters import StdoutIncidentExporter
        exp = StdoutIncidentExporter()
        with patch(
            "kyvvu_engine._ijson.json.dumps", side_effect=ValueError("nope")
        ):
            with caplog.at_level("WARNING"):
                exp.export_incident(_incident_payload())  # must not raise
        assert any("StdoutIncidentExporter" in r.message for r in caplog.records)

    def test_file_error_swallowed(self, tmp_path: Path, caplog: Any) -> None:
        from kyvvu_engine.io.exporters import FileIncidentExporter
        exp = FileIncidentExporter(tmp_path / "inc.jsonl")
        with patch(
            "kyvvu_engine._ijson.json.dumps", side_effect=ValueError("nope")
        ):
            with caplog.at_level("WARNING"):
                exp.export_incident(_incident_payload())  # must not raise
        assert any("FileIncidentExporter" in r.message for r in caplog.records)

    def test_otlp_export_error_swallowed(self, caplog: Any) -> None:
        from kyvvu_engine.io.exporters import OtlpIncidentExporter
        exp = OtlpIncidentExporter.__new__(OtlpIncidentExporter)
        exp._tracer = MagicMock()
        exp._tracer.start_as_current_span.side_effect = RuntimeError("span boom")
        with caplog.at_level("WARNING"):
            exp.export_incident(_incident_payload())  # must not raise
        assert any("OtlpIncidentExporter" in r.message for r in caplog.records)

    def test_otlp_shutdown_error_swallowed(self, caplog: Any) -> None:
        from kyvvu_engine.io.exporters import OtlpIncidentExporter
        exp = OtlpIncidentExporter.__new__(OtlpIncidentExporter)
        exp._provider = MagicMock()
        exp._provider.shutdown.side_effect = RuntimeError("shutdown boom")
        with caplog.at_level("WARNING"):
            exp.shutdown()  # must not raise
        assert any("shutdown error" in r.message for r in caplog.records)

    def test_base_export_incident_not_implemented(self) -> None:
        import pytest

        from kyvvu_engine.io.exporters import IncidentExporter
        with pytest.raises(NotImplementedError):
            IncidentExporter().export_incident(_incident_payload())


def test_incidents_preserve_special_trace_destination():
    assert KyvvuSettings(log_location="/dev/stdout").effective_incident_location == "/dev/stdout"


def test_incidents_append_to_provisioned_trace_file(tmp_path):
    from kyvvu_engine.io.exporters.incident import build_incident_exporter_from_settings

    destination = tmp_path / 'trace.jsonl'
    destination.touch(mode=0o600)
    settings = KyvvuSettings(log_location=str(destination))
    exporter = build_incident_exporter_from_settings(settings, 'test-instance')
    assert exporter is not None
    # A service may append to the provisioned file without directory write access.
    tmp_path.chmod(0o500)
    try:
        exporter.export_incident(_incident_payload())
    finally:
        tmp_path.chmod(0o700)
    assert json.loads(destination.read_text())['action'] == 'block'
    assert destination.stat().st_mode & 0o777 == 0o600
    assert list(tmp_path.iterdir()) == [destination]
