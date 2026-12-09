# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Platform reports use the same client as registration and policy traffic."""

from __future__ import annotations

import http.server
import json
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from kyvvu_engine import HttpExporter, KyvvuRunner, PlatformClient
from kyvvu_engine.chain import chain_steps
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import ActionKind, Behavior
from tests._lifecycle import start_task


class _ReportPlatform:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.response_code = 201
        platform = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - http.server handler API
                length = int(self.headers["Content-Length"])
                payload = json.loads(self.rfile.read(length))
                platform.requests.append({
                    "path": self.path,
                    "headers": dict(self.headers),
                    "body": payload,
                })
                steps = payload.get("steps", [])
                body = json.dumps({
                    "steps_logged": len(steps),
                    "hash_tail": steps[-1]["hash"] if steps else None,
                }).encode()
                self.send_response(platform.response_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: Any) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


@pytest.fixture
def report_platform() -> Iterator[_ReportPlatform]:
    platform = _ReportPlatform()
    yield platform
    platform.close()


@pytest.fixture
def api_platform() -> Iterator[_ReportPlatform]:
    platform = _ReportPlatform()
    yield platform
    platform.close()


def _settings(url: str) -> KyvvuSettings:
    return KyvvuSettings(
        api_url=url,
        api_key="KvKey-report-test",
        agent_key="report-agent",
        instance_id="test-instance",
    )


def _client(url: str) -> PlatformClient:
    return PlatformClient(_settings(url))


class _ObservedClient(PlatformClient):
    """Record calls through the supplied client while using its real transport."""

    def __init__(self, settings: KyvvuSettings) -> None:
        super().__init__(settings)
        self.sent_batches: list[tuple[str, str, list[dict[str, Any]], str | None]] = []

    def send_steps(
        self, agent_id: str, task_id: str, steps: list[dict[str, Any]],
        *, idempotency_key: str | None = None, endpoint: str | None = None,
        require_created: bool = True,
    ) -> Any:
        self.sent_batches.append((agent_id, task_id, steps, idempotency_key))
        return super().send_steps(
            agent_id, task_id, steps, idempotency_key=idempotency_key,
            endpoint=endpoint, require_created=require_created,
        )


def test_platform_client_sends_a_step_batch_with_its_credentials_and_retry_key(
    report_platform: _ReportPlatform,
) -> None:
    step = chain_steps(
        "agent-1", "task-1", [{
            "action_id": "read-1",
            "kind": "step.resource",
            "verb": "GET",
            "step_name": "read",
            "input": {"value": 1},
            "timestamp": "2026-10-26T10:00:00.000000Z",
        }]
    )[0][0]

    _client(report_platform.url).send_steps(
        "agent-1", "task-1", [step], idempotency_key="retry-1"
    )

    assert len(report_platform.requests) == 1
    request = report_platform.requests[0]
    assert request["path"] == "/api/v1/logs/batch"
    assert request["body"] == {"agent_id": "agent-1", "task_id": "task-1", "steps": [step]}
    assert request["headers"]["Authorization"] == "Bearer KvKey-report-test"
    assert request["headers"]["Idempotency-Key"] == "retry-1"
    assert request["headers"]["X-Kyvvu-Instance-Id"].startswith("test-instance-")
    assert request["headers"]["X-Kyvvu-Wire-Version"] == "1"


def test_platform_client_sends_an_incident_with_its_credentials(
    report_platform: _ReportPlatform,
) -> None:
    incident = {
        "agent_id": "agent-1", "task_id": "task-1", "action": "block",
        "enforcement_point": "step_execution", "risk_score": 1, "violations": [],
    }

    _client(report_platform.url).send_incident(incident)

    assert len(report_platform.requests) == 1
    request = report_platform.requests[0]
    assert request["path"] == "/api/v1/incidents"
    assert request["body"] == incident
    assert request["headers"]["Authorization"] == "Bearer KvKey-report-test"
    assert request["headers"]["X-Kyvvu-Instance-Id"].startswith("test-instance-")
    assert request["headers"]["X-Kyvvu-Wire-Version"] == "1"


def test_http_exporter_sends_a_chained_batch_through_its_platform_client(
    report_platform: _ReportPlatform,
) -> None:
    client = _ObservedClient(_settings(report_platform.url))
    exporter = HttpExporter(
        url=f"{report_platform.url}/api/v1/logs/batch", client=client
    )
    steps = [{"kind": "step.resource", "step_name": "read", "input": {"value": 1}}]

    assert exporter.export_task("agent-1", "task-1", steps, idempotency_key="attempt-1")

    assert len(client.sent_batches) == 1
    agent_id, task_id, sent_steps, retry_key = client.sent_batches[0]
    assert (agent_id, task_id, retry_key) == ("agent-1", "task-1", "attempt-1")
    assert sent_steps[0]["seq"] == 1
    head = exporter.chain_head("agent-1", "task-1")
    assert head is not None
    assert sent_steps[0]["hash"] == head.hash
    assert report_platform.requests[0]["body"]["steps"] == sent_steps
    assert report_platform.requests[0]["headers"]["Authorization"] == "Bearer KvKey-report-test"


def test_http_exporter_retries_a_failed_batch_without_advancing_its_chain(
    report_platform: _ReportPlatform,
) -> None:
    report_platform.response_code = 503
    client = _ObservedClient(_settings(report_platform.url))
    exporter = HttpExporter(
        url=f"{report_platform.url}/api/v1/logs/batch", client=client
    )
    steps = [{"kind": "step.resource", "step_name": "read", "input": {"value": 1}}]

    assert exporter.export_task("agent-1", "task-1", steps, idempotency_key="attempt-1") is False
    assert exporter.chain_head("agent-1", "task-1") is None
    failed_requests = list(report_platform.requests)
    assert failed_requests
    report_platform.response_code = 201
    assert exporter.export_task("agent-1", "task-1", steps, idempotency_key="attempt-1") is True

    assert len(client.sent_batches) == 2
    assert all(request["body"] == failed_requests[0]["body"] for request in report_platform.requests)
    assert all(request["headers"]["Idempotency-Key"] == "attempt-1"
               for request in report_platform.requests)
    head = exporter.chain_head("agent-1", "task-1")
    assert head is not None and head.seq == 1


def test_http_exporter_keeps_its_chain_head_until_the_platform_answers_201(
    report_platform: _ReportPlatform,
) -> None:
    report_platform.response_code = 200
    client = _ObservedClient(_settings(report_platform.url))
    exporter = HttpExporter(
        url=f"{report_platform.url}/api/v1/logs/batch", client=client
    )
    steps = [{"kind": "step.resource", "step_name": "read", "input": {"value": 1}}]

    assert exporter.export_task("agent-1", "task-1", steps, idempotency_key="attempt-1") is False
    assert exporter.chain_head("agent-1", "task-1") is None
    first_request = report_platform.requests[0]
    report_platform.response_code = 201
    assert exporter.export_task("agent-1", "task-1", steps, idempotency_key="attempt-1") is True

    assert len(client.sent_batches) == 2
    assert report_platform.requests[-1]["body"] == first_request["body"]
    assert report_platform.requests[-1]["headers"]["Idempotency-Key"] == "attempt-1"
    head = exporter.chain_head("agent-1", "task-1")
    assert head is not None and head.seq == 1


def test_runner_trace_uses_its_configured_report_host_and_requires_201(
    api_platform: _ReportPlatform, report_platform: _ReportPlatform,
) -> None:
    api_url = api_platform.url.replace("127.0.0.1", "localhost")
    client = _client(api_url)
    runner = KyvvuRunner(
        platform=client, policies=[], api_url=api_url,
        log_location=report_platform.url, incident_location="none", sweep_enabled=False,
    )
    exporter = runner._exporters[0]
    assert isinstance(exporter, HttpExporter)
    steps = [{"kind": "step.resource", "step_name": "read", "input": {"value": 1}}]

    report_platform.response_code = 200
    assert exporter.export_task("agent-1", "task-1", steps, idempotency_key="attempt-1") is False
    assert exporter.chain_head("agent-1", "task-1") is None
    report_platform.response_code = 201
    assert exporter.export_task("agent-1", "task-1", steps, idempotency_key="attempt-1") is True
    runner.stop()

    assert api_platform.requests == []
    assert len(report_platform.requests) == 2
    assert all(request["path"] == "/api/v1/logs/batch" for request in report_platform.requests)
    assert report_platform.requests[0]["body"] == report_platform.requests[1]["body"]
    assert all(request["headers"]["Idempotency-Key"] == "attempt-1"
               for request in report_platform.requests)
    head = exporter.chain_head("agent-1", "task-1")
    assert head is not None and head.seq == 1


def test_runner_incident_uses_its_configured_report_host(
    api_platform: _ReportPlatform, report_platform: _ReportPlatform,
) -> None:
    api_url = api_platform.url.replace("127.0.0.1", "localhost")
    client = _client(api_url)
    runner = KyvvuRunner(
        platform=client, policies=[], api_url=api_url, log_location="none",
        incident_location=report_platform.url, sweep_enabled=False,
    )
    incident = {
        "agent_id": "agent-1", "task_id": "task-1", "action": "block",
        "enforcement_point": "step_execution", "risk_score": 1, "violations": [],
    }

    runner.report_incident(incident)
    assert runner.flush(timeout=5)
    runner.stop()

    assert api_platform.requests == []
    assert len(report_platform.requests) == 1
    assert report_platform.requests[0]["path"] == "/api/v1/incidents"
    assert report_platform.requests[0]["body"] == incident


def test_only_platform_client_contains_the_authorization_header() -> None:
    engine = Path(__file__).resolve().parents[2] / "kyvvu_engine"
    modules = sorted(
        str(path.relative_to(engine))
        for path in engine.rglob("*.py")
        if "Authorization" in path.read_text(encoding="utf-8")
    )

    assert modules == ["io/platform.py"]


def test_a_runner_sends_its_trace_through_the_supplied_platform_client(
    report_platform: _ReportPlatform,
) -> None:
    client = _client(report_platform.url)
    runner = KyvvuRunner(
        platform=client, policies=[], log_location=report_platform.url, sweep_enabled=False
    )
    runner._engine.load_policies([])
    start_task(runner, "task-1", agent_id="agent-1")
    runner.record(Behavior(
        agent_id="agent-1", task_id="task-1", action_id="call-1", kind=ActionKind.step_model,
        step_name="call_model", input={"prompt": "hello"}, output={"text": "world"},
    ))

    with patch.object(client, "send_steps", create=True, return_value={"hash_tail": "accepted"}) as sent:
        runner.end_task("task-1")
        assert runner.flush(timeout=5)
    runner.stop()

    assert sent.call_count == 1
    agent_id, task_id, steps = sent.call_args.args[:3]
    assert (agent_id, task_id) == ("agent-1", "task-1")
    assert [step["step_name"] for step in steps] == ["task.start", "step.model"]


def test_a_runner_sends_its_incident_through_the_supplied_platform_client(
    report_platform: _ReportPlatform,
) -> None:
    client = _client(report_platform.url)
    runner = KyvvuRunner(
        platform=client, policies=[], log_location=report_platform.url, sweep_enabled=False
    )
    incident = {
        "agent_id": "agent-1", "task_id": "task-1", "action": "block",
        "enforcement_point": "step_execution", "risk_score": 1, "violations": [],
    }

    with patch.object(client, "send_incident", create=True, return_value=None) as sent:
        runner.report_incident(incident)
        assert runner.flush(timeout=5)
    runner.stop()

    sent.assert_called_once_with(
        incident, endpoint=f"{report_platform.url}/api/v1/incidents", require_created=True,
    )
