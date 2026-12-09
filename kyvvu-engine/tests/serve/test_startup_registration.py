# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""A served agent is registered and checked before the sidecar accepts work."""

from __future__ import annotations

import http.server
import json
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from kyvvu_engine import AgentProfile
from kyvvu_engine.serve.app import create_app

AGENT_ID = "agent_registered"
AGENT_KEY = "research-agent"

REGISTRATION_POLICY = {
    "id": 1,
    "name": "owner required",
    "enforcement_point": "agent_registration",
    "rule_type": "field_not_empty",
    "params": {"field": "owner_id"},
    "severity": "critical",
    "enabled": True,
    "agent_id": AGENT_ID,
}
EXECUTION_POLICY = {
    "id": 2,
    "name": "execution requires a gate",
    "enforcement_point": "step_execution",
    "rule_type": "step_requires_gate",
    "params": {"target_kinds": ["step.exec"]},
    "severity": "critical",
    "enabled": True,
    "agent_id": AGENT_ID,
}
LOCAL_MANIFEST = (
    'name: Local set\nversion: "1.0.0"\npolicies:\n'
    '  - name: owner required\n    rule_type: field_not_empty\n'
    '    params: {field: owner_id}\n    severity: critical\n'
    '    enforcement_point: agent_registration\n'
)


class _Platform:
    """A local platform whose registration and policy requests are observable."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []
        self.policy_status = 200
        self.policies: list[dict[str, Any]] = [REGISTRATION_POLICY, EXECUTION_POLICY]
        platform = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length))
                platform.requests.append(("POST", self.path, body))
                self._reply(200, {"agent_id": AGENT_ID, "agent_key": AGENT_KEY})

            def do_GET(self) -> None:  # noqa: N802
                platform.requests.append(("GET", self.path, None))
                self._reply(platform.policy_status, platform.policies if platform.policy_status == 200 else {"detail": "agent not found"})

            def _reply(self, status: int, body: object) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                if status == 200 and self.command == "GET":
                    self.send_header("X-Kyvvu-Agent-Id", AGENT_ID)
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args: object) -> None:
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
def platform(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[_Platform]:
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in ("KV_API_URL", "KV_API_KEY", "KV_AGENT_KEY", "KV_POLICY_FILE", "KV_POLICY_CACHE_PATH"):
        monkeypatch.delenv(name, raising=False)
    server = _Platform()
    yield server
    server.close()


def _app(platform: _Platform, **kwargs: Any) -> Any:
    return create_app(
        api_url=platform.url,
        api_key="KvKey-startup-test",
        agent_key=AGENT_KEY,
        policy_cache_path="",
        log_location="none",
        incident_location="none",
        sweep_enabled=False,
        **kwargs,
    )


def test_profile_registers_before_policy_fetch_and_serves_its_agent(platform: _Platform) -> None:
    app = _app(platform, profile=AgentProfile(name="Research assistant", owner_id="owner@example.com"))
    try:
        client = TestClient(app)
        assert [method for method, _, _ in platform.requests[:2]] == ["POST", "GET"]
        assert platform.requests[0][1] == "/api/v1/agents"
        assert platform.requests[0][2]["name"] == "Research assistant"
        assert platform.requests[0][2]["agent_key"] == AGENT_KEY
        assert platform.requests[0][2]["owner_id"] == "owner@example.com"
        assert client.get("/health").json()["agent_id"] == AGENT_ID

        opened = client.post("/record", json={"step": {
            "agent_id": AGENT_ID, "task_id": "task-1",
            "kind": "task.start", "step_name": "task.start",
        }})
        assert opened.status_code == 200, opened.text
        evaluated = client.post("/evaluate", json={
            "intended": {
                "agent_id": AGENT_ID, "task_id": "task-1",
                "kind": "step.exec", "step_name": "run_script",
            },
            "context": {"agent_id": AGENT_ID, "task_id": "task-1"},
        })
        assert evaluated.status_code == 200, evaluated.text
        assert evaluated.json()["action"] == "block"
        assert evaluated.json()["blocked"] is True

        registration = client.post("/register_agent", json={
            "agent_data": {"name": "Research assistant", "owner_id": "owner@example.com"},
            "context": {"agent_id": AGENT_ID},
        })
        assert registration.status_code == 200, registration.text
        assert registration.json()["action"] == "allow"
        assert [method for method, _, _ in platform.requests].count("POST") == 1
    finally:
        app.state.kyvvu_runner.stop()


def test_registration_policy_block_refuses_startup(
    platform: _Platform, caplog: pytest.LogCaptureFixture,
) -> None:
    with pytest.raises((Exception, SystemExit)) as blocked:
        _app(platform, profile=AgentProfile(name="Research assistant"))

    assert "owner required" in f"{blocked.value} {caplog.text}"
    assert platform.requests[0][0] == "POST"
    assert any(method == "GET" for method, _, _ in platform.requests)


def test_policy_file_with_profile_uses_no_platform_requests(
    platform: _Platform, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = tmp_path / "local.yaml"
    manifest.write_text(LOCAL_MANIFEST, encoding="utf-8")
    monkeypatch.setenv("KV_API_URL", platform.url)
    monkeypatch.setenv("KV_API_KEY", "KvKey-startup-test")
    monkeypatch.setenv("KV_AGENT_KEY", AGENT_KEY)

    app = create_app(
        policy_file=str(manifest),
        profile=AgentProfile(name="Local assistant", owner_id="owner@example.com"),
        log_location="none",
        incident_location="none",
        sweep_enabled=False,
    )
    try:
        client = TestClient(app)
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["source"] == "local"
        assert health.json()["policy_count"] == 1
        assert platform.requests == []
    finally:
        app.state.kyvvu_runner.stop()


def test_policy_file_checks_profile_before_serving(
    platform: _Platform, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    manifest = tmp_path / "registration.yaml"
    manifest.write_text(LOCAL_MANIFEST, encoding="utf-8")
    monkeypatch.setenv("KV_API_URL", platform.url)
    monkeypatch.setenv("KV_API_KEY", "KvKey-startup-test")
    monkeypatch.setenv("KV_AGENT_KEY", AGENT_KEY)

    with pytest.raises((Exception, SystemExit)) as blocked:
        create_app(
            policy_file=str(manifest),
            profile=AgentProfile(name="Local assistant"),
            log_location="none",
            incident_location="none",
            sweep_enabled=False,
        )

    assert "owner required" in f"{blocked.value} {caplog.text}"
    assert platform.requests == []


def test_unknown_platform_agent_without_profile_names_profile_option(
    platform: _Platform,
) -> None:
    platform.policy_status = 404

    app = None
    try:
        with pytest.raises((Exception, SystemExit)) as startup_error:
            app = _app(platform)
    finally:
        if app is not None:
            app.state.kyvvu_runner.stop()

    assert "--profile" in str(startup_error.value)
    assert any(method == "GET" for method, _, _ in platform.requests)
