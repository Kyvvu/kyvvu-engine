"""The serve command checks an agent profile before accepting evaluations."""

from __future__ import annotations

import http.server
import json
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from kyvvu_engine.serve.launcher import app as cli

AGENT_ID = "agent_profile_test"
AGENT_KEY = "profile-test"
POLICIES = [
    {
        "id": 1,
        "name": "owner required",
        "enforcement_point": "agent_registration",
        "rule_type": "field_not_empty",
        "params": {"field": "owner_id"},
        "severity": "critical",
        "enabled": True,
        "agent_id": AGENT_ID,
    },
    {
        "id": 2,
        "name": "execution requires a gate",
        "enforcement_point": "step_execution",
        "rule_type": "step_requires_gate",
        "params": {"target_kinds": ["step.exec"]},
        "severity": "critical",
        "enabled": True,
        "agent_id": AGENT_ID,
    },
]
LOCAL_MANIFEST = """\
name: Local set
version: "1.0.0"
policies:
  - name: execution requires a gate
    rule_type: step_requires_gate
    params:
      target_kinds: ["step.exec"]
    severity: critical
    enforcement_point: step_execution
"""
LOCAL_REGISTRATION_POLICY = """\
  - name: owner required
    rule_type: field_not_empty
    params: {field: owner_id}
    severity: critical
    enforcement_point: agent_registration
"""


class FakePlatform:
    """Serve registration and policy requests over the same HTTP boundary as production."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []
        self.authorizations: list[str] = []
        self.clients: list[str] = []
        self.policies = list(POLICIES)
        platform = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length))
                platform.requests.append(("POST", self.path, body))
                platform.authorizations.append(self.headers.get("Authorization", ""))
                self.reply({"agent_id": AGENT_ID, "agent_key": AGENT_KEY})

            def do_GET(self) -> None:  # noqa: N802
                platform.requests.append(("GET", self.path, None))
                platform.authorizations.append(self.headers.get("Authorization", ""))
                platform.clients.append(self.headers.get("X-Kyvvu-Client", ""))
                self.reply(platform.policies, agent_id=AGENT_ID)

            def reply(self, body: object, *, agent_id: str | None = None) -> None:
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                if agent_id is not None:
                    self.send_header("X-Kyvvu-Agent-Id", agent_id)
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
def platform(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakePlatform]:
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in ("KV_API_URL", "KV_API_KEY", "KV_AGENT_KEY", "KV_POLICY_FILE", "KV_POLICY_CACHE_PATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("KV_LOG_LOCATION", "none")
    monkeypatch.setenv("KV_INCIDENT_LOCATION", "none")
    monkeypatch.setenv("KV_SWEEP_ENABLED", "false")
    fake = FakePlatform()
    yield fake
    fake.close()


@pytest.fixture
def served_apps(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[Any]]:
    apps: list[Any] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: apps.append(app))
    yield apps
    for app in apps:
        app.state.kyvvu_runner.stop()


def write_profile(
    tmp_path: Path, *, owner_id: str | None = "owner@example.test", purpose: str | None = "Review documents"
) -> Path:
    path = tmp_path / "agent.yaml"
    fields = ["name: Research assistant"]
    if purpose is not None:
        fields.append(f"purpose: {purpose}")
    if owner_id is not None:
        fields.append(f"owner_id: {owner_id}")
    path.write_text("\n".join(fields) + "\n", encoding="utf-8")
    return path


def evaluate_execution(app: Any, agent_id: str) -> dict[str, Any]:
    client = TestClient(app)
    opened = client.post("/record", json={"step": {
        "agent_id": agent_id, "task_id": "task-1",
        "kind": "task.start", "step_name": "task.start",
    }})
    assert opened.status_code == 200, opened.text
    evaluated = client.post("/evaluate", json={
        "intended": {
            "agent_id": agent_id, "task_id": "task-1",
            "kind": "step.exec", "step_name": "run_script",
        },
        "context": {"agent_id": agent_id, "task_id": "task-1"},
    })
    assert evaluated.status_code == 200, evaluated.text
    return evaluated.json()


def test_unregistered_profile_registers_and_serves_evaluations(
    platform: FakePlatform, served_apps: list[Any], tmp_path: Path,
) -> None:
    profile = write_profile(tmp_path)

    result = CliRunner().invoke(cli, [
         "--profile", str(profile), "--api-url", platform.url,
        "--api-key", "KvKey-profile-test", "--agent-key", AGENT_KEY,
    ])

    assert result.exit_code == 0, result.output
    assert len(served_apps) == 1
    assert [method for method, _, _ in platform.requests[:2]] == ["POST", "GET"]
    assert platform.requests[0][1] == "/api/v1/agents"
    assert platform.requests[0][2] is not None
    assert platform.requests[0][2]["name"] == "Research assistant"
    assert platform.requests[0][2]["purpose"] == "Review documents"
    assert platform.requests[0][2]["owner_id"] == "owner@example.test"
    assert platform.requests[0][2]["agent_key"] == AGENT_KEY
    assert TestClient(served_apps[0]).get("/health").json()["agent_id"] == AGENT_ID
    decision = evaluate_execution(served_apps[0], AGENT_ID)
    assert decision["action"] == "block"
    assert decision["blocked"] is True


def test_registration_policy_block_prevents_server_start(
    platform: FakePlatform, served_apps: list[Any], tmp_path: Path,
) -> None:
    profile = write_profile(tmp_path, owner_id=None)

    result = CliRunner().invoke(cli, [
         "--profile", str(profile), "--api-url", platform.url,
        "--api-key", "KvKey-profile-test", "--agent-key", AGENT_KEY,
    ])

    assert result.exit_code != 0
    assert served_apps == []
    assert [method for method, _, _ in platform.requests[:2]] == ["POST", "GET"]

    platform.policies = [POLICIES[1]]
    prior_requests = len(platform.requests)
    without_registration_policy = CliRunner().invoke(cli, [
         "--profile", str(profile), "--api-url", platform.url,
        "--api-key", "KvKey-profile-test", "--agent-key", AGENT_KEY,
    ])

    assert without_registration_policy.exit_code == 0, without_registration_policy.output
    assert len(served_apps) == 1
    assert any(method == "GET" for method, _, _ in platform.requests[prior_requests:])
    assert TestClient(served_apps[0]).get("/health").json()["governed"] is True


def test_profile_registers_with_environment_credentials(
    platform: FakePlatform, served_apps: list[Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    profile = write_profile(tmp_path)
    monkeypatch.setenv("KV_API_URL", platform.url)
    monkeypatch.setenv("KV_API_URL", platform.url)
    monkeypatch.setenv("KV_API_KEY", "KvKey-from-environment")
    monkeypatch.setenv("KV_AGENT_KEY", AGENT_KEY)

    result = CliRunner().invoke(cli, [ "--profile", str(profile)])

    assert result.exit_code == 0, result.output
    assert len(served_apps) == 1
    assert [method for method, _, _ in platform.requests[:2]] == ["POST", "GET"]
    assert platform.authorizations[:2] == ["Bearer KvKey-from-environment"] * 2
    assert platform.requests[0][2] is not None
    assert platform.requests[0][2]["agent_key"] == AGENT_KEY
    assert TestClient(served_apps[0]).get("/health").json()["agent_id"] == AGENT_ID


def test_profile_uses_environment_url_instead_of_cli_config(
    platform: FakePlatform, served_apps: list[Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only flags and environment choose the platform, never CLI config."""
    profile = write_profile(tmp_path)
    config_dir = tmp_path / ".kyvvu"
    config_dir.mkdir()
    (config_dir / "config.toml").write_text(
        '[cli]\napi_url = "http://127.0.0.1:1"\n', encoding="utf-8",
    )
    monkeypatch.setenv("KV_API_URL", platform.url)
    monkeypatch.setenv("KV_API_KEY", "KvKey-from-environment")
    monkeypatch.setenv("KV_AGENT_KEY", AGENT_KEY)

    result = CliRunner().invoke(cli, [ "--profile", str(profile)])

    assert result.exit_code == 0, result.output
    assert len(served_apps) == 1
    assert [method for method, _, _ in platform.requests[:2]] == ["POST", "GET"]
    assert platform.authorizations[:2] == ["Bearer KvKey-from-environment"] * 2
    assert TestClient(served_apps[0]).get("/health").json()["agent_id"] == AGENT_ID


def test_serve_announces_itself_as_engine(
    platform: FakePlatform, served_apps: list[Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The platform's upgrade hint names what it was told; serve is the engine."""
    from kyvvu_engine import compat
    from kyvvu_engine.__version__ import __version__

    # CliRunner shares the worker with tests that import the decorator integration. A standalone
    # kyvvu-serve process starts without that process-wide client registration.
    monkeypatch.setattr(compat, "_client", None)
    monkeypatch.setattr(compat, "_sdk_version", None)

    result = CliRunner().invoke(cli, [
         "--profile", str(write_profile(tmp_path)), "--api-url", platform.url,
        "--api-key", "KvKey-profile-test", "--agent-key", AGENT_KEY,
    ])

    assert result.exit_code == 0, result.output
    assert platform.clients[0] == f"kyvvu-engine/{__version__}"


def test_serve_ignores_an_api_key_left_in_the_config_file(
    platform: FakePlatform, served_apps: list[Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Nothing writes ``[default].api_key`` any more, so nothing reads it."""
    profile = write_profile(tmp_path)
    config_dir = tmp_path / ".kyvvu"
    config_dir.mkdir()
    (config_dir / "config.toml").write_text(
        f'[default]\napi_key = "KvKey-from-config"\n[cli]\napi_url = "{platform.url}"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("KV_AGENT_KEY", AGENT_KEY)

    result = CliRunner().invoke(cli, [ "--profile", str(profile)])

    assert result.exit_code == 1
    assert "needs a policy source" in result.output
    assert "config.toml" not in result.output
    assert platform.requests == []
    assert served_apps == []


def test_profile_without_purpose_exits_with_field_error(
    platform: FakePlatform, served_apps: list[Any], tmp_path: Path,
) -> None:
    profile = write_profile(tmp_path, purpose=None)

    result = CliRunner().invoke(cli, [
         "--profile", str(profile), "--api-url", platform.url,
        "--api-key", "KvKey-profile-test", "--agent-key", AGENT_KEY,
    ])

    assert result.exit_code == 2
    assert "purpose" in result.output
    assert served_apps == []
    assert platform.requests == []


def test_profile_with_invalid_declared_tools_exits_with_field_error(
    platform: FakePlatform, served_apps: list[Any], tmp_path: Path,
) -> None:
    profile = write_profile(tmp_path)
    profile.write_text(profile.read_text(encoding="utf-8") + "declared_tools: run_script\n", encoding="utf-8")

    result = CliRunner().invoke(cli, [
         "--profile", str(profile), "--api-url", platform.url,
        "--api-key", "KvKey-profile-test", "--agent-key", AGENT_KEY,
    ])

    assert result.exit_code == 2
    assert "declared_tools" in result.output
    assert served_apps == []
    assert platform.requests == []


def test_profile_with_non_object_metadata_exits_with_field_error(
    platform: FakePlatform, served_apps: list[Any], tmp_path: Path,
) -> None:
    profile = write_profile(tmp_path)
    profile.write_text(profile.read_text(encoding="utf-8") + "metadata: [not, an, object]\n", encoding="utf-8")

    result = CliRunner().invoke(cli, [
         "--profile", str(profile), "--api-url", platform.url,
        "--api-key", "KvKey-profile-test", "--agent-key", AGENT_KEY,
    ])

    assert result.exit_code == 2
    assert "metadata" in result.output
    assert served_apps == []
    assert platform.requests == []


def test_profile_with_local_policy_file_never_contacts_platform(
    platform: FakePlatform, served_apps: list[Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    profile = write_profile(tmp_path, owner_id=None)
    manifest = tmp_path / "policies.yaml"
    manifest.write_text(LOCAL_MANIFEST + LOCAL_REGISTRATION_POLICY, encoding="utf-8")
    monkeypatch.setenv("KV_API_URL", platform.url)
    monkeypatch.setenv("KV_API_KEY", "KvKey-ambient")
    monkeypatch.setenv("KV_AGENT_KEY", AGENT_KEY)

    blocked = CliRunner().invoke(cli, [
         "--profile", str(profile), "--policy-file", str(manifest),
    ])

    assert blocked.exit_code != 0
    assert served_apps == []
    assert platform.requests == []

    manifest.write_text(LOCAL_MANIFEST, encoding="utf-8")
    result = CliRunner().invoke(cli, [
         "--profile", str(profile), "--policy-file", str(manifest),
    ])

    assert result.exit_code == 0, result.output
    assert len(served_apps) == 1
    assert platform.requests == []
    health = TestClient(served_apps[0]).get("/health")
    assert health.status_code == 200
    assert health.json()["source"] == "local"
    decision = evaluate_execution(served_apps[0], "local-agent")
    assert decision["action"] == "block"
    assert decision["blocked"] is True


@pytest.mark.parametrize("classification", ["minimal", "limited", "high"])
def test_profile_sends_risk_classification(
    platform: FakePlatform, served_apps: list[Any], tmp_path: Path, classification: str,
) -> None:
    platform.policies = [
        {**POLICIES[0], "name": "Risk required", "rule_type": "field_in_list",
         "params": {"field": "risk_classification", "values": ["minimal", "limited", "high"]}},
        POLICIES[1],
    ]
    profile = write_profile(tmp_path)
    profile.write_text(profile.read_text() + f"risk_classification: {classification}\n")
    result = CliRunner().invoke(cli, [
        "--profile", str(profile), "--api-url", platform.url,
        "--api-key", "KvKey-test", "--agent-key", AGENT_KEY,
    ])
    assert result.exit_code == 0, result.output
    payload = platform.requests[0][2]
    assert payload is not None
    assert payload["risk_classification"] == classification


@pytest.mark.parametrize("classification", ["unacceptable", "unclassified", "HIGH", "unknown"])
def test_profile_rejects_invalid_risk_classification(
    platform: FakePlatform, served_apps: list[Any], tmp_path: Path, classification: str,
) -> None:
    profile = write_profile(tmp_path)
    profile.write_text(profile.read_text() + f"risk_classification: {classification}\n")
    result = CliRunner().invoke(cli, [
        "--profile", str(profile), "--api-url", platform.url,
        "--api-key", "KvKey-test", "--agent-key", AGENT_KEY,
    ])
    assert result.exit_code == 2
    assert "risk_classification" in result.output
    assert platform.requests == []


def test_registration_refusal_names_policies_field_and_fix(
    platform: FakePlatform, served_apps: list[Any], tmp_path: Path,
) -> None:
    platform.policies = [
        {**POLICIES[0], "name": "Risk required", "manifest_name": manifest,
         "params": {"field": "risk_classification"}}
        for manifest in ("OWASP", "EU AI Act")
    ]
    result = CliRunner().invoke(cli, [
        "--profile", str(write_profile(tmp_path)), "--api-url", platform.url,
        "--api-key", "KvKey-test", "--agent-key", AGENT_KEY,
    ])
    assert result.exit_code == 1
    assert "Traceback" not in result.output
    assert [line for line in result.stderr.splitlines() if line.startswith("Error:")] == [(
        "Error: registration refused by Risk required (manifest OWASP); "
        "Risk required (manifest EU AI Act). Set risk_classification in your --profile YAML "
        "to minimal, limited or high."
    )]
    assert isinstance(result.exception, SystemExit)
    assert served_apps == []


def test_empty_platform_explains_how_to_assign_policies(
    platform: FakePlatform, served_apps: list[Any], tmp_path: Path,
) -> None:
    platform.policies = []
    arguments = ["--profile", str(write_profile(tmp_path)), "--api-url", platform.url,
                 "--api-key", "KvKey-test", "--agent-key", AGENT_KEY]
    result = CliRunner().invoke(cli, arguments)
    assert result.exit_code == 1
    assert [line for line in result.stderr.splitlines() if line.startswith("Error:")] == [(
        "Error: no policies are assigned to this agent (load_state: none_configured). "
        "Use --allow-ungoverned to start, then assign policies to the agent in the dashboard."
    )]
    assert served_apps == []
    allowed = CliRunner().invoke(cli, [*arguments, "--allow-ungoverned"])
    assert allowed.exit_code == 0, allowed.output
    assert TestClient(served_apps[0]).get("/health").json()["governed"] is False


def test_missing_source_explains_local_and_platform_setup(platform: FakePlatform) -> None:
    result = CliRunner().invoke(cli, ["--api-url", "http://127.0.0.1:9"])
    assert result.exit_code == 1
    assert result.stderr == (
        "Error: kyvvu-serve needs a policy source.\n"
        "For local policies, use --policy-file path/to/manifest.yaml. No account is needed.\n"
        "For platform policies, use --api-url http://127.0.0.1:9 --api-key KvKey-... --agent-key my-agent.\n"
        "You can also set KV_API_URL, KV_API_KEY and KV_AGENT_KEY.\n"
        "To create an API key, open Workspace → API Keys in the dashboard and select Create API Key.\n"
    )
