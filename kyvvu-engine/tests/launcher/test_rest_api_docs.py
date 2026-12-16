"""The ``kyvvu-serve`` curl calls in docs/integrations/rest-api.md run as written.

The page used to show ``/evaluate``, ``/record`` and ``/end_task`` calls for a
task whose ``task.start`` was never recorded, so every one of them, pasted
verbatim, answered 409. It also said ``/register_agent`` "stores nothing",
while a blocked registration in fact blocks every later step until a passing
one.

These tests read the page, parse each ``curl`` in the ``kyvvu-serve`` section
the way a shell would (``shlex``), and send it, in document order, to the app
``kyvvu-serve --policy-file policies.yaml`` hands to uvicorn. Each call must succeed, and the
outcomes the prose states (allow, then warn 0.75, the sticky registration
block and what clears it) are asserted against what the server answers.

The same calls are then sent to a ``kyvvu-serve`` whose source is the platform
(a fake one, serving the baseline as the agent's assigned set), because that is
the setup the page shows right before them. There the calls only work
because they send the platform ``agent_id`` the server reports; the same calls
under another ``agent_id`` are refused with 409, where they used to be answered
``allow`` with no policies applied and lose their trace at ``/end_task``.
"""
from __future__ import annotations

import http.server
import json
import re
import shlex
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
import uvicorn
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from kyvvu_engine import load_manifest_policies
from kyvvu_engine.serve.launcher import app as cli

from .policy_fixture import POLICY_FILE

pytestmark = pytest.mark.monorepo

_DOC = Path(__file__).resolve().parents[3] / "docs" / "integrations" / "rest-api.md"
_SERVE_SECTION = "## `kyvvu-serve` (local engine)"
_DOCUMENTED_BASE = "http://127.0.0.1:8080"

#: The platform ``agent_id`` the page's calls send, and the fake platform serves.
_SERVED_AGENT_ID = "agent_3f9c2a7b1d4e6f80"
#: The ``agent_id`` the page used before served-agent binding: not the platform's.
_WRONG_AGENT_ID = "agent-123"

_REGISTRATION_BLOCKERS = [
    "Agent must declare a valid risk classification",
    "Risk classification must be valid",
]


@dataclass
class Call:
    """One ``curl`` invocation from the page."""

    method: str
    path: str
    headers: dict[str, str]
    body: dict[str, Any] | None


def _curl_commands(markdown: str) -> list[str]:
    """Every ``curl`` command in the page's ``bash`` blocks, in order."""
    commands: list[str] = []
    for block in re.findall(r"```bash\n(.*?)```", markdown, flags=re.S):
        joined = block.replace("\\\n", " ")
        current: list[str] = []
        for line in joined.splitlines():
            if line.lstrip().startswith("curl "):
                if current:
                    commands.append("\n".join(current))
                current = [line]
            elif current and line.strip():
                current.append(line)
            elif current:
                commands.append("\n".join(current))
                current = []
        if current:
            commands.append("\n".join(current))
    return commands


def _parse(command: str) -> Call:
    """Parse one curl command the way the shell would quote it."""
    tokens = shlex.split(command)
    if "|" in tokens:
        tokens = tokens[: tokens.index("|")]
    assert tokens[0] == "curl"
    method, url, data = "GET", "", None
    headers: dict[str, str] = {}
    it = iter(tokens[1:])
    for arg in it:
        if arg == "-X":
            method = next(it)
        elif arg == "-H":
            name, _, value = next(it).partition(":")
            headers[name.strip()] = value.strip()
        elif arg == "-d":
            data = next(it)
            if method == "GET":
                method = "POST"
        elif arg.startswith("-"):
            continue
        else:
            url = arg
    assert url.startswith(_DOCUMENTED_BASE), f"not the documented server: {url}"
    body = json.loads(data) if data is not None else None
    return Call(method=method, path=urlsplit(url).path, headers=headers, body=body)


def _serve_calls() -> list[Call]:
    text = _DOC.read_text(encoding="utf-8")
    start = text.index(_SERVE_SECTION)
    end = text.index("\n## ", start + len(_SERVE_SECTION))
    return [_parse(c) for c in _curl_commands(text[start:end])]


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    """The app ``kyvvu-serve --policy-file policies.yaml`` would serve, with no credentials."""
    for name in ("KV_API_URL", "KV_API_KEY", "KV_AGENT_KEY", "KV_POLICY_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("KV_LOG_LOCATION", "none")
    captured: list[Any] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **_: captured.append(app))
    result = CliRunner().invoke(cli, ["--policy-file", POLICY_FILE])
    assert result.exit_code == 0, result.output
    return TestClient(captured[0])


def _send(client: TestClient, call: Call) -> dict[str, Any]:
    response = client.request(call.method, call.path, headers=call.headers, json=call.body)
    assert response.status_code == 200, f"{call.method} {call.path}: {response.text}"
    body: dict[str, Any] = response.json()
    return body


def _violated(body: dict[str, Any]) -> list[str]:
    return sorted(p["name"] for p in body["policies"] if p["violated"])


def test_the_page_shows_a_full_task_and_both_registrations() -> None:
    """Guard the parser: an edit that drops a call should fail here, not pass."""
    calls = [(c.method, c.path) for c in _serve_calls()]
    assert calls.count(("POST", "/register_agent")) == 2
    assert ("POST", "/end_task") in calls
    first_task_write = next(
        c for c in _serve_calls() if c.path in ("/evaluate", "/record")
    )
    assert first_task_write.path == "/record"
    assert first_task_write.body is not None
    assert first_task_write.body["step"]["kind"] == "task.start"


def test_every_documented_call_succeeds_in_order(client: TestClient) -> None:
    """Pasted in document order, each call answers 200 with the stated outcome."""
    _assert_documented_outcomes(client)


def _assert_documented_outcomes(client: TestClient) -> None:
    """Send the page's calls in order and assert what the prose says they answer."""
    responses = [(c, _send(client, c)) for c in _serve_calls()]

    evaluations = [(c, r) for c, r in responses if c.path == "/evaluate"]
    model, message = (r for _, r in evaluations)
    assert (model["action"], model["action_id"], model["blocked"]) == ("allow", "act-1", False)
    assert len(model["policies"]) == 7
    assert (message["action"], message["risk_score"]) == ("warn", 0.75)
    assert _violated(message) == [
        "AI-generated content must be marked before delivery",
        "Chatbot disclosure gate required before outbound messages",
    ]

    records = [r for c, r in responses if c.path == "/record"]
    assert records[0] == {"seq": 1, "task_id": "task-abc"}
    assert records[1] == {"seq": 2, "task_id": "task-abc"}

    ended = next(r for c, r in responses if c.path == "/end_task")
    assert ended == {"status": "ok", "task_id": "task-abc"}

    full, name_only = (r for c, r in responses if c.path == "/register_agent")
    assert (full["action"], full["blocked"], len(full["policies"])) == ("allow", False, 8)
    assert not _violated(full)
    assert (name_only["action"], name_only["blocked"], name_only["risk_score"]) == (
        "block", True, 1.0,
    )
    assert len(_violated(name_only)) == 7

    health = client.get("/health").json()
    assert health["registration_blocked"] is True
    assert health["registration_blocked_by"] == _REGISTRATION_BLOCKERS
    assert health["governed"] is True


def test_a_blocked_registration_blocks_steps_until_one_passes(client: TestClient) -> None:
    """What the page says about the held registration is what the server does."""
    calls = _serve_calls()
    full, name_only = (c for c in calls if c.path == "/register_agent")
    model_eval = next(c for c in calls if c.path == "/evaluate")
    assert model_eval.body is not None
    context = model_eval.body["context"]

    def open_task(task_id: str) -> None:
        _send(client, Call("POST", "/record", {}, {"step": {
            "agent_id": context["agent_id"], "task_id": task_id,
            "kind": "task.start", "step_name": "task.start",
        }}))

    def evaluate(task_id: str, action_id: str) -> dict[str, Any]:
        intended = dict(model_eval.body["intended"], task_id=task_id, action_id=action_id)  # type: ignore[index]
        return _send(client, Call("POST", "/evaluate", {}, {
            "intended": intended, "context": context,
        }))

    _send(client, name_only)
    # Task boundaries are not refused: the task still opens.
    open_task("task-blocked")
    blocked = evaluate("task-blocked", "act-1")
    assert (blocked["action"], blocked["blocked"]) == ("block", True)
    assert _violated(blocked) == _REGISTRATION_BLOCKERS
    assert blocked["recorded_seq"] is not None

    # Still blocked on the next step: the state is held, not per call.
    assert evaluate("task-blocked", "act-2")["action"] == "block"

    _send(client, full)
    health = client.get("/health").json()
    assert health["registration_blocked"] is False
    assert health["registration_blocked_by"] == []
    assert evaluate("task-blocked", "act-3")["action"] == "allow"


_SERVE_DOC = _DOC.parents[1] / "cli" / "serve.md"


def _health_examples(markdown: str) -> list[dict[str, Any]]:
    """Every JSON block on the page that is a ``/health`` answer."""
    examples = []
    for block in re.findall(r"```json\n(.*?)```", markdown, flags=re.S):
        try:
            parsed = json.loads(block)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict) and "load_state" in parsed and "governed" in parsed:
            examples.append(parsed)
    return examples


@pytest.mark.parametrize("doc", [_DOC, _SERVE_DOC], ids=lambda p: p.name)
def test_every_health_example_has_the_fields_the_server_answers(doc: Path, client: TestClient) -> None:
    """``stale_cause`` and ``client_upgrade`` were missing from them."""
    examples = _health_examples(doc.read_text())
    assert examples, f"{doc.name} shows no /health example"
    answered = set(client.get("/health").json())
    for example in examples:
        assert set(example) == answered, (
            f"{doc.name}: missing {sorted(answered - set(example))}, extra {sorted(set(example) - answered)}"
        )
    if doc is _DOC:
        assert any(e["stale_cause"] == "client_upgrade_required" and e["client_upgrade"] for e in examples)


# ---------------------------------------------------------------------------
# The same calls against a server whose source is the platform
# ---------------------------------------------------------------------------


class _Platform:
    """Serves the baseline as one agent's assigned set and accepts its trace.

    The policies carry the agent's platform ``agent_id``, as every
    agent-specific policy the platform serves does, and the answer names it in
    ``X-Kyvvu-Agent-Id``. Batches are stored, and refused with 400 when they
    name another agent, as the platform does.
    """

    def __init__(self) -> None:
        self.batches: list[dict[str, Any]] = []
        policies = [
            {**p, "id": i, "agent_id": _SERVED_AGENT_ID}
            for i, p in enumerate(load_manifest_policies(POLICY_FILE), start=1)
        ]
        platform = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self, status: int, body: Any, headers: dict[str, str]) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:  # noqa: N802 - http.server API
                if self.path.startswith("/api/v1/policies?"):
                    page = [] if "skip=0" not in self.path else policies
                    self._answer(200, page, {"X-Kyvvu-Agent-Id": _SERVED_AGENT_ID})
                else:
                    self._answer(404, {"detail": "not found"}, {})

            def do_POST(self) -> None:  # noqa: N802 - http.server API
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                if self.path == "/api/v1/logs/batch":
                    if body.get("agent_id") != _SERVED_AGENT_ID:
                        self._answer(400, {"detail": "Agent not found"}, {})
                        return
                    platform.batches.append(body)
                    self._answer(201, {
                        "task_id": body.get("task_id"),
                        "steps_logged": len(body.get("steps", [])),
                    }, {})
                elif self.path.startswith("/api/v1/incidents"):
                    self._answer(201, {"id": 1}, {})
                else:
                    self._answer(404, {"detail": "not found"}, {})

            def log_message(self, *args: Any) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"


@pytest.fixture
def platform() -> Iterator[_Platform]:
    stub = _Platform()
    yield stub
    stub.server.shutdown()
    stub.server.server_close()


@pytest.fixture
def platform_client(
    platform: _Platform, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> Iterator[TestClient]:
    """The app ``kyvvu-serve`` serves with the page's platform environment."""
    monkeypatch.setenv("HOME", str(tmp_path))  # no ~/.kyvvu/config.toml
    for name in ("KV_POLICY_FILE", "KV_POLICY_CACHE_PATH", "KV_LOG_LOCATION"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("KV_API_URL", platform.url)
    monkeypatch.setenv("KV_API_KEY", "KvKey-test")
    monkeypatch.setenv("KV_AGENT_KEY", "support-agent")
    captured: list[Any] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **_: captured.append(app))
    result = CliRunner().invoke(cli, [])
    assert result.exit_code == 0, result.output
    assert f"Agent id:  {_SERVED_AGENT_ID}" in result.output
    app = captured[0]
    yield TestClient(app)
    app.state.kyvvu_runner.stop()


def _with_agent_id(value: Any, agent_id: str) -> Any:
    """*value* with every ``agent_id`` in it replaced by *agent_id*."""
    if isinstance(value, dict):
        return {
            k: (agent_id if k == "agent_id" else _with_agent_id(v, agent_id))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_with_agent_id(v, agent_id) for v in value]
    return value


def test_the_page_sends_the_agent_id_the_platform_serves() -> None:
    """Every call with a body names the platform-shaped id the page tells the reader to send."""
    writes = [c for c in _serve_calls() if c.body is not None]
    assert all(_with_agent_id(c.body, "X") != c.body for c in writes), (
        "a documented call carries no agent_id"
    )
    text = json.dumps([c.body for c in writes])
    assert _WRONG_AGENT_ID not in text
    assert set(re.findall(r'"agent_id": "([^"]+)"', text)) == {_SERVED_AGENT_ID}


def test_every_documented_call_succeeds_against_the_platform(
    platform_client: TestClient, platform: _Platform,
) -> None:
    """The page's calls give the documented warn and block with the platform as the source."""
    health = platform_client.get("/health").json()
    assert (health["source"], health["load_state"]) == ("api", "enforcing")
    assert health["agent_id"] == _SERVED_AGENT_ID
    assert health["applicable_policy_count"] == health["policy_count"] == 15

    _assert_documented_outcomes(platform_client)

    # The trace reached the platform: it used to be refused there with 400.
    runner = platform_client.app.state.kyvvu_runner  # type: ignore[attr-defined]
    assert runner.flush(timeout=5)
    assert [b["task_id"] for b in platform.batches] == ["task-abc"]
    assert {b["agent_id"] for b in platform.batches} == {_SERVED_AGENT_ID}


def test_another_agent_id_is_refused_with_409_on_every_endpoint(
    platform_client: TestClient,
) -> None:
    """The same calls under an id the platform does not serve: each one a 409 naming both."""
    for call in _serve_calls():
        if call.body is None:  # /health names no agent
            continue
        body = _with_agent_id(call.body, _WRONG_AGENT_ID)
        response = platform_client.request(call.method, call.path, json=body)
        assert response.status_code == 409, f"{call.path}: {response.text}"
        detail = response.json()["detail"]
        if call.path != "/end_task":  # its task was never opened: refused first for that
            assert _SERVED_AGENT_ID in detail and _WRONG_AGENT_ID in detail, detail

    # The refusals bound nothing: the documented calls still run in full.
    _assert_documented_outcomes(platform_client)
