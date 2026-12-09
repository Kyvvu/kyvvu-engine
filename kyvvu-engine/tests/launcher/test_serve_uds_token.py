"""On a Unix socket, ``kyvvu-serve`` requires its per-install token everywhere.

Context: the per-session design decided that ``kyvvu-serve`` owns the one
long-lived engine runner for a Claude session, reached over a mode-0600 Unix
socket with a per-install token. Socket security regression: with ``--uds``
plus a token, only ``/v1/runner/*`` was authenticated; ``/evaluate``,
``/record``, ``/end_task``, ``/register_agent`` and ``/health`` were served on
the same socket with no token, so any local process that could open the socket
could evaluate, record and end tasks for the session's agent.

These tests start the app the command actually builds — captured on its way to
uvicorn — and assert what a caller on the socket would see:

- every route, enumerated from ``app.routes`` rather than named here, answers
  401 to a request with no token and to one with a wrong token, and answers
  its normal status with the install token;
- the token itself never travels in argv or the environment: the retired
  ``--runner-token`` flag and ``KYVVU_RUNNER_TOKEN`` variable neither satisfy
  ``--uds`` nor override ``--token-file``, and the token is read from a
  ``--token-file`` that must be a regular file owned by the current user and
  not group/other readable;
- ``--uds`` and ``--token-file`` require each other (TCP stays the documented
  trust-local-callers mode), and ``--runner-token`` is no longer an option;
- under ``--uds`` the banner names the socket path, not an http endpoint.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
import uvicorn
from fastapi import FastAPI
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from kyvvu_engine.serve.launcher import app as cli

from .policy_fixture import POLICY_FILE

runner = CliRunner()

# Literal fixtures, not credentials: the point of these tests is that this
# exact string must (or must not) open the private socket.
_TOKEN = "test-install-token"  # noqa: S105 - a test fixture, not a real credential
# The value the retired KYVVU_RUNNER_TOKEN variable carries in these tests: it
# must open nothing, whether or not --token-file was given.
_ENV_TOKEN = "ambient-env-token"  # noqa: S105 - a test fixture, not a real credential

# The exact command line a user would type. Run in a real process with a hard
# timeout because --runner-token currently starts a blocking server.
_SERVE_ARGS = ["-m", "kyvvu_engine.serve",  "--policy-file", POLICY_FILE, "--uds"]


@pytest.fixture
def token_file(tmp_path: Path) -> Path:
    """A per-install token file with the only permissions serve accepts."""
    path = tmp_path / "token"
    path.write_text(_TOKEN + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


@pytest.fixture(autouse=True)
def _no_ambient_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    """Nothing in the environment may stand in for what the flags must say."""
    monkeypatch.delenv("KV_API_URL", raising=False)
    monkeypatch.delenv("KV_API_KEY", raising=False)
    monkeypatch.delenv("KV_AGENT_KEY", raising=False)
    monkeypatch.delenv("KV_POLICY_FILE", raising=False)
    monkeypatch.delenv("KYVVU_RUNNER_TOKEN", raising=False)
    monkeypatch.setenv("KV_LOG_LOCATION", "none")


@pytest.fixture
def socket_path(tmp_path: Path) -> Path:
    return tmp_path / "private" / "kyvvu.sock"


def _mock_serve(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Replace the uvicorn server with a recording double and return it."""
    serve = mock.MagicMock()
    monkeypatch.setattr(uvicorn, "Server", serve)
    return serve


def _start_uds(token_path: Path, sock: Path) -> Any:
    """Run ``kyvvu-serve --policy-file policies.yaml --uds`` and return the CLI result."""
    return runner.invoke(
        cli,
        [ "--policy-file", POLICY_FILE, "--uds", str(sock), "--token-file", str(token_path)],
    )


# A path no route serves: an unauthenticated caller must not learn even
# which paths exist, so it too answers 401 before any routing happens.
_UNKNOWN_PATH = "/no-such-path"


def _http_endpoints(app: FastAPI) -> list[tuple[str, str]]:
    """The (method, path) pairs a caller on the socket could reach.

    Enumerated from ``app.routes`` of EVERY type, not only ``APIRoute``: the
    FastAPI docs (``/docs``, ``/redoc``, ``/openapi.json``) are plain
    Starlette routes, which an app-level dependency never covers. A route
    added later is covered without this test being edited; websocket routes
    have no HTTP status to assert. An unknown path is included too.
    """
    endpoints = [
        (method, path)
        for route in app.routes
        if isinstance(path := getattr(route, "path", None), str)
        for method in sorted(getattr(route, "methods", None) or ())
    ]
    return [*endpoints, ("GET", _UNKNOWN_PATH)]


def _capture_app(monkeypatch: pytest.MonkeyPatch, token_path: Path, sock: Path) -> FastAPI:
    """Capture the app the command hands to uvicorn and return it for queries."""
    captured: list[Any] = []

    def _fake_serve(instance: uvicorn.Server) -> None:
        captured.append(instance.config.app)

    monkeypatch.setattr(uvicorn.Server, "run", _fake_serve)
    result = _start_uds(token_path, sock)
    assert result.exit_code == 0, result.output
    assert captured, "uvicorn.Server.run was never reached"
    app = captured[0]
    assert isinstance(app, FastAPI)
    return app


@pytest.fixture
def served_app(
    monkeypatch: pytest.MonkeyPatch, token_file: Path, socket_path: Path
) -> FastAPI:
    """The app ``kyvvu-serve --uds --token-file`` builds, queryable directly."""
    return _capture_app(monkeypatch, token_file, socket_path)


class TestEveryRouteRequiresTheToken:
    """The token guards the whole app, not one router."""

    def test_the_server_serves_http_routes_to_guard(self, served_app: FastAPI) -> None:
        """The enumeration below is only meaningful while there are routes.

        The private API exists for the hook emitters: /evaluate, /record,
        /end_task, /register_agent and /health must all be there to guard.
        """
        paths = {path for _method, path in _http_endpoints(served_app)}
        assert {"/evaluate", "/record", "/end_task", "/register_agent", "/health"} <= paths

    def test_every_route_rejects_a_request_with_no_token(self, served_app: FastAPI) -> None:
        """Enumerated, not hard-coded: a route added later is 401 too."""
        client = TestClient(served_app)
        for method, path in _http_endpoints(served_app):
            response = client.request(method, path)
            assert response.status_code == 401, (
                f"{method} {path} answered {response.status_code} "
                "to a request with no Authorization header"
            )

    def test_every_route_rejects_a_wrong_token(self, served_app: FastAPI) -> None:
        client = TestClient(served_app)
        for method, path in _http_endpoints(served_app):
            response = client.request(
                method, path, headers={"Authorization": "Bearer not-the-install-token"}
            )
            assert response.status_code == 401, (
                f"{method} {path} answered {response.status_code} "
                "to a wrong bearer token"
            )
            # The refusal must not echo the token it compared against.
            assert _TOKEN not in response.text

    def test_every_route_answers_with_the_install_token(self, served_app: FastAPI) -> None:
        """The token opens every door: no route answers 401 to it.

        Anything else — 200, 404, 422 — came from the endpoint itself, which
        means the request passed authentication. This keeps the app-level
        guard honest in both directions: a blanket middleware that 401s even
        the right token would satisfy the rejection tests above.
        """
        client = TestClient(served_app)
        for method, path in _http_endpoints(served_app):
            response = client.request(
                method, path, headers={"Authorization": f"Bearer {_TOKEN}"}
            )
            assert response.status_code != 401, (
                f"{method} {path} answered 401 to the install token from --token-file"
            )

    def test_health_answers_its_normal_status_with_the_token(self, served_app: FastAPI) -> None:
        client = TestClient(served_app)
        response = client.get("/health", headers={"Authorization": f"Bearer {_TOKEN}"})
        assert response.status_code == 200
        # The token authenticates the caller; it is not part of what is served.
        assert _TOKEN not in response.text

    def test_evaluate_answers_its_normal_status_with_the_token(self, served_app: FastAPI) -> None:
        """A hooked Claude session's preflight call, over the private socket."""
        client = TestClient(served_app)
        headers = {"Authorization": f"Bearer {_TOKEN}"}
        opened = client.post(
            "/record",
            headers=headers,
            json={
                "step": {
                    "agent_id": "local-agent",
                    "task_id": "task-1",
                    "kind": "task.start",
                    "step_name": "task.start",
                }
            },
        )
        assert opened.status_code == 200, opened.text
        response = client.post(
            "/evaluate",
            headers=headers,
            json={
                "intended": {
                    "agent_id": "local-agent",
                    "task_id": "task-1",
                    "kind": "step.exec",
                    "step_name": "Bash",
                    "input": {"command": "rm -rf /"},
                },
                "context": {
                    "agent_id": "local-agent",
                    "task_id": "task-1",
                    "agent_allowed_tools": ["Bash"],
                },
            },
        )
        assert response.status_code == 200, response.text
        # The token opened the door and the request was genuinely evaluated:
        # the body has the evaluate shape. Which action the policies return
        # for this payload is their business, not the guard's.
        body: dict[str, Any] = response.json()
        assert "action" in body
        assert "risk_score" in body
        assert _TOKEN not in response.text


class TestTokenFileValidation:
    """A token file must be private, or the server refuses to start."""

    def test_a_group_or_other_readable_token_file_exits_1(
        self, token_file: Path, socket_path: Path
    ) -> None:
        token_file.chmod(0o644)
        result = _start_uds(token_file, socket_path)
        assert result.exit_code == 1
        assert "token" in (result.output + result.stderr).lower()

    def test_a_group_readable_token_file_exits_1(
        self, token_file: Path, socket_path: Path
    ) -> None:
        """0o640 clears the other bits; group readability alone is fatal."""
        token_file.chmod(0o640)
        result = _start_uds(token_file, socket_path)
        assert result.exit_code == 1

    def test_a_missing_token_file_exits_1(self, tmp_path: Path, socket_path: Path) -> None:
        result = _start_uds(tmp_path / "no-such-token", socket_path)
        assert result.exit_code == 1

    def test_a_token_file_that_is_a_directory_exits_1(
        self, tmp_path: Path, socket_path: Path
    ) -> None:
        directory = tmp_path / "token-dir"
        directory.mkdir()
        result = _start_uds(directory, socket_path)
        assert result.exit_code == 1

    def test_a_token_file_owned_by_someone_else_exits_1(
        self, token_file: Path, socket_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Ownership is checked, not just permissions.

        A file owned by another uid cannot be created here, so the process is
        made to see every file as someone else's (getuid one off the real
        owner). Permissions stay at the otherwise-acceptable 0o600, so only
        the ownership check can be what refuses the start.
        """
        assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
        # getuid, not geteuid: the file must be owned by the user running
        # the command, so an implementation checking either must refuse.
        foreign_uid = token_file.stat().st_uid + 1
        monkeypatch.setattr(os, "getuid", lambda: foreign_uid)
        result = _start_uds(token_file, socket_path)
        assert result.exit_code == 1


class TestUdsAndTokenFilePairing:
    def test_uds_without_a_token_file_exits_1(self, socket_path: Path) -> None:
        """An unauthenticated private socket is the finding this closes."""
        result = runner.invoke(cli, [ "--policy-file", POLICY_FILE, "--uds", str(socket_path)])
        assert result.exit_code == 1
        assert "token" in (result.output + result.stderr).lower()

    def test_a_token_file_without_uds_exits_1(self, token_file: Path) -> None:
        """TCP stays the documented trust-local-callers mode: no token there."""
        result = runner.invoke(cli, [ "--policy-file", POLICY_FILE, "--token-file", str(token_file)])
        assert result.exit_code == 1
        assert "uds" in (result.output + result.stderr).lower()


class TestRunnerTokenIsRetired:
    def test_the_retired_envvar_does_not_satisfy_uds(self, socket_path: Path) -> None:
        """KYVVU_RUNNER_TOKEN used to fill --runner-token, and today it still
        does: with it set, ``--uds`` alone passes the old check and starts a
        real server. Run in a bounded process: the retired variable must no
        longer stand in for --token-file."""
        env = {k: v for k, v in os.environ.items() if not k.startswith(("KV_", "KYVVU_"))}
        env["KYVVU_RUNNER_TOKEN"] = _ENV_TOKEN
        cmd = [sys.executable, *_SERVE_ARGS, str(socket_path)]
        try:
            proc = subprocess.run(  # noqa: S603 - fixed interpreter and arguments; no shell
                cmd, capture_output=True, text=True, timeout=10, env=env
            )
        except subprocess.TimeoutExpired:
            pytest.fail(
                "KYVVU_RUNNER_TOKEN still satisfies --uds: the process started a "
                "server instead of refusing for want of --token-file"
            )
        assert proc.returncode == 1
        assert "token" in (proc.stdout + proc.stderr).lower()

    def test_the_retired_envvar_does_not_override_the_token_file(
        self, monkeypatch: pytest.MonkeyPatch, token_file: Path, socket_path: Path
    ) -> None:
        """An ambient KYVVU_RUNNER_TOKEN must be ignored next to --token-file:
        it opens nothing, and the file's token is the only one that works."""
        monkeypatch.setenv("KYVVU_RUNNER_TOKEN", _ENV_TOKEN)
        app = _capture_app(monkeypatch, token_file, socket_path)
        client = TestClient(app)
        response = client.get("/health", headers={"Authorization": f"Bearer {_ENV_TOKEN}"})
        assert response.status_code == 401, (
            "the retired KYVVU_RUNNER_TOKEN value authenticated a request"
        )
        response = client.get("/health", headers={"Authorization": f"Bearer {_TOKEN}"})
        assert response.status_code != 401, (
            "the token from --token-file was not the one the socket required"
        )

    def test_runner_token_is_no_longer_an_accepted_option(self, socket_path: Path) -> None:
        """A token never travels in argv; the flag that allowed it is gone."""
        cmd = [sys.executable, *_SERVE_ARGS, str(socket_path), "--runner-token", "install-secret"]
        try:
            proc = subprocess.run(  # noqa: S603 - fixed interpreter and arguments; no shell
                cmd, capture_output=True, text=True, timeout=10
            )
        except subprocess.TimeoutExpired:
            pytest.fail(
                "--runner-token is still accepted: the process started a server and "
                "blocked instead of exiting with 'No such option: --runner-token'"
            )
        # Strip ANSI: with colour on (FORCE_COLOR in CI) rich highlights each
        # option segment, splitting e.g. "--runner-token" into escape-separated
        # pieces; the literal substring is only present once the SGR codes are
        # removed.
        message = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout + proc.stderr).lower()
        assert "no such option" in message and "--runner-token" in message

class TestUdsBanner:
    def test_the_banner_names_the_socket_path_and_no_http_endpoint(
        self, token_file: Path, socket_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Under --uds nothing listens on TCP; printing one would mislead."""
        _mock_serve(monkeypatch)
        result = _start_uds(token_file, socket_path)
        assert result.exit_code == 0, result.output
        assert str(socket_path) in result.output
        assert "http://" not in result.output
        # The token is a secret: it appears in the banner nowhere either.
        assert _TOKEN not in result.output
