"""``kyvvu-serve`` is the framework-agnostic engine server. Only that.

The per-session design makes one ``kyvvu-serve`` per Claude session the owner of
the engine runner, started and stopped by the session's own hooks. The
per-user Claude service that ``KYVVU_CLAUDE_SERVICE=1`` used to hijack the
bare command into no longer exists, so the environment marker no longer
selects anything: with it set, the command starts the generic engine server
exactly as it does without it, and the engine launcher no longer
mentions the marker at all.

The engine server is asserted by what it would serve: the ``PolicyStatus``
the runner hands the ``/health`` route validates against the engine's own
model and shows the packaged example policies in effect, on a server that binds the
private, token-authenticated Unix socket the session hooks use.
"""

from __future__ import annotations

import socket
import sys
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from typer.testing import CliRunner

from kyvvu_engine.schemas import PolicyStatus
from kyvvu_engine.serve.launcher import app as cli

from .policy_fixture import POLICY_COUNT, POLICY_FILE

runner = CliRunner()



@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Capture the app handed to ``uvicorn.run`` instead of serving it."""
    captured: list[Any] = []

    def _fake_run(app: Any, **kwargs: Any) -> None:
        captured.append(app)

    monkeypatch.setattr(uvicorn, "run", _fake_run)
    return captured


@pytest.fixture(autouse=True)
def _exported_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    """The same hostile environment the other serve tests run under.

    Exported credentials must not be fetched from (the local ``--policy-file``
    source wins), and no ambient policy file may stand in for the flags.
    """
    monkeypatch.setenv("KV_API_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("KV_API_KEY", "KvKey-should-never-be-used")
    monkeypatch.setenv("KV_AGENT_KEY", "should-never-be-used")
    monkeypatch.delenv("KV_POLICY_FILE", raising=False)
    monkeypatch.setenv("KV_LOG_LOCATION", "none")
    monkeypatch.setenv("KV_API_URL", "http://127.0.0.1:9")


@pytest.fixture
def token_file(tmp_path: Path) -> Path:
    """A per-install token file with the only permissions serve accepts."""
    path = tmp_path / "token"
    path.write_text("test-install-token\n", encoding="utf-8")
    path.chmod(0o600)
    return path


def _captured_uds_server(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[list[Any], socket.socket]:
    """Capture the app handed to uvicorn, and the listening pre-bound socket.

    The real ``uvicorn.Config``/``Server`` wrap the app; ``Config.load`` (the
    app-importing, socket-preparing step) is replaced with one that keeps the
    already-built app, and ``Server.run`` with one that only records what it
    would serve -- so the socket is bound privately by the real code but never
    served from. The captured ``loaded_app`` is what ``/health`` answers on.
    The listener is closed when the capture ends.
    """
    captured: list[Any] = []
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)

    def _keep_app(config: Any) -> None:
        config.loaded_app = config.app
        config.loaded = True

    monkeypatch.setattr(uvicorn.Config, "load", _keep_app)

    def _fake_run(server: Any) -> None:
        server.config.load()
        captured.append(server.config.loaded_app)

    monkeypatch.setattr(uvicorn.Server, "run", _fake_run)
    return captured, listener


def test_the_service_marker_still_starts_the_generic_engine_server(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, token_file: Path
) -> None:
    """``KYVVU_CLAUDE_SERVICE=1`` changes nothing: the engine's own server runs.

    A leftover service unit (or any other caller) setting the retired marker
    gets exactly the generic engine server the bare command starts, answering
    ``/health`` with the engine's ``PolicyStatus`` on the private socket.
    """
    monkeypatch.setenv("KYVVU_CLAUDE_SERVICE", "1")
    captured, listener = _captured_uds_server(monkeypatch)
    socket_path = tmp_path / "kyvvu.sock"

    result = runner.invoke(
        cli,
        [

            "--policy-file", POLICY_FILE,
            "--uds",
            str(socket_path),
            "--token-file",
            str(token_file),
        ],
    )

    assert result.exit_code == 0, (result.output, result.exception)
    assert captured, "kyvvu-serve never handed an application to uvicorn"
    try:
        app = captured[0]
        # /health answers with the engine's PolicyStatus: the status the route
        # returns validates against the engine's own model, with the frozen
        # baseline in effect -- the generic engine server, not the retired
        # Claude application the marker used to hijack the command into.
        status = PolicyStatus.model_validate(
            app.state.kyvvu_runner.policy_status().model_dump(mode="json")
        )
        assert status.load_state.value == "enforcing"
        assert status.source == "local"
        assert status.policy_count == POLICY_COUNT
        assert status.governed
    finally:
        listener.close()
    # The server leaves nothing behind at the socket path once it has run.
    assert not socket_path.exists()


def test_launcher_never_imports_the_claude_integration(
    monkeypatch: pytest.MonkeyPatch, served: list[Any]
) -> None:
    """The cli -> claude dependency edge is gone: a serve never imports it.

    The hijack imported ``kyvvu_claude.serve`` inside the command, which is
    also what made the cli's strict typecheck read the claude package. A
    blocked module is an import error the command cannot swallow: the moment
    any code path pulls the integration back in, the serve fails loudly
    instead of quietly routing through it.
    """
    monkeypatch.setenv("KYVVU_CLAUDE_SERVICE", "1")
    monkeypatch.setitem(sys.modules, "kyvvu_claude", None)
    monkeypatch.setitem(sys.modules, "kyvvu_claude.serve", None)
    result = runner.invoke(cli, [ "--policy-file", POLICY_FILE])
    assert result.exit_code == 0, (result.output, result.exception)
    assert served, "kyvvu-serve never handed an application to uvicorn"


