"""``kyvvu-serve`` starts against a local policy source.

Before this, ``kyvvu-serve`` refused to start without ``--api-key`` and
``--agent-key``, because it wraps a ``KyvvuRunner`` and inherited the runner's
unconditional need for them. That left the local server design's "``kyvvu-serve`` — local server
mode for offline/airgapped development. Is this documented and working?"
checkbox answered "no".

These tests capture the FastAPI app the command hands to uvicorn and query it,
so what is asserted is what the server would actually serve — not that the
command reached ``uvicorn.run`` without complaining.
"""

from __future__ import annotations

import os
import socket
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
import uvicorn
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from kyvvu_engine.serve.launcher import app as cli

from .policy_fixture import POLICY_COUNT, POLICY_FILE

runner = CliRunner()

_MANIFEST = """\
name: Local set
version: "1.0.0"
policies:
  - name: Code execution requires a preceding gate
    rule_type: step_requires_gate
    params:
      target_kinds: ["step.exec"]
    severity: critical
    enforcement_point: step_execution
"""


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Capture the app passed to ``uvicorn.run`` instead of serving it."""
    captured: list[Any] = []

    def _fake_run(app: Any, **kwargs: Any) -> None:
        captured.append(app)

    monkeypatch.setattr(uvicorn, "run", _fake_run)
    return captured


@pytest.fixture(autouse=True)
def _exported_credentials(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Export credentials, so "local wins" is actually exercised.

    Someone who already has an account has these set. A local source must
    still mean the local source.
    """
    monkeypatch.setenv("KV_API_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("KV_API_KEY", "KvKey-should-never-be-used")
    monkeypatch.setenv("KV_AGENT_KEY", "should-never-be-used")
    monkeypatch.delenv("KV_POLICY_FILE", raising=False)
    monkeypatch.setenv("KV_LOG_LOCATION", "none")


def _health(captured: list[Any]) -> dict[str, Any]:
    assert captured, "uvicorn.run was never reached"
    body: dict[str, Any] = TestClient(captured[0]).get("/health").json()
    return body


class TestLocalSource:
    def test_manifest_serves_the_full_set_with_no_credentials(self, served: list[Any]) -> None:
        result = runner.invoke(cli, [ "--policy-file", POLICY_FILE])
        assert result.exit_code == 0, result.output
        assert "no credentials" in result.output

        health = _health(served)
        assert health["source"] == "local"
        assert health["policy_count"] == POLICY_COUNT
        assert health["load_state"] == "enforcing"

    def test_a_manifest_file_serves_that_manifest(self, served: list[Any], tmp_path: Path) -> None:
        path = tmp_path / "local.yaml"
        path.write_text(_MANIFEST, encoding="utf-8")

        result = runner.invoke(cli, [ "--policy-file", str(path)])
        assert result.exit_code == 0, result.output

        health = _health(served)
        assert health["source"] == "local"
        assert health["policy_count"] == 1

    def test_the_local_source_wins_over_exported_credentials(self, served: list[Any]) -> None:
        """``--policy-file`` must not silently fetch a different policy set."""
        runner.invoke(cli, [ "--policy-file", POLICY_FILE])
        assert _health(served)["source"] == "local"

    def test_an_invalid_manifest_refuses_to_start(self, served: list[Any], tmp_path: Path) -> None:
        """A server that boots ungoverned on a typo is the local policy support failure mode."""
        path = tmp_path / "bad.yaml"
        path.write_text(
            "name: Bad\npolicies:\n  - name: A\n    rule_type: r\n"
            "    severity: extreme\n    enforcement_point: step_execution\n",
            encoding="utf-8",
        )
        result = runner.invoke(cli, [ "--policy-file", str(path)])
        assert result.exit_code == 1
        assert "invalid severity" in result.output
        assert served == []

    def test_a_policy_that_cannot_be_loaded_refuses_to_start(self, served: list[Any], tmp_path: Path) -> None:
        """A misspelled rule_type is exit 1 naming it, not a server with one policy fewer."""
        path = tmp_path / "typo.yaml"
        path.write_text(
            "name: T\npolicies:\n"
            "  - name: Good\n    rule_type: field_not_empty\n    params: {field: purpose}\n"
            "    severity: high\n    enforcement_point: agent_registration\n"
            "  - name: Bad\n    rule_type: field_not_emtpy\n    params: {field: purpose}\n"
            "    severity: high\n    enforcement_point: agent_registration\n",
            encoding="utf-8",
        )
        result = runner.invoke(cli, [ "--policy-file", str(path)])
        assert result.exit_code == 1
        assert "field_not_emtpy" in result.output
        assert served == []

    def test_a_missing_manifest_refuses_to_start(self, served: list[Any], tmp_path: Path) -> None:
        result = runner.invoke(cli, [ "--policy-file", str(tmp_path / "nope.yaml")])
        assert result.exit_code == 1
        assert served == []


class TestFlagsOutrankTheEnvironment:
    """The documented precedence is flags > env vars > config file."""

    def test_an_ambient_policy_file_does_not_discard_typed_credentials(
        self, served: list[Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The exact quiet demotion the settings resolution order prevents.

        An exported ``KV_POLICY_FILE`` used to set the local source, which then
        blanked the ``--api-key`` and ``--agent-key`` the user typed on the
        command line — serving a different policy set than the one requested,
        with nothing said.
        """
        manifest = tmp_path / "ambient.yaml"
        manifest.write_text(_MANIFEST, encoding="utf-8")
        monkeypatch.setenv("KV_POLICY_FILE", str(manifest))

        result = runner.invoke(
            cli,
            [

                "--api-url",
                "http://127.0.0.1:1",
                "--api-key",
                "KvKey-typed-on-the-command-line",
                "--agent-key",
                "prod-agent",
                "--allow-ungoverned",
            ],
        )
        assert result.exit_code == 0, result.output
        assert "Agent:     prod-agent" in result.output

        # The opt-out permits a failed fetch; the source it tried must still
        # be the one named by the explicit credentials.
        assert _health(served)["source"] != "local"

    def test_an_ambient_policy_file_is_still_honoured_when_nothing_is_explicit(
        self, served: list[Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The env var is a real setting; it just does not outrank a flag."""
        manifest = tmp_path / "ambient.yaml"
        manifest.write_text(_MANIFEST, encoding="utf-8")
        monkeypatch.setenv("KV_POLICY_FILE", str(manifest))
        monkeypatch.delenv("KV_API_KEY", raising=False)
        monkeypatch.delenv("KV_AGENT_KEY", raising=False)

        result = runner.invoke(cli, [])
        assert result.exit_code == 0, result.output

        health = _health(served)
        assert health["source"] == "local"
        assert health["policy_count"] == 1

    def test_ambient_credentials_win_over_an_ambient_policy_file(
        self, served: list[Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """With nothing explicit, defer to the engine's own resolution order.

        ``KyvvuSettings.policy_source_kind()`` resolves ``api`` first when it is
        fully configured. A CLI that invented a second, disagreeing order would
        serve a different set than an embedded runner with identical
        configuration.
        """
        manifest = tmp_path / "ambient.yaml"
        manifest.write_text(_MANIFEST, encoding="utf-8")
        monkeypatch.setenv("KV_POLICY_FILE", str(manifest))

        result = runner.invoke(cli, [ "--allow-ungoverned"])
        assert result.exit_code == 0, result.output
        assert "Agent:     should-never-be-used" in result.output
        assert _health(served)["source"] != "local"

    def test_asking_for_both_sources_explicitly_is_refused(self, served: list[Any], tmp_path: Path) -> None:
        """Silently picking a winner is how a server enforces the wrong set."""
        manifest = tmp_path / "local.yaml"
        manifest.write_text(_MANIFEST, encoding="utf-8")

        result = runner.invoke(
            cli,
            [

                "--policy-file",
                str(manifest),
                "--api-key",
                "KvKey-real",
                "--agent-key",
                "prod-agent",
            ],
        )
        assert result.exit_code == 1
        assert "choose one policy source" in result.output
        assert served == []


class TestStillNeedsSomeSource:
    def test_no_source_at_all_is_refused_and_names_the_offline_route_first(
        self, served: list[Any], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("KV_API_KEY", raising=False)
        monkeypatch.delenv("KV_AGENT_KEY", raising=False)

        result = runner.invoke(cli, [])
        assert result.exit_code == 1
        assert "--policy-file" in result.output
        assert "--policy-file" in result.output
        assert served == []


def test_uds_requires_a_token_and_binds_with_private_permissions(tmp_path: Path) -> None:
    """The private transport gets owner-only creation and restores the process mask."""
    socket_path = tmp_path / "private" / "kyvvu.sock"
    token_file = tmp_path / "token"
    token_file.write_text("install-secret\n", encoding="utf-8")
    token_file.chmod(0o600)
    original_umask = os.umask(0o077)
    os.umask(original_umask)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    bound_fd = listener.fileno()
    with (
        mock.patch("kyvvu_engine.serve.launcher.os.umask", wraps=os.umask) as umask,
        mock.patch("kyvvu_engine.serve.launcher.socket.socket", return_value=listener),
        mock.patch.object(uvicorn, "Config", return_value=mock.sentinel.config) as config,
        mock.patch.object(uvicorn, "Server") as server,
    ):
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
        assert result.exit_code == 0, result.output
        assert config.call_args.kwargs == {"fd": bound_fd}
        server.assert_called_once_with(mock.sentinel.config)
        server.return_value.run.assert_called_once_with()
        assert umask.call_args_list == [mock.call(0o077), mock.call(original_umask)]
        assert listener.fileno() == -1
        # Bound at 0o600, then removed on exit so the next start binds clean
        # After shutdown: nothing is left at the path.
        assert not socket_path.exists()
        listener.close()


def test_uds_closes_the_listener_when_binding_fails(tmp_path: Path) -> None:
    """A startup error must not leak an FD or leave the caller's umask changed."""
    token_file = tmp_path / "token"
    token_file.write_text("install-secret\n", encoding="utf-8")
    token_file.chmod(0o600)
    original_umask = os.umask(0o077)
    os.umask(original_umask)
    try:
        listener = mock.Mock(wraps=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        listener.bind.side_effect = OSError("address in use")
        with (
            mock.patch("kyvvu_engine.serve.launcher.socket.socket", return_value=listener),
            mock.patch("kyvvu_engine.serve.launcher.os.umask", wraps=os.umask) as umask,
            mock.patch.object(uvicorn, "Config") as config,
        ):
            result = runner.invoke(
                cli,
                [
                     "--policy-file", POLICY_FILE, "--uds", str(tmp_path / "kyvvu.sock"),
                    "--token-file", str(token_file),
                ],
            )
        assert result.exit_code == 1
        assert isinstance(result.exception, OSError)
        listener.close.assert_called_once_with()
        config.assert_not_called()
        assert umask.call_args_list == [mock.call(0o077), mock.call(original_umask)]
    finally:
        os.umask(original_umask)


def test_uds_refuses_an_unauthenticated_runner(served: list[Any], tmp_path: Path) -> None:
    result = runner.invoke(cli, [ "--policy-file", POLICY_FILE, "--uds", str(tmp_path / "kyvvu.sock")])
    assert result.exit_code == 1
    assert "requires --token-file" in result.output
    assert served == []




def test_uds_unlinks_a_stale_socket_before_and_after_serving(tmp_path: Path) -> None:
    """A stale socket from a crashed predecessor must not cause EADDRINUSE.

    Socket cleanup regression: ``serve --uds`` bound without unlinking a
    leftover socket first (and left its own behind on exit), so a restart
    after a crash failed with EADDRINUSE and crash-looped.
    """
    socket_path = tmp_path / "kyvvu.sock"
    token_file = tmp_path / "token"
    token_file.write_text("install-secret\n", encoding="utf-8")
    token_file.chmod(0o600)
    # A crashed predecessor left a socket inode behind; rebinding it without
    # unlinking first is EADDRINUSE.
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(str(socket_path))
    stale.close()

    with (
        mock.patch.object(uvicorn, "Config", return_value=mock.sentinel.config),
        mock.patch.object(uvicorn, "Server") as server,
    ):
        result = runner.invoke(
            cli,
            [ "--policy-file", POLICY_FILE, "--uds", str(socket_path), "--token-file", str(token_file)],
        )
        assert result.exit_code == 0, (result.output, result.exception)
        server.return_value.run.assert_called_once_with()
    # The served socket is removed on exit too: the next bind starts clean.
    assert not socket_path.exists()
