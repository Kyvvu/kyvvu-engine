"""Tests for CLI auth commands: auth, logout, whoami.

Covers: happy path, pending verification, denied/expired device codes,
network errors, and the no-stored-PAT re-auth prompt.
"""
from __future__ import annotations

from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from kyvvu_cli.main import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def _tmp_config(tmp_path, monkeypatch):
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_DIR", tmp_path / ".kyvvu")
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_FILE", tmp_path / ".kyvvu" / "config.toml")


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    """Don't actually sleep between polls in tests."""
    monkeypatch.setattr("kyvvu_cli.auth.time.sleep", lambda *_: None)


class _SyncThread:
    """Stand-in for threading.Thread that runs its target synchronously on
    start(), so tests can observe the browser-open call deterministically
    instead of racing a real background thread."""

    def __init__(self, target=None, args=(), kwargs=None, daemon=None):
        self._target = target
        self._args = args
        self._kwargs = kwargs or {}

    def start(self):
        self._target(*self._args, **self._kwargs)


@pytest.fixture(autouse=True)
def _sync_browser_thread(monkeypatch):
    """Run auth()'s browser-opening thread synchronously and never launch a
    real browser, unless a test overrides webbrowser.open itself."""
    monkeypatch.setattr("kyvvu_cli.auth.threading.Thread", _SyncThread)
    monkeypatch.setattr("kyvvu_cli.auth.webbrowser.open", lambda *_: True)


class _FakeResponse:
    """Minimal httpx.Response stand-in for the device-code token poll."""

    def __init__(self, status_code: int = 200, data: dict = None):
        self.status_code = status_code
        self._data = data or {}

    def json(self):
        return self._data

    @property
    def text(self):
        import json
        return json.dumps(self._data)


class _RoutingTokenClient:
    """Fake httpx.Client whose POST /cli/token returns each response in
    sequence (used to simulate authorization_pending → success/error)."""

    def __init__(self, responses):
        self._responses = list(responses)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def post(self, path, json=None, **kw):
        resp = self._responses.pop(0) if len(self._responses) > 1 else self._responses[0]
        return resp


def _start_response(**overrides):
    data = {
        "device_code": "raw-device-code",
        "user_code": "ABCD1234",
        "verification_uri": "http://localhost:3000/cli-auth.html",
        "verification_uri_complete": "http://localhost:3000/cli-auth.html?user_code=ABCD1234",
        "expires_in": 900,
        "interval": 5,
    }
    data.update(overrides)
    return data


# ---------------------------------------------------------------------------
# auth (device-code login)
# ---------------------------------------------------------------------------


class TestAuth:

    def test_auth_happy_path(self):
        """Start → poll pending → approved → PAT saved → verified."""
        token_responses = [
            _FakeResponse(400, {"error": "authorization_pending"}),
            _FakeResponse(200, {"access_token": "KvKey-cli-abc", "token_type": "cli_pat"}),
        ]
        with patch("kyvvu_cli.auth.api_post", return_value=_start_response()), \
                patch("kyvvu_cli.auth.httpx.Client", return_value=_RoutingTokenClient(token_responses)), \
                patch("kyvvu_cli.auth.api_get", return_value={"email": "alice@example.com", "is_verified": True}):
            result = runner.invoke(app, ["login"])

        assert result.exit_code == 0, result.output
        assert "ABCD1234" in result.output
        assert "http://localhost:3000/cli-auth.html?user_code=ABCD1234" in result.output
        assert "Logged in as alice@example.com" in result.output

        from kyvvu_cli.config import get_cli_auth
        assert get_cli_auth().get("api_key") == "KvKey-cli-abc"

    def test_auth_opens_browser_with_verification_uri_complete(self):
        """The CLI opens the browser to the pre-filled verification URL,
        not the bare verification_uri."""
        token_responses = [_FakeResponse(200, {"access_token": "KvKey-cli-abc", "token_type": "cli_pat"})]
        with patch("kyvvu_cli.auth.api_post", return_value=_start_response()), \
                patch("kyvvu_cli.auth.httpx.Client", return_value=_RoutingTokenClient(token_responses)), \
                patch("kyvvu_cli.auth.api_get", return_value={"email": "alice@example.com", "is_verified": True}), \
                patch("kyvvu_cli.auth.webbrowser.open", return_value=True) as mock_open:
            result = runner.invoke(app, ["login"])

        assert result.exit_code == 0, result.output
        mock_open.assert_called_once_with(_start_response()["verification_uri_complete"])

    def test_auth_completes_when_browser_open_fails(self):
        """Login isn't gated on the browser actually opening -- the terminal
        fallback (code + URL) must still be printed, and login must still
        succeed, whether webbrowser.open() raises or returns False."""
        token_responses = [_FakeResponse(200, {"access_token": "KvKey-cli-abc", "token_type": "cli_pat"})]
        with patch("kyvvu_cli.auth.api_post", return_value=_start_response()), \
                patch("kyvvu_cli.auth.httpx.Client", return_value=_RoutingTokenClient(token_responses)), \
                patch("kyvvu_cli.auth.api_get", return_value={"email": "alice@example.com", "is_verified": True}), \
                patch("kyvvu_cli.auth.webbrowser.open", side_effect=RuntimeError("no display")):
            result = runner.invoke(app, ["login"])

        assert result.exit_code == 0, result.output
        assert "Logged in as alice@example.com" in result.output
        assert "ABCD1234" in result.output
        assert "http://localhost:3000/cli-auth.html?user_code=ABCD1234" in result.output

    def test_auth_slow_down_backs_off_and_continues(self):
        """adversarial-review round 2 (codex): the backend's poll-interval
        enforcement (kyvvu-api's /cli/token) can return RFC 8628 §3.5's
        "slow_down" -- the CLI must back off and keep polling, not treat
        it as a fatal error like an unrecognized error code."""
        token_responses = [
            _FakeResponse(400, {"error": "slow_down"}),
            _FakeResponse(200, {"access_token": "KvKey-cli-abc", "token_type": "cli_pat"}),
        ]
        with patch("kyvvu_cli.auth.api_post", return_value=_start_response()), \
                patch("kyvvu_cli.auth.httpx.Client", return_value=_RoutingTokenClient(token_responses)), \
                patch("kyvvu_cli.auth.api_get", return_value={"email": "alice@example.com", "is_verified": True}):
            result = runner.invoke(app, ["login"])

        assert result.exit_code == 0, result.output
        assert "Logged in as alice@example.com" in result.output

    def test_auth_when_the_account_is_waiting_to_be_admitted(self):
        """The ONE reason left, and it is not an organisation's to fix.

        This used to say an administrator at your organisation had to approve
        you -- true while an email domain founded or joined an organisation
        and everyone after the first person queued. Nothing arrives unapproved
        now. The registration cap is what remains, it is a property of the
        PLATFORM, and only Kyvvu can release it.
        """
        with patch("kyvvu_cli.auth.api_post", return_value=_start_response()), \
                patch(
                    "kyvvu_cli.auth.httpx.Client",
                    return_value=_RoutingTokenClient(
                        [_FakeResponse(200, {"access_token": "KvKey-cli-x", "token_type": "cli_pat"})]
                    ),
                ), \
                patch("kyvvu_cli.auth.api_get", return_value={"email": "bob@corp.com", "is_capped": True}):
            result = runner.invoke(app, ["login"])

        assert result.exit_code == 0, result.output
        assert "waiting to be admitted" in result.output
        assert "released by Kyvvu" in result.output
        assert "admin at your organization" not in result.output

    def test_auth_access_denied(self):
        with patch("kyvvu_cli.auth.api_post", return_value=_start_response()), \
                patch(
                    "kyvvu_cli.auth.httpx.Client",
                    return_value=_RoutingTokenClient([_FakeResponse(400, {"error": "access_denied"})]),
                ):
            result = runner.invoke(app, ["login"])

        assert result.exit_code == 5
        assert "denied" in result.output

    def test_auth_expired_token(self):
        with patch("kyvvu_cli.auth.api_post", return_value=_start_response()), \
                patch(
                    "kyvvu_cli.auth.httpx.Client",
                    return_value=_RoutingTokenClient([_FakeResponse(400, {"error": "expired_token"})]),
                ):
            result = runner.invoke(app, ["login"])

        assert result.exit_code == 1
        assert "expired" in result.output
        assert "kyvvu login" in result.output

    def test_auth_client_side_timeout(self):
        """If the device code's expires_in elapses, stop polling client-side
        even without the server ever returning expired_token."""
        # Fake clock: first call establishes the deadline, second call (the
        # loop's very first expiry check) is already past it.
        clock = iter([1000.0, 1001.0])
        with patch("kyvvu_cli.auth.api_post", return_value=_start_response(expires_in=0)), \
                patch("kyvvu_cli.auth.time.monotonic", side_effect=lambda: next(clock)), \
                patch(
                    "kyvvu_cli.auth.httpx.Client",
                    return_value=_RoutingTokenClient(
                        [_FakeResponse(400, {"error": "authorization_pending"})]
                    ),
                ):
            result = runner.invoke(app, ["login"])

        assert result.exit_code == 1
        assert "expired" in result.output

    def test_auth_unrecognized_error(self):
        with patch("kyvvu_cli.auth.api_post", return_value=_start_response()), \
                patch(
                    "kyvvu_cli.auth.httpx.Client",
                    return_value=_RoutingTokenClient([_FakeResponse(400, {"error": "invalid_grant"})]),
                ):
            result = runner.invoke(app, ["login"])

        assert result.exit_code == 1
        assert "failed" in result.output.lower()

    def test_auth_network_error_on_start(self):
        """Network failure reaching /cli/start shows a clean message, not a traceback."""
        import typer
        with patch("kyvvu_cli.auth.api_post", side_effect=typer.Exit(1)):
            result = runner.invoke(app, ["login"])

        assert result.exit_code == 1
        assert "Traceback" not in result.output

    def test_auth_network_error_while_polling(self):
        import httpx as _httpx
        with patch("kyvvu_cli.auth.api_post", return_value=_start_response()), \
                patch("kyvvu_cli.auth.httpx.Client", side_effect=_httpx.ConnectError("down")):
            result = runner.invoke(app, ["login"])

        assert result.exit_code == 1
        assert "Could not reach" in result.output
        assert "Traceback" not in result.output


# ---------------------------------------------------------------------------
# Logout
# ---------------------------------------------------------------------------


class TestLogout:

    def test_logout_revokes_and_clears_cli_auth_keeps_other_sections(self):
        from kyvvu_cli.config import get_cli_auth, load_config, save_cli_auth, save_config
        save_config({"default": {"api_key": "KvKey-keep"}})
        save_cli_auth(api_key="KvKey-cli-tok", api_url="http://test")

        with patch("kyvvu_cli.auth.api_delete") as mock_delete:
            result = runner.invoke(app, ["logout"])

        assert result.exit_code == 0, result.output
        # Nothing writes an agent key to the config file, so logout claims
        # nothing about one.
        assert result.output == "\u2713 Logged out.\n"
        mock_delete.assert_called_once()
        assert get_cli_auth() == {}
        assert load_config().get("default", {})["api_key"] == "KvKey-keep"

    def test_logout_best_effort_when_revoke_fails(self):
        """Revoke failure (offline/server error) still clears local state,
        with a distinct warning."""
        import typer
        from kyvvu_cli.config import save_cli_auth, get_cli_auth
        save_cli_auth(api_key="KvKey-cli-tok", api_url="http://test")

        with patch("kyvvu_cli.auth.api_delete", side_effect=typer.Exit(1)):
            result = runner.invoke(app, ["logout"])

        assert result.exit_code == 0, result.output
        assert "Warning" in result.output
        assert "Logged out" in result.output
        assert get_cli_auth() == {}

    def test_logout_with_no_stored_pat(self):
        """Logging out with nothing stored still succeeds locally."""
        with patch("kyvvu_cli.auth.api_delete") as mock_delete:
            result = runner.invoke(app, ["logout"])

        assert result.exit_code == 0, result.output
        mock_delete.assert_not_called()
        assert "Logged out" in result.output


# ---------------------------------------------------------------------------
# Whoami
# ---------------------------------------------------------------------------


class TestWhoami:

    def test_whoami_no_pat_suggests_kyvvu_auth(self):
        """No stored PAT → exit 5, suggesting `kyvvu login` (the new command name)."""
        result = runner.invoke(app, ["whoami"])
        assert result.exit_code == 5
        assert "Run `kyvvu login` to continue." in result.output

    def test_whoami_success(self):
        from kyvvu_cli.config import save_cli_auth
        save_cli_auth(api_key="KvKey-cli-tok", api_url="http://test")

        with patch("kyvvu_cli.auth.api_get", return_value={"email": "alice@example.com"}):
            result = runner.invoke(app, ["whoami"])

        assert result.exit_code == 0, result.output
        assert "alice@example.com" in result.output
        assert "active" in result.output

    def test_whoami_when_waiting_to_be_admitted(self):
        from kyvvu_cli.config import save_cli_auth
        save_cli_auth(api_key="KvKey-cli-tok", api_url="http://test")

        with patch("kyvvu_cli.auth.api_get", return_value={"email": "bob@corp.com", "is_capped": True}):
            result = runner.invoke(app, ["whoami"])

        assert result.exit_code == 0
        assert "waiting to be admitted" in result.output

    def test_whoami_when_suspended_in_this_workspace(self):
        """The other half of what the retired flag conflated, and a different
        remedy: an administrator of THIS workspace can reinstate you."""
        from kyvvu_cli.config import save_cli_auth
        save_cli_auth(api_key="KvKey-cli-tok", api_url="http://test")

        with patch("kyvvu_cli.auth.api_get", return_value={"email": "bob@corp.com", "is_suspended": True}):
            result = runner.invoke(app, ["whoami"])

        assert result.exit_code == 0
        assert "suspended" in result.output

    def test_whoami_reports_a_configured_policy_source(self, monkeypatch):
        """``whoami`` answers the question that decides whether anything is enforced."""
        from kyvvu_cli.config import save_cli_auth
        save_cli_auth(api_key="KvKey-cli-tok", api_url="http://test")
        monkeypatch.setenv("KV_API_URL", "http://localhost:8000")
        monkeypatch.setenv("KV_API_KEY", "KvKey-agent")
        monkeypatch.setenv("KV_AGENT_KEY", "billing-bot")
        monkeypatch.delenv("KV_POLICY_CACHE_PATH", raising=False)

        with patch("kyvvu_cli.auth.api_get", return_value={"email": "a@b.com"}):
            result = runner.invoke(app, ["whoami"])

        assert result.exit_code == 0, result.output
        assert "Policy source:" in result.output
        assert "billing-bot" in result.output

    def test_whoami_says_plainly_when_nothing_would_be_enforced(self, monkeypatch):
        """No policy source configured is the default state of a new account."""
        from kyvvu_cli.config import save_cli_auth
        save_cli_auth(api_key="KvKey-cli-tok", api_url="http://test")
        monkeypatch.setenv("KV_API_URL", "")
        monkeypatch.delenv("KV_API_KEY", raising=False)
        monkeypatch.delenv("KV_AGENT_KEY", raising=False)
        monkeypatch.setenv("KV_POLICY_CACHE_PATH", "")

        with patch("kyvvu_cli.auth.api_get", return_value={"email": "a@b.com"}):
            result = runner.invoke(app, ["whoami"])

        assert result.exit_code == 0, result.output
        assert "would enforce nothing" in result.output
        assert "KV_AGENT_KEY" in result.output

    def test_whoami_does_not_claim_stdout_for_the_scaffolds_shape(self, monkeypatch):
        """The scaffold's own happy path must not be reported as "stdout".

        ``kyvvu init`` writes ``agent_key`` into ``agent.py`` and nothing into
        ``.env.example``, so a scaffolded project's shell has ``KV_API_KEY``
        and no ``KV_AGENT_KEY`` -- while ``python agent.py`` in that same
        directory posts rows to the platform. Printing the value this process
        resolves reproduced, inverted, the bug the old
        ``os.environ.get("KV_LOG_LOCATION", "stdout")`` line caused: a
        confident answer that is wrong for the documented case.
        """
        from kyvvu_cli.config import save_cli_auth
        save_cli_auth(api_key="KvKey-cli-tok", api_url="http://test")
        monkeypatch.setenv("KV_API_URL", "https://platform.kyvvu.com")
        monkeypatch.setenv("KV_API_KEY", "KvKey-agent")
        monkeypatch.delenv("KV_AGENT_KEY", raising=False)
        monkeypatch.delenv("KV_LOG_LOCATION", raising=False)
        monkeypatch.setenv("KV_POLICY_CACHE_PATH", "")

        with patch("kyvvu_cli.auth.api_get", return_value={"email": "a@b.com"}):
            result = runner.invoke(app, ["whoami"])

        assert result.exit_code == 0, result.output
        line = next(ln for ln in result.output.splitlines() if ln.startswith("Log location:"))
        assert line.split(":", 1)[1].strip() != "stdout", (
            "whoami answered a question it cannot answer: this shell resolves "
            "stdout, the scaffolded agent resolves the platform"
        )
        assert "https://platform.kyvvu.com" in line

    def test_whoami_says_what_the_scaffold_supplies_and_what_it_reads(
        self, monkeypatch
    ):
        """The scaffold passes only ``agent_key`` in code.

        It reads ``KV_API_KEY`` from the environment, so a shell without it
        must not be told the scaffold supplies it; it is a condition.
        """
        from kyvvu_cli.config import save_cli_auth
        save_cli_auth(api_key="KvKey-cli-tok", api_url="https://platform.kyvvu.com")
        monkeypatch.delenv("KV_API_URL", raising=False)
        monkeypatch.delenv("KV_API_KEY", raising=False)
        monkeypatch.delenv("KV_AGENT_KEY", raising=False)
        monkeypatch.delenv("KV_LOG_LOCATION", raising=False)
        monkeypatch.delenv("KV_INCIDENT_LOCATION", raising=False)
        monkeypatch.setenv("KV_POLICY_CACHE_PATH", "")

        with patch("kyvvu_cli.auth.api_get", return_value={"email": "a@b.com"}):
            result = runner.invoke(app, ["whoami"])

        assert result.exit_code == 0, result.output
        lines = result.output.splitlines()
        log_line = next(ln for ln in lines if ln.startswith("Log location:"))
        assert log_line == (
            "Log location:  stdout (auto — for THIS shell; the kyvvu init "
            "scaffold passes agent_key in code and, with KV_API_KEY set, "
            "resolves it to https://platform.kyvvu.com)"
        )
        incidents = next(ln for ln in lines if ln.startswith("Incidents:"))
        assert incidents == "Incidents:     (inherits log location)"

    def test_whoami_scaffold_shape_with_the_key_set(self, monkeypatch):
        from kyvvu_cli.config import save_cli_auth
        save_cli_auth(api_key="KvKey-cli-tok", api_url="https://platform.kyvvu.com")
        monkeypatch.delenv("KV_API_URL", raising=False)
        monkeypatch.setenv("KV_API_KEY", "KvKey-agent")
        monkeypatch.delenv("KV_AGENT_KEY", raising=False)
        monkeypatch.delenv("KV_LOG_LOCATION", raising=False)
        monkeypatch.setenv("KV_POLICY_CACHE_PATH", "")

        with patch("kyvvu_cli.auth.api_get", return_value={"email": "a@b.com"}):
            result = runner.invoke(app, ["whoami"])

        line = next(ln for ln in result.output.splitlines() if ln.startswith("Log location:"))
        assert line == (
            "Log location:  stdout (auto — for THIS shell; the kyvvu init "
            "scaffold passes agent_key in code and resolves it to "
            "https://platform.kyvvu.com)"
        )

    def test_whoami_names_the_url_the_scaffold_writes_for_a_dev_session(
        self, monkeypatch
    ):
        """Logged in to dev, the scaffold calls dev, not production.

        ``kyvvu init`` writes the session's URL into ``.env.example``,
        so with nothing setting ``KV_API_URL`` the scaffolded agent calls the
        environment the CLI is logged in to. whoami used to name production.
        """
        from kyvvu_cli.config import save_cli_auth
        save_cli_auth(api_key="KvKey-cli-tok", api_url="https://platform-dev.example.com/")
        monkeypatch.delenv("KV_API_URL", raising=False)
        monkeypatch.setenv("KV_API_KEY", "KvKey-agent")
        monkeypatch.delenv("KV_AGENT_KEY", raising=False)
        monkeypatch.delenv("KV_LOG_LOCATION", raising=False)
        monkeypatch.setenv("KV_POLICY_CACHE_PATH", "")

        with patch("kyvvu_cli.auth.api_get", return_value={"email": "a@b.com"}):
            result = runner.invoke(app, ["whoami"])

        assert result.exit_code == 0, result.output
        line = next(ln for ln in result.output.splitlines() if ln.startswith("Log location:"))
        assert line == (
            "Log location:  stdout (auto — for THIS shell; the kyvvu init "
            "scaffold passes agent_key in code and resolves it to "
            "https://platform-dev.example.com, the KV_API_URL kyvvu init writes "
            "into .env.example)"
        )

    def test_an_exported_kv_api_url_still_wins_over_the_session(self, monkeypatch):
        """The scaffold reads ``KV_API_URL`` first, so whoami does too."""
        from kyvvu_cli.config import save_cli_auth
        save_cli_auth(api_key="KvKey-cli-tok", api_url="https://platform-dev.example.com")
        monkeypatch.setenv("KV_API_URL", "https://platform-stage.example.com")
        monkeypatch.setenv("KV_API_KEY", "KvKey-agent")
        monkeypatch.delenv("KV_AGENT_KEY", raising=False)
        monkeypatch.delenv("KV_LOG_LOCATION", raising=False)
        monkeypatch.setenv("KV_POLICY_CACHE_PATH", "")

        with patch("kyvvu_cli.auth.api_get", return_value={"email": "a@b.com"}):
            result = runner.invoke(app, ["whoami"])

        line = next(ln for ln in result.output.splitlines() if ln.startswith("Log location:"))
        assert line.endswith("resolves it to https://platform-stage.example.com)"), line

    def test_whoami_incidents_line_names_an_explicit_location(self, monkeypatch):
        from kyvvu_cli.config import save_cli_auth
        save_cli_auth(api_key="KvKey-cli-tok", api_url="http://test")
        monkeypatch.setenv("KV_INCIDENT_LOCATION", "stdout")

        with patch("kyvvu_cli.auth.api_get", return_value={"email": "a@b.com"}):
            result = runner.invoke(app, ["whoami"])

        assert "Incidents:     stdout" in result.output.splitlines()

    def test_whoami_reports_the_platform_when_this_shell_really_resolves_it(
        self, monkeypatch
    ):
        """The qualifier is for the ambiguous case only, not a permanent hedge."""
        from kyvvu_cli.config import save_cli_auth
        save_cli_auth(api_key="KvKey-cli-tok", api_url="http://test")
        monkeypatch.setenv("KV_API_URL", "https://platform.kyvvu.com")
        monkeypatch.setenv("KV_API_KEY", "KvKey-agent")
        monkeypatch.setenv("KV_AGENT_KEY", "billing-bot")
        monkeypatch.delenv("KV_LOG_LOCATION", raising=False)
        monkeypatch.setenv("KV_POLICY_CACHE_PATH", "")

        with patch("kyvvu_cli.auth.api_get", return_value={"email": "a@b.com"}):
            result = runner.invoke(app, ["whoami"])

        assert result.exit_code == 0, result.output
        line = next(ln for ln in result.output.splitlines() if ln.startswith("Log location:"))
        assert line.split(":", 1)[1].strip() == "https://platform.kyvvu.com (auto)", line
