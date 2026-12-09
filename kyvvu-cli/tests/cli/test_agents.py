"""Tests for kyvvu agent list command."""
from __future__ import annotations

from unittest.mock import patch

import httpx
import pytest
from typer.testing import CliRunner

from kyvvu_cli.main import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def _tmp_config_with_pat(tmp_path, monkeypatch):
    """Set up temp config with a stored CLI PAT for authenticated commands."""
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_DIR", tmp_path / ".kyvvu")
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_FILE", tmp_path / ".kyvvu" / "config.toml")
    from kyvvu_cli.config import save_cli_auth
    save_cli_auth(api_key="KvKey-cli-tok", api_url="http://test")


class TestListAgents:

    def test_happy_path(self):
        agents = [
            {"agent_key": "bot-1", "agent_id": "ag-1", "name": "Bot One",
             "environment": "production", "active": True},
            {"agent_key": "bot-2", "agent_id": "ag-2", "name": "Bot Two",
             "environment": "development", "active": True},
        ]
        with patch("kyvvu_cli.agents.api_get", return_value=agents):
            result = runner.invoke(app, ["agent", "list"])

        assert result.exit_code == 0, result.output
        assert "bot-1" in result.output
        assert "bot-2" in result.output
        assert "Bot One" in result.output

    def test_empty_result(self):
        with patch("kyvvu_cli.agents.api_get", return_value=[]):
            result = runner.invoke(app, ["agent", "list"])

        assert result.exit_code == 0
        assert "No agents found" in result.output

    def test_no_stored_pat_exits(self, tmp_path, monkeypatch):
        """No stored CLI PAT → exit 5 with `kyvvu login` prompt."""
        from kyvvu_cli.config import clear_cli_auth
        clear_cli_auth()

        result = runner.invoke(app, ["agent", "list"])
        assert result.exit_code == 5
        assert "kyvvu login" in result.output


# ---------------------------------------------------------------------------
# Against the real HTTP client, with a platform-shaped response
# ---------------------------------------------------------------------------

API = "http://kyvvu.test"

# Shaped like ``AgentListResponse``: the field is ``active``, not ``is_active``.
_LIVE = {"agent_key": "live-bot", "agent_id": "agent_aa11", "name": "Live",
         "environment": "development", "active": True}
_RETIRED = {"agent_key": "old-bot", "agent_id": "agent_bb22", "name": "Old",
            "environment": "development", "active": False}


class _FakeAgentsApi:
    """``GET /api/v1/agents`` as the platform answers it.

    Deactivated agents are filtered server-side and returned only when the
    request carries ``include_inactive=true``; every request is recorded.
    """

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert request.url.path == "/api/v1/agents"
        include = request.url.params.get("include_inactive") == "true"
        return httpx.Response(200, json=[_LIVE, _RETIRED] if include else [_LIVE])

    def patches(self):
        def make_client(api_url=None, timeout=15.0):
            return httpx.Client(base_url=API, transport=httpx.MockTransport(self))
        return (
            patch("kyvvu_cli.client._make_client", side_effect=make_client),
            patch("kyvvu_cli.client.get_cli_auth", return_value={"api_key": "KvKey-cli-fake", "api_url": API}),
        )


def _row(output: str, agent_key: str) -> str:
    return next(line for line in output.splitlines() if agent_key in line)


class TestListAgentsInactive:

    def test_default_does_not_ask_for_inactive_agents(self):
        api = _FakeAgentsApi()
        p1, p2 = api.patches()
        with p1, p2:
            result = runner.invoke(app, ["agent", "list"], terminal_width=200)

        assert result.exit_code == 0, result.output
        assert "include_inactive" not in api.requests[0].url.params
        assert "live-bot" in result.output
        assert "old-bot" not in result.output

    def test_include_inactive_is_sent_to_the_platform(self):
        api = _FakeAgentsApi()
        p1, p2 = api.patches()
        with p1, p2:
            result = runner.invoke(
                app, ["agent", "list", "--include-inactive"], terminal_width=200,
            )

        assert result.exit_code == 0, result.output
        assert api.requests[0].url.params["include_inactive"] == "true"
        assert "old-bot" in result.output

    def test_active_column_reads_the_active_field(self):
        api = _FakeAgentsApi()
        p1, p2 = api.patches()
        with p1, p2:
            result = runner.invoke(
                app, ["agent", "list", "--include-inactive"], terminal_width=200,
            )

        assert result.exit_code == 0, result.output
        assert "\u2713" in _row(result.output, "live-bot")
        assert "\u2717" not in _row(result.output, "live-bot")
        assert "\u2717" in _row(result.output, "old-bot")
        assert "\u2713" not in _row(result.output, "old-bot")

    def test_environment_filter_is_sent(self):
        api = _FakeAgentsApi()
        p1, p2 = api.patches()
        with p1, p2:
            result = runner.invoke(
                app, ["agent", "list", "--environment", "development"], terminal_width=200,
            )

        assert result.exit_code == 0, result.output
        assert api.requests[0].url.params["environment"] == "development"


@pytest.mark.parametrize('name', [None, ''])
def test_missing_metadata_uses_agent_key_as_name(name):
    import re

    with patch('kyvvu_cli.agents.api_get', return_value=[{
        'agent_key': 'my-bot', 'agent_id': 'agent_aa', 'name': name,
    }]):
        result = runner.invoke(app, ['agent', 'list'])
    assert result.exit_code == 0, result.output
    assert re.sub(r'\x1b\[[0-9;]*m', '', result.output).count('my-bot') == 2
