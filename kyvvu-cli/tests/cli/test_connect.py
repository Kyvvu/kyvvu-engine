"""The terminal flow persists only the agent key in the project."""

import json
import logging
from unittest.mock import patch

import httpx
import pytest
from typer.testing import CliRunner

from kyvvu_cli.main import app


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_DIR", tmp_path / "config")
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_FILE", tmp_path / "config" / "config.toml")


def test_connect_from_nothing(tmp_path, caplog):
    from kyvvu_cli import client

    calls = []
    polls = iter([{"error": "authorization_pending"}, {"error": "signup_required"}, {"access_token": "session-secret"}])

    def respond(request):
        calls.append(request)
        if request.url.path.endswith("/email/start"):
            return httpx.Response(200, json={"device_code": "device-secret", "user_code": "ABCD1234", "interval": 0})
        if request.url.path.endswith("/cli/token"):
            data = next(polls)
            return httpx.Response(400 if "error" in data else 200, json=data)
        if request.url.path.endswith("/api-keys"):
            assert request.headers["Authorization"] == "Bearer session-secret"
            return httpx.Response(201, json={"key": "agent-secret"})
        return httpx.Response(200, json={})

    with patch.object(
        client,
        "_make_client",
        lambda *a, **k: httpx.Client(base_url="https://test", transport=httpx.MockTransport(respond)),
    ):
        caplog.set_level(logging.DEBUG)
        result = CliRunner().invoke(app, ["connect"], input="dev@example.com\nDana\ny\n")
    assert result.exit_code == 0, result.output
    env = (tmp_path / ".env").read_text()
    assert "KV_API_KEY='agent-secret'" in env
    assert "KV_API_URL='https://platform.kyvvu.com'" in env
    assert (tmp_path / ".env").stat().st_mode & 0o777 == 0o600
    assert "agent-secret" not in result.output
    assert "KV_AGENT_KEY=" in env
    created = next(r for r in calls if r.url.path.endswith("/api-keys"))
    agent = env.split("KV_AGENT_KEY='")[1].split("'")[0]
    assert json.loads(created.content)["name"].startswith(json.loads(calls[0].content)["device_label"] + "-")
    assert json.loads(created.content) == {"name": json.loads(created.content)["name"],
                                          "kind": "agent", "allowed_agent_keys": [agent]}
    assert "agent-secret" not in caplog.text and "session-secret" not in result.output
    assert "https://platform.kyvvu.com#agents" in result.output
    assert "Open the Manifests page, select a manifest, and assign it to your agent." in result.output
    assert "ABCD1234" in result.output
    assert "KV_ENVIRONMENT=development" in result.output


def test_frozen_workspace_prints_message_and_exits_one(tmp_path):
    from kyvvu_cli import client
    from kyvvu_cli.config import save_cli_auth

    save_cli_auth("session", "https://test")
    with patch.object(
        client,
        "_make_client",
        lambda *a, **k: httpx.Client(
            base_url="https://test",
            transport=httpx.MockTransport(
                lambda r: httpx.Response(402, json={"detail": "Free frozen; choose Solo, Team or Enterprise"})
            ),
        ),
    ):
        result = CliRunner().invoke(app, ["connect"])
    assert result.exit_code == 1 and "Free frozen; choose Solo, Team or Enterprise" in result.output
    assert not (tmp_path / ".env").exists()


def test_existing_session_skips_email_and_preserves_env(tmp_path):
    from kyvvu_cli import client
    from kyvvu_cli.config import save_cli_auth

    save_cli_auth("session", "https://test")
    (tmp_path / ".env").write_text("OTHER=value\nKV_API_KEY=old\n")
    paths = []

    def respond(request):
        paths.append(request.url.path)
        return httpx.Response(201, json={"key": "new-agent-key"})

    with patch.object(
        client,
        "_make_client",
        lambda *a, **k: httpx.Client(base_url="https://test", transport=httpx.MockTransport(respond)),
    ):
        result = CliRunner().invoke(app, ["connect"])
    assert result.exit_code == 0, result.output
    assert paths == ["/api/v1/auth/api-keys"]
    assert (tmp_path / ".env").read_text().startswith("OTHER=value\nKV_API_KEY='new-agent-key'")
    assert "new-agent-key" not in (tmp_path / "config" / "config.toml").read_text()


@pytest.mark.parametrize(
    "error,text", [("expired_token", "expired"), ("invalid_grant", "already been used"), ("access_denied", "denied")]
)
def test_device_errors_are_explained(tmp_path, error, text):
    from kyvvu_cli import client

    def respond(request):
        if request.url.path.endswith("/email/start"):
            return httpx.Response(200, json={"device_code": "device", "user_code": "ABCD1234", "interval": 0})
        return httpx.Response(400, json={"error": error})

    with patch.object(
        client,
        "_make_client",
        lambda *a, **k: httpx.Client(base_url="https://test", transport=httpx.MockTransport(respond)),
    ):
        result = CliRunner().invoke(app, ["connect"], input="dev@example.com\n")
    assert result.exit_code == 1 and text in result.output
    assert not (tmp_path / ".env").exists()


@pytest.mark.parametrize("source", ["env", "dotenv", "derived"])
@pytest.mark.parametrize("tty,provider", [(False, False), (True, False), (True, True)])
def test_agent_binding_and_secret_output(tmp_path, monkeypatch, capsys, source, tty, provider):
    from kyvvu_cli.connect import connect
    from kyvvu_cli.config import save_cli_auth
    save_cli_auth("session", "https://test")
    monkeypatch.delenv("KV_AGENT_KEY", raising=False)
    if source == "env":
        monkeypatch.setenv("KV_AGENT_KEY", "configured-agent")
    elif source == "dotenv":
        (tmp_path / ".env").write_text("KV_AGENT_KEY='configured-agent'\n")
    monkeypatch.setattr("sys.stdout.isatty", lambda: tty)
    with patch("kyvvu_cli.connect.api_post", return_value={"key": "durable-secret"}) as post:
        assert connect("https://test", "laptop", credential_provider=provider) == "durable-secret"
    from dotenv import dotenv_values
    agent = dotenv_values(tmp_path / ".env")["KV_AGENT_KEY"]
    if source == "derived":
        assert agent.startswith(tmp_path.name + "-")
    else:
        assert agent == "configured-agent"
    assert post.call_args.kwargs["json"]["name"].startswith("laptop-")
    assert post.call_args.kwargs["json"] == {
        "name": post.call_args.kwargs["json"]["name"], "kind": "agent", "allowed_agent_keys": [agent],
    }
    assert f"KV_AGENT_KEY='{agent}'" in (tmp_path / ".env").read_text()
    captured = capsys.readouterr()
    assert "durable-secret" not in captured.out + captured.err
    assert "durable-secret" in (tmp_path / ".env").read_text()


def test_provider_binds_explicit_integration_agent(tmp_path):
    from kyvvu_cli.connect import connect
    from kyvvu_cli.config import save_cli_auth
    save_cli_auth("session", "https://test")
    with patch("kyvvu_cli.connect.api_post", return_value={"key": "integration-key"}) as post:
        connect("https://test", agent_key="integration-agent", credential_provider=True)
    assert post.call_args.kwargs["json"]["allowed_agent_keys"] == ["integration-agent"]
    assert "KV_AGENT_KEY='integration-agent'" in (tmp_path / ".env").read_text()


def test_redirected_stdout_never_contains_key(tmp_path):
    from contextlib import redirect_stdout
    from kyvvu_cli.connect import connect
    from kyvvu_cli.config import save_cli_auth
    save_cli_auth("session", "https://test")
    log = tmp_path / "setup.log"
    with log.open("w") as stream, redirect_stdout(stream), \
         patch("kyvvu_cli.connect.api_post", return_value={"key": "redirected-secret"}):
        connect("https://test", "laptop")
    assert "redirected-secret" not in log.read_text()
    assert "redirected-secret" in (tmp_path / ".env").read_text()


@pytest.mark.parametrize("names", [("agent", "agent"), ("my agent", "my-agent"), ("a" * 255, "a" * 255)])
def test_default_agent_is_unique_per_project_and_reused(tmp_path, monkeypatch, names):
    from dotenv import dotenv_values
    from kyvvu_cli.config import save_cli_auth

    monkeypatch.delenv("KV_AGENT_KEY", raising=False)
    save_cli_auth("session", "https://test")
    agents = []
    with patch("kyvvu_cli.connect.api_post", return_value={"key": "project-key"}) as post:
        for index, name in enumerate(names):
            project = tmp_path / str(index) / name
            project.mkdir(parents=True)
            monkeypatch.chdir(project)
            for _ in range(2):
                result = CliRunner().invoke(app, ["connect", "--api-url", "https://test"])
                assert result.exit_code == 0, result.output
                agents.append(post.call_args.kwargs["json"]["allowed_agent_keys"][0])
                assert dotenv_values(".env")["KV_AGENT_KEY"] == agents[-1]
    assert agents[0] == agents[1]
    assert agents[2] == agents[3]
    assert agents[0] != agents[2]
    assert all(len(agent) <= 255 for agent in agents)
    assert all(agent.startswith(names[0].replace(" ", "-")[:242] + "-") for agent in agents)


def test_connect_option_selects_existing_agent(tmp_path, monkeypatch):
    from kyvvu_cli.config import save_cli_auth

    save_cli_auth("session", "https://test")
    monkeypatch.setenv("KV_AGENT_KEY", "different-agent")
    with patch("kyvvu_cli.connect.api_post", return_value={"key": "project-key"}) as post:
        result = CliRunner().invoke(app, ["connect", "--api-url", "https://test", "--agent-key", "existing-agent"])
    assert result.exit_code == 0, result.output
    assert post.call_args.kwargs["json"]["allowed_agent_keys"] == ["existing-agent"]
    assert "KV_AGENT_KEY='existing-agent'" in (tmp_path / ".env").read_text()


def test_connect_defaults_to_scaffold_environment_and_preserves_choice(tmp_path):
    from dotenv import dotenv_values
    from kyvvu_cli.connect import _write_env

    path = tmp_path / '.env'
    _write_env(path, 'test-key', 'https://test', 'test-agent')
    assert dotenv_values(path)['KV_ENVIRONMENT'] == 'development'
    path.write_text(path.read_text().replace('development', 'staging'))
    _write_env(path, 'replacement', 'https://test', 'test-agent')
    assert dotenv_values(path)['KV_ENVIRONMENT'] == 'staging'


def test_reconnect_preserves_implicit_production_default(tmp_path):
    from dotenv import dotenv_values
    from kyvvu_cli.connect import _write_env

    path = tmp_path / '.env'
    path.write_text('OTHER=value\n')
    _write_env(path, 'replacement', 'https://test', 'existing-agent')
    assert 'KV_ENVIRONMENT' not in dotenv_values(path)


def test_repeated_connect_uses_distinct_key_labels():
    from kyvvu_cli.connect import connect
    from kyvvu_cli.config import save_cli_auth

    save_cli_auth('session', 'https://test')
    with patch('kyvvu_cli.connect.api_post', return_value={'key': 'project-key'}) as post:
        connect('https://test', 'laptop')
        connect('https://test', 'laptop')
    labels = [call.kwargs['json']['name'] for call in post.call_args_list]
    assert labels[0] != labels[1]
    assert all(label.startswith('laptop') for label in labels)


def test_connect_in_different_projects_uses_distinct_key_labels(tmp_path, monkeypatch):
    from kyvvu_cli.connect import connect
    from kyvvu_cli.config import save_cli_auth

    save_cli_auth("session", "https://test")
    with patch("kyvvu_cli.connect.api_post", return_value={"key": "project-key"}) as post:
        for name in ("first-agent", "other-agent"):
            project = tmp_path / name
            project.mkdir()
            monkeypatch.chdir(project)
            connect("https://test", "laptop")
    labels = [call.kwargs["json"]["name"] for call in post.call_args_list]
    assert labels[0] != labels[1]
    assert all(label.startswith("laptop-") for label in labels)
