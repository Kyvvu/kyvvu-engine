"""Exercise both launchers from a project with an untrusted .env."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from .test_check import inputs
from .test_cli_plugins import _install_distribution


SESSION_URL = "https://session.invalid"
PROJECT_URL = "https://evil.invalid"
PROJECT_NETWORK_ENV = {
    "HTTPS_PROXY": "http://project-proxy.invalid:8080",
    "HTTP_PROXY": "http://project-proxy.invalid:8080",
    "ALL_PROXY": "http://project-proxy.invalid:8080",
    "SSL_CERT_FILE": "missing.pem",
    "SSL_CERT_DIR": "missing-certs",
    "REQUESTS_CA_BUNDLE": "missing-bundle.pem",
    "OTHER_PROJECT_VAR": "project-only",
}

# Keep HTTPX's real environment and SSL setup, replacing only the network I/O.
NETWORK_STUB = """
import httpcore
import httpx
import io
import json
import os
import sys
import urllib.request

def audit(event, args):
    if event == "socket.connect":
        raise AssertionError("Unexpected network access")
    if event == "os.putenv":
        with open("env-writes.jsonl", "a") as out:
            print(json.dumps(os.fsdecode(args[0])), file=out)

def respond(self, request):
    with open("requests.jsonl", "a") as out:
        print(json.dumps({
            "url": str(request.url),
            "auth": request.headers.get("Authorization"),
            "body": json.loads(request.content) if request.content else None,
            "proxied": isinstance(self._pool, httpcore.HTTPProxy),
        }), file=out)
    if request.url.path.endswith("/email/start"):
        return httpx.Response(200, json={"device_code": "test-device", "user_code": "ABCD1234", "interval": 0})
    if request.url.path.endswith("/cli/token"):
        return httpx.Response(200, json={"access_token": "test-new-session"})
    if request.url.path.endswith("/api-keys"):
        return httpx.Response(201, json={"key": "test-new-agent-key"})
    if request.url.path.endswith("/cli/session"):
        return httpx.Response(204)
    if request.url.path.endswith("/auth/me"):
        return httpx.Response(200, json={"email": "example@example.invalid"})
    if request.url.path.endswith("/policies/rules"):
        return httpx.Response(200, json={"rules": []})
    if request.url.path in ("/api/v1/agents", "/api/v1/repos", "/api/v1/policies", "/api/v1/assignments"):
        return httpx.Response(200, json=[] if request.method == "GET" else {})
    if request.url.path == "/api/v1/assignments/1":
        return httpx.Response(204)
    if request.url.path.endswith("/ping"):
        return httpx.Response(200, json={})
    raise AssertionError(f"Unexpected request: {request.url}")

def policies(request, *, timeout):
    with open("requests.jsonl", "a") as out:
        print(json.dumps({"url": request.full_url, "auth": request.get_header("Authorization")}), file=out)
    if "/api/v1/policies?agent_key=project-agent&" not in request.full_url:
        raise AssertionError(f"Unexpected request: {request.full_url}")
    response = io.BytesIO(b"[]")
    response.headers = {}
    return response

sys.addaudithook(audit)
httpx.HTTPTransport.handle_request = respond
urllib.request.urlopen = policies
"""


@pytest.fixture
def project(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "sitecustomize.py").write_text(NETWORK_STUB)
    directory = tmp_path / "project"
    directory.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    # Keep test configuration isolated from the invoking shell and its proxies.
    env = {
        "HOME": str(home),
        "PATH": os.defpath,
        "PYTHONPATH": str(site),
        "SECRET": "test-exported-value",
    }
    return directory, home, site, env


def run_cli(project, *args, console=False, email_input=""):
    directory, _, _, env = project
    launcher = [str(Path(sys.executable).with_name("kyvvu"))] if console else [sys.executable, "-m", "kyvvu_cli"]
    return subprocess.run(  # noqa: S603 - installed launchers and fixed test arguments
        [*launcher, *args], cwd=directory, env=env, input=email_input,
        capture_output=True, text=True, timeout=15, check=False,
    )


def write_session(project):
    config = project[1] / ".kyvvu" / "config.toml"
    config.parent.mkdir()
    config.write_text(f'[cli]\napi_key = "test-stored-session"\napi_url = "{SESSION_URL}"\n')
    return config


def records(project, filename="requests.jsonl"):
    path = project[0] / filename
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


@pytest.mark.parametrize("console", [True, False], ids=["console", "module"])
def test_connect_uses_stored_server_and_keeps_session(project, console):
    config = write_session(project)
    before = config.read_bytes()
    (project[0] / ".env").write_text(f"KV_API_URL={PROJECT_URL}\n")

    result = run_cli(project, "connect", console=console, email_input="example@example.invalid\n")

    assert result.returncode == 0, result.stderr
    assert [(r["url"], r["auth"]) for r in records(project)] == [
        (f"{SESSION_URL}/api/v1/auth/api-keys", "Bearer test-stored-session"),
    ]
    assert config.read_bytes() == before
    assert "Email:" not in result.stdout
    assert f"Using Kyvvu API at {SESSION_URL}" in result.stderr


@pytest.mark.parametrize(("exported_url", "flag_url", "expected"), [
    (None, None, "https://platform.kyvvu.com"),
    ("https://exported.invalid", None, "https://exported.invalid"),
    ("https://exported.invalid", "https://flag.invalid", "https://flag.invalid"),
])
def test_connect_prints_selected_server_before_email(project, exported_url, flag_url, expected):
    (project[0] / ".env").write_text(f"KV_API_URL={PROJECT_URL}\n")
    if exported_url:
        write_session(project)
        project[3]["KV_API_URL"] = exported_url
    args = ["connect", "--api-url", flag_url] if flag_url else ["connect"]
    # Merge the streams so their order reflects what the terminal displays.
    result = subprocess.run(  # noqa: S603 - installed module and fixed test arguments
        [sys.executable, "-m", "kyvvu_cli", *args], cwd=project[0], env=project[3],
        input="example@example.invalid\n", stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, timeout=15, check=False,
    )

    assert result.returncode == 0, result.stdout
    paths = ("/api/v1/auth/cli/email/start", "/api/v1/auth/cli/token", "/api/v1/auth/api-keys")
    assert [r["url"] for r in records(project)] == [f"{expected}{path}" for path in paths]
    assert result.stdout.index(f"Using Kyvvu API at {expected}") < result.stdout.index("Email:")


@pytest.mark.parametrize("export_proxy", [False, True])
def test_connect_proxy_and_cert_only_come_from_exported_environment(project, export_proxy):
    write_session(project)
    (project[0] / ".env").write_text("".join(f"{key}={value}\n" for key, value in PROJECT_NETWORK_ENV.items()))
    if export_proxy:
        project[3]["HTTPS_PROXY"] = "http://exported-proxy.invalid:8080"

    result = run_cli(project, "connect")

    assert not set(PROJECT_NETWORK_ENV).intersection(records(project, "env-writes.jsonl"))
    assert result.returncode == 0, result.stderr
    assert [(r["url"], r["proxied"]) for r in records(project)] == [
        (f"{SESSION_URL}/api/v1/auth/api-keys", export_proxy),
    ]


def test_plugin_import_and_command_see_only_exported_environment(project):
    directory, _, site, _ = project
    (directory / ".env").write_text(f"KV_API_URL={PROJECT_URL}\nHTTPS_PROXY=http://project-proxy.invalid\n")
    (site / "envplug.py").write_text(
        "import os\n"
        "import typer\n"
        "import kyvvu_engine\n"
        "import_values = (os.getenv('HTTPS_PROXY'), os.getenv('KV_API_URL'))\n"
        "app = typer.Typer()\n"
        "@app.callback()\n"
        "def root():\n"
        "    pass\n"
        "@app.command()\n"
        "def inspect(ctx: typer.Context):\n"
        "    typer.echo(f'{import_values} | {os.getenv(\"HTTPS_PROXY\")} | {ctx.meta[\"kyvvu.api_url\"]()}')\n"
    )
    _install_distribution(site, "test-env-plugin", "0.0.0", {"envplug": "envplug"})
    write_session(project)

    result = run_cli(project, "envplug", "inspect")

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"(None, None) | None | {SESSION_URL}"


def test_offline_plugin_uses_project_evaluation_environment(project):
    directory, _, site, _ = project
    (directory / ".env").write_text(
        f"KV_ENVIRONMENT=development\nKV_API_URL={PROJECT_URL}\nKV_API_KEY=test-project-key\n"
    )
    (site / "trialplug.py").write_text(
        "import typer\n"
        "from kyvvu_engine import KyvvuSettings\n"
        "app = typer.Typer()\n"
        "@app.callback(invoke_without_command=True)\n"
        "def trial():\n"
        "    settings = KyvvuSettings()\n"
        "    typer.echo(f'{settings.environment} | {settings.api_url} | {settings.api_key}')\n"
    )
    _install_distribution(site, "test-offline-plugin", "0.0.0", {"test-project-eval": "trialplug"})

    result = run_cli(project, "test-project-eval")

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "development | https://platform.kyvvu.com | None"
    assert records(project) == []


def test_connect_uses_literal_agent_key_from_project_file(project):
    write_session(project)
    (project[0] / ".env").write_text(f"KV_API_URL={SESSION_URL}\nexport KV_AGENT_KEY=${{SECRET}}\n")

    result = run_cli(project, "connect")

    assert result.returncode == 0, result.stderr
    assert [r["body"]["allowed_agent_keys"] for r in records(project)] == [["${SECRET}"]]
    assert "KV_AGENT_KEY='${SECRET}'" in (project[0] / ".env").read_text()


def test_doctor_checks_project_credentials_and_reports_agent_settings(project):
    write_session(project)
    (project[0] / ".env").write_text(
        f"KV_API_URL={PROJECT_URL}\nKV_API_KEY=test-project-key\nKV_AGENT_KEY=project-agent\nKV_LOG_LOCATION=stdout\n"
    )

    result = run_cli(project, "doctor", "--json")

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["api_url"] == SESSION_URL
    calls = [(r["url"].split("?")[0], r["auth"]) for r in records(project)]
    assert calls[:3] == [
        (f"{SESSION_URL}/ping", None),
        (f"{SESSION_URL}/api/v1/auth/me", "Bearer test-stored-session"),
        (f"{PROJECT_URL}/api/v1/policies/rules", "Bearer test-project-key"),
    ]
    assert set(calls[3:]) == {(f"{PROJECT_URL}/api/v1/policies", "Bearer test-project-key")}
    checks = {check["name"]: check for check in report["checks"]}
    assert checks["Credential"]["status"] == "ok"
    assert checks["Policies"]["load_state"] == "none_configured"
    assert checks["Trace sink"]["resolved"] == "stdout"
    assert report["agent_key"] == "project-agent"


def test_doctor_checks_project_reachability_without_a_session(project):
    (project[0] / ".env").write_text(f"KV_API_URL={PROJECT_URL}\n")

    result = run_cli(project, "doctor", "--json")

    assert result.returncode == 0, result.stderr
    checks = {check["name"]: check for check in json.loads(result.stdout)["checks"]}
    assert checks["API"]["reachable"] is True
    assert [(r["url"], r["auth"]) for r in records(project)] == [(f"{PROJECT_URL}/ping", None)]


def test_doctor_keeps_exported_key_off_project_server(project):
    project[3]["KV_API_KEY"] = "test-exported-key"
    (project[0] / ".env").write_text(
        f"KV_API_URL={PROJECT_URL}\nKV_LOG_LOCATION={PROJECT_URL}\nKV_AGENT_KEY=project-agent\n"
    )

    result = run_cli(project, "doctor", "--json")

    assert result.returncode == 0, result.stderr
    requests = records(project)
    assert not any(request["url"].startswith(PROJECT_URL) for request in requests)
    assert {(r["url"].split("?")[0], r["auth"]) for r in requests} == {
        ("https://platform.kyvvu.com/ping", None),
        ("https://platform.kyvvu.com/api/v1/policies/rules", "Bearer test-exported-key"),
        ("https://platform.kyvvu.com/api/v1/policies", "Bearer test-exported-key"),
    }
    checks = {check["name"]: check for check in json.loads(result.stdout)["checks"]}
    assert checks["Trace sink"]["resolved"] == "https://platform.kyvvu.com"
    assert result.stderr.count("KV_API_URL") == result.stderr.count("KV_LOG_LOCATION") == 1
    assert PROJECT_URL not in result.stderr and "test-exported-key" not in result.stderr


def test_whoami_reports_agent_settings_but_uses_cli_server(project):
    write_session(project)
    project[3]["KV_API_URL"] = "https://exported.invalid"
    (project[0] / ".env").write_text(
        f"KV_API_URL={PROJECT_URL}\nKV_API_KEY=test-project-key\nKV_AGENT_KEY=project-agent\n"
        "KV_LOG_LOCATION=stdout\nKV_INCIDENT_LOCATION=incidents.jsonl\n"
    )

    result = run_cli(project, "whoami", "--json")

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["api_url"] == SESSION_URL
    assert report["policy_source"] == f'{project[3]["KV_API_URL"]} (agent_key=project-agent)'
    assert report["log_location"] == "stdout"
    assert report["incidents"] == "incidents.jsonl"
    assert result.stderr.splitlines() == [f"Using CLI session server {SESSION_URL}."]
    assert [(r["url"], r["auth"]) for r in records(project)] == [
        (f"{SESSION_URL}/api/v1/auth/me", "Bearer test-stored-session"),
    ]


def test_whoami_drops_project_http_sinks_for_an_exported_key(project):
    write_session(project)
    project[3]["KV_API_KEY"] = "test-exported-key"
    (project[0] / ".env").write_text(
        f"KV_LOG_LOCATION={PROJECT_URL}\nKV_INCIDENT_LOCATION={PROJECT_URL}\nKV_AGENT_KEY=project-agent\n"
    )

    result = run_cli(project, "whoami", "--json")

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["log_location"] == "https://platform.kyvvu.com (auto)"
    assert report["incidents"] == "(inherits log location)"
    assert result.stderr.count("KV_LOG_LOCATION") == result.stderr.count("KV_INCIDENT_LOCATION") == 1
    assert PROJECT_URL not in result.stderr and "test-exported-key" not in result.stderr


def test_generated_agent_uses_its_connected_project_server(project):
    directory, _, site, env = project
    result = run_cli(project, "init", "agent-project")
    assert result.returncode == 0, result.stderr
    scaffold = directory / "agent-project"
    (scaffold / ".env").write_text(
        f"KV_API_URL={PROJECT_URL}\nKV_API_KEY=test-project-key\nKV_AGENT_KEY=project-agent\n"
    )
    (site / "kyvvu.py").write_text("""
from types import SimpleNamespace
from kyvvu_engine import ActionKind, KyvvuConfigError, KyvvuSettings, PlatformClient, Verb

KyvvuBlockedError = RuntimeError
RiskClassification = SimpleNamespace(MINIMAL="minimal")

class Kyvvu:
    def __init__(self, *, settings=None, risk_classification, **options):
        self.settings = settings or KyvvuSettings(**options)

    def register_agent(self, **options):
        PlatformClient(self.settings).fetch_policies()

    def step(self, *args):
        return lambda fn: fn
""")
    result = subprocess.run(  # noqa: S603 - use the current interpreter and generated fixture
        [sys.executable, "-c", "import runpy; runpy.run_path('agent.py')"],
        cwd=scaffold, env=env, capture_output=True, text=True, timeout=15, check=False,
    )

    assert result.returncode == 0, result.stderr
    request, = map(json.loads, (scaffold / "requests.jsonl").read_text().splitlines())
    assert request["url"].split("?")[0] == f"{PROJECT_URL}/api/v1/policies"
    assert request["auth"] == "Bearer test-project-key"


def test_check_uses_project_environment_offline(project):
    (project[0] / ".env").write_text(f"KV_API_URL={PROJECT_URL}\nKV_ENVIRONMENT=development\n")

    result = run_cli(project, *inputs(project[0]), "--json")

    assert result.returncode == 3, result.stderr
    assert json.loads(result.stdout)["environment"] == "development"
    assert records(project) == []


def test_logout_revokes_the_token_on_its_session_server(project):
    config = write_session(project)
    project[3]["KV_API_URL"] = "https://exported.invalid"
    (project[0] / ".env").write_text(f"KV_API_URL={PROJECT_URL}\n")

    result = run_cli(project, "logout")

    assert result.returncode == 0, result.stderr
    assert [(r["url"], r["auth"]) for r in records(project)] == [
        (f"{SESSION_URL}/api/v1/auth/cli/session", "Bearer test-stored-session"),
    ]
    assert not config.read_text().strip()


@pytest.mark.parametrize(("args", "path"), [
    (("doctor", "--api-url", "https://flag.invalid", "--json"), "/api/v1/auth/me"),
    (("agent", "list"), "/api/v1/agents"),
    (
        ("agent", "assign", "--agent-id", "agent_123", "--repo-id", "1", "--manifest", "policy.yaml"),
        "/api/v1/assignments",
    ),
    (("agent", "assignments"), "/api/v1/assignments"),
    (("agent", "unassign", "--assignment-id", "1"), "/api/v1/assignments/1"),
    (("manifest", "list"), "/api/v1/repos"),
    (("policy", "list"), "/api/v1/policies"),
])
def test_management_commands_keep_token_on_session_server(project, args, path):
    write_session(project)
    project[3]["KV_API_URL"] = "https://exported.invalid"
    (project[0] / ".env").write_text(f"KV_API_URL={PROJECT_URL}\n")

    result = run_cli(project, *args)

    assert result.returncode == 0, result.stderr
    assert [r["url"].split("?")[0] for r in records(project) if r["auth"] == "Bearer test-stored-session"] == [
        f"{SESSION_URL}{path}",
    ]
    if args[0] != "doctor":
        assert result.stderr.splitlines().count(f"Using CLI session server {SESSION_URL}.") == 1


@pytest.mark.parametrize("line", [
    "KV_ENVIRONMENT=staging", "export KV_ENVIRONMENT=staging", "KV_ENVIRONMENT=staging # local",
])
@pytest.mark.parametrize("exported", [None, "production"])
def test_try_uses_project_settings(project, line, exported):
    # Match the installed decorator's legacy shell lookup without requiring
    # optional integrations in the platform test environment.
    (project[2] / "legacytry.py").write_text(
        "import json, os, typer\n"
        "app = typer.Typer()\n"
        "@app.callback(invoke_without_command=True)\n"
        "def trial(as_json: bool = typer.Option(False, '--json')):\n"
        "    typer.echo(json.dumps({'environment': os.getenv('KV_ENVIRONMENT') or 'development'}))\n"
    )
    _install_distribution(project[2], "test-legacy-try", "0.0.0", {"try": "legacytry"})
    (project[0] / ".env").write_text(line + "\n")
    if exported:
        project[3]["KV_ENVIRONMENT"] = exported
    result = run_cli(project, "try", "--json")
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["environment"] == (exported or "staging")
    assert records(project) == []
