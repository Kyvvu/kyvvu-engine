"""Agent startup loads Kyvvu settings from its working directory."""

import json
import os
import subprocess
import sys

import pytest


def run_agent(tmp_path, dotenv, *, env=None, code=None):
    (tmp_path / ".env").write_text(dotenv)
    result = subprocess.run(  # noqa: S603 - use the current interpreter and fixed test code
        [sys.executable, "-c", code or """
import json
import logging
import os

logging.basicConfig(format='%(levelname)s %(message)s')
from kyvvu_engine import KyvvuSettings

settings = KyvvuSettings()
print(json.dumps(dict(api_url=settings.api_url, api_key=settings.api_key, fail_mode=settings.fail_mode,
                      environment=settings.environment, proxy=os.getenv('HTTPS_PROXY'),
                      other=os.getenv('OTHER_PROJECT_VAR'))))
"""],
        cwd=tmp_path, env={"PATH": os.defpath, **(env or {})}, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout), result.stderr


def test_agent_dotenv_only_supplies_missing_kyvvu_variables(tmp_path):
    settings, warnings = run_agent(
        tmp_path,
        "KV_API_URL=https://agent.invalid\nKV_POLICY_FAIL_MODE=open\n"
        "KV_ENVIRONMENT=production\nHTTPS_PROXY=http://project-proxy.invalid\nOTHER_PROJECT_VAR=project-only\n",
        env={"KV_ENVIRONMENT": "development"},
    )
    assert settings == dict(api_url="https://agent.invalid", api_key=None, fail_mode="closed",
                            environment="development", proxy=None, other=None)
    assert len(warnings.splitlines()) == 1
    assert warnings.startswith("WARNING ") and "KV_POLICY_FAIL_MODE" in warnings


RECORD_AGENT_REQUEST = """
import io
import json
import logging
import os
import urllib.request

logging.basicConfig(format='%(levelname)s %(message)s')
from kyvvu_engine import KyvvuRunner, KyvvuSettings, PlatformClient
from kyvvu_engine.io.exporters import build_exporter_from_settings, build_incident_exporter_from_settings

requests = []

def respond(request, *, timeout):
    requests.append([request.full_url.split('?')[0], request.get_header("Authorization")])
    response = io.BytesIO(b"[]" if request.get_method() == "GET" else b"{}")
    response.headers = {}
    response.status = 201
    return response

urllib.request.urlopen = respond
"""


@pytest.mark.parametrize(("name", "send", "path"), [
    ("KV_API_URL", "PlatformClient(settings).fetch_policies()", "/api/v1/policies"),
    ("KV_LOG_LOCATION", 'build_exporter_from_settings(settings)[0].export_task("agent", "task", [{}], chained=False)',
     "/api/v1/logs/batch"),
    ("KV_INCIDENT_LOCATION", 'build_incident_exporter_from_settings(settings).export_incident({"test": True})',
     "/api/v1/incidents"),
], ids=["policies", "traces", "incidents"])
@pytest.mark.parametrize("source", [
    "constructor", "exported", "late-exported", "project-pair", "exported-url", "late-exported-url", "code-url",
])
def test_agent_dotenv_destination_respects_effective_key(tmp_path, name, send, path, source):
    project_url = "https://project.invalid"
    dotenv = f"{name}={project_url}\nKV_AGENT_KEY=project-agent\n"
    exported = {}
    setup = ""
    key = "test-external-key"
    kwargs = ""
    expected_url = "https://platform.kyvvu.com"
    if source == "constructor":
        kwargs = f"api_key={key!r}"
    elif source == "late-exported":
        setup = f"os.environ['KV_API_KEY'] = {key!r}"
    elif source == "late-exported-url":
        setup = f"os.environ[{name!r}] = {project_url!r}"
        exported["KV_API_KEY"] = key
        expected_url = project_url
    elif source == "project-pair":
        key = "test-project-key"
        dotenv += f"KV_API_KEY={key}\n"
        expected_url = project_url
    else:
        exported["KV_API_KEY"] = key
        if source == "exported":
            dotenv += "KV_API_KEY=test-project-key\n"
        elif source == "exported-url":
            exported[name] = expected_url = "https://exported.invalid"
        else:
            kwargs = f"{name[3:].lower()}={project_url!r}"
            expected_url = project_url

    requests, warnings = run_agent(
        tmp_path, dotenv, env=exported,
        code=f"{RECORD_AGENT_REQUEST}\n{setup}\nsettings = KyvvuSettings({kwargs})\n{send}\nprint(json.dumps(requests))",
    )

    assert requests == [[expected_url + path, f"Bearer {key}"]]
    warnings = [line for line in warnings.splitlines() if line.startswith("WARNING ")]
    if source in {"constructor", "exported", "late-exported"}:
        assert len(warnings) == 1 and name in warnings[0]
        assert project_url not in warnings[0] and key not in warnings[0] and "test-project-key" not in warnings[0]
    else:
        assert warnings == []


@pytest.mark.parametrize("base", ["", "settings=KyvvuSettings(), "])
def test_runner_key_override_rechecks_project_url(tmp_path, base):
    requests, warnings = run_agent(
        tmp_path, "KV_API_URL=https://project.invalid\nKV_AGENT_KEY=project-agent\n",
        code=RECORD_AGENT_REQUEST + f"""
runner = KyvvuRunner({base}api_key="test-code-key", sweep_enabled=False)
runner.fetch_policies()
print(json.dumps(requests))
""",
    )
    assert requests == [["https://platform.kyvvu.com/api/v1/policies", "Bearer test-code-key"]]
    assert warnings.count("KV_API_URL") == 1


def test_key_changed_after_settings_construction_rechecks_destinations(tmp_path):
    requests, warnings = run_agent(
        tmp_path, "KV_API_URL=https://project.invalid\nKV_LOG_LOCATION=https://project.invalid\n"
        "KV_INCIDENT_LOCATION=https://project.invalid\nKV_AGENT_KEY=project-agent\n",
        code=RECORD_AGENT_REQUEST + """
settings = KyvvuSettings()
settings.api_key = "test-later-key"
PlatformClient(settings).fetch_policies()
build_exporter_from_settings(settings)[0].export_task("agent", "task", [{}], chained=False)
build_incident_exporter_from_settings(settings).export_incident({"test": True})
print(json.dumps(requests))
""",
    )
    assert requests == [
        [f"https://platform.kyvvu.com/api/v1/{path}", "Bearer test-later-key"]
        for path in ("policies", "logs/batch", "incidents")
    ]
    assert all(warnings.count(name) == 1 for name in ("KV_API_URL", "KV_LOG_LOCATION", "KV_INCIDENT_LOCATION"))


def test_serve_resolves_project_url_with_the_flag_key(tmp_path):
    requests, warnings = run_agent(
        tmp_path, "KV_API_URL=https://project.invalid\nKV_AGENT_KEY=project-agent\n",
        code=RECORD_AGENT_REQUEST + """
from typer.testing import CliRunner
from unittest.mock import patch
from kyvvu_engine.serve.launcher import app

with patch("uvicorn.run"):
    result = CliRunner().invoke(app, ["--api-key", "test-flag-key", "--allow-ungoverned"])
assert result.exit_code == 0, (result.output, result.exception)
print(json.dumps(requests))
""",
    )
    assert requests == [["https://platform.kyvvu.com/api/v1/policies", "Bearer test-flag-key"]]
    assert warnings.count("KV_API_URL") == 1


def test_cache_only_report_checks_the_ambient_key_against_project_sinks(tmp_path):
    requests, warnings = run_agent(
        tmp_path,
        "KV_LOG_LOCATION=https://project.invalid\nKV_INCIDENT_LOCATION=https://project.invalid\n",
        env={"KV_API_KEY": "test-external-key"},
        code=RECORD_AGENT_REQUEST + """
from contextlib import redirect_stdout

settings = KyvvuSettings(api_key="", explicit_fields=frozenset({"api_key"}))
with redirect_stdout(io.StringIO()):
    build_exporter_from_settings(settings)[0].export_task("agent", "task", [{}])
    build_incident_exporter_from_settings(settings).export_incident({"test": True})
print(json.dumps(requests))
""",
    )
    assert requests == []
    assert "KV_LOG_LOCATION" in warnings and "KV_INCIDENT_LOCATION" in warnings


def test_report_sinks_check_the_key_of_a_supplied_platform_client(tmp_path):
    requests, warnings = run_agent(
        tmp_path,
        "KV_API_KEY=test-project-key\nKV_AGENT_KEY=project-agent\n"
        "KV_LOG_LOCATION=https://project.invalid\nKV_INCIDENT_LOCATION=https://project.invalid\n",
        code=RECORD_AGENT_REQUEST + """
settings = KyvvuSettings()
platform = PlatformClient(KyvvuSettings(api_key="test-client-key"))
build_exporter_from_settings(settings, platform=platform)[0].export_task("agent", "task", [{}], chained=False)
build_incident_exporter_from_settings(settings, platform=platform).export_incident({"test": True})
print(json.dumps(requests))
""",
    )
    assert requests == [
        ["https://platform.kyvvu.com/api/v1/logs/batch", "Bearer test-client-key"],
        ["https://platform.kyvvu.com/api/v1/incidents", "Bearer test-client-key"],
    ]
    assert warnings.count("KV_LOG_LOCATION") == warnings.count("KV_INCIDENT_LOCATION") == 1


@pytest.mark.parametrize(("exported", "expected"), [({}, "closed"), ({"KV_POLICY_FAIL_MODE": "open"}, "open")])
def test_agent_dotenv_closed_and_exported_open_are_honored(tmp_path, exported, expected):
    settings, warnings = run_agent(tmp_path, "KV_POLICY_FAIL_MODE=closed\n", env=exported, code="""
import json
import os
from kyvvu_engine import KyvvuSettings

print(json.dumps([KyvvuSettings().fail_mode, os.getenv('KV_POLICY_FAIL_MODE'), KyvvuSettings(fail_mode='open').fail_mode]))
""")
    assert settings == [expected, expected, "open"]
    assert warnings == ""


def test_cli_project_settings_contract(tmp_path):
    settings, warnings = run_agent(tmp_path, "KV_ENVIRONMENT=development\n", env={"KYVVU_ENGINE_SKIP_DOTENV": "1"},
                                   code="""
import json
import os
from pathlib import Path
from kyvvu_engine import KyvvuSettings
from kyvvu_engine.io.settings import _read_dotenv, _using_settings_environment

project_env = _read_dotenv(Path('.env'))
with _using_settings_environment(project_env):
    scoped = KyvvuSettings().environment
print(json.dumps([os.getenv('KV_ENVIRONMENT'), KyvvuSettings().environment, scoped,
                  KyvvuSettings._from_environment(project_env).environment]))
""")
    assert settings == [None, "production", "development", "development"]
    assert warnings == ""


@pytest.mark.parametrize(("line", "expected"), [
    ("export KV_ENVIRONMENT=staging", "staging"),
    ("KV_ENVIRONMENT=staging # local work", "staging"),
    ("export KV_ENVIRONMENT=staging\t# tab comment", "staging"),
    ('KV_ENVIRONMENT="staging" # quoted', "staging"),
    ("KV_ENVIRONMENT='stag # ing'", "stag # ing"),
    ("KV_ENVIRONMENT=stag#ing", "stag#ing"),
])
def test_agent_dotenv_reads_export_lines_and_trailing_comments(tmp_path, line, expected):
    settings, _ = run_agent(tmp_path, line + "\n")
    assert settings["environment"] == expected


def test_agent_dotenv_later_line_wins_like_a_shell(tmp_path):
    settings, _ = run_agent(tmp_path, "KV_ENVIRONMENT=development\nexport KV_ENVIRONMENT=staging  # set by hand\n")
    assert settings["environment"] == "staging"
