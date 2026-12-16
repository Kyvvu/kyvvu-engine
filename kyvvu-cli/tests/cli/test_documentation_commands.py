"""Offline documentation commands describe the packages actually installed."""

from __future__ import annotations

import importlib.metadata
import inspect
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from kyvvu_engine import PolicyRule, parse_manifest
from typer.testing import CliRunner

from kyvvu_cli.main import app

runner = CliRunner()


def test_docs_uses_each_installed_distribution_version(monkeypatch: pytest.MonkeyPatch) -> None:
    installed = {"kyvvu": "1.0.0", "kyvvu-engine": "1.0.1", "kyvvu-crewai": "0.2.0"}

    def version(name: str) -> str:
        if name not in installed:
            raise importlib.metadata.PackageNotFoundError(name)
        return installed[name]

    monkeypatch.setattr(importlib.metadata, "version", version)
    monkeypatch.setattr(importlib.metadata, "distributions", lambda: [
        SimpleNamespace(metadata={"Name": name}) for name in installed
    ])
    result = runner.invoke(app, ["docs"])
    assert result.exit_code == 0, result.output
    for name, release in installed.items():
        url = f"https://docs.kyvvu.com/v/{name}/{release}/"
        assert url in result.stdout and url + "llms.txt" in result.stdout
    assert "/latest/" not in result.stdout
    assert "kyvvu-langchain" not in result.stdout


def test_docs_includes_langgraph_and_acs_distributions(monkeypatch: pytest.MonkeyPatch) -> None:
    installed = {"kyvvu-langgraph": "1.0.0", "kyvvu-acs": "1.0.0"}

    def version(name: str) -> str:
        if name not in installed:
            raise importlib.metadata.PackageNotFoundError(name)
        return installed[name]

    monkeypatch.setattr(importlib.metadata, "version", version)
    monkeypatch.setattr(importlib.metadata, "distributions", lambda: [
        SimpleNamespace(metadata={"Name": name}) for name in installed
    ])
    result = runner.invoke(app, ["docs"])
    assert result.exit_code == 0, result.output
    for name, release in installed.items():
        url = f"https://docs.kyvvu.com/v/{name}/{release}/"
        assert url in result.stdout and url + "llms.txt" in result.stdout


def test_explain_rule_reports_native_metadata() -> None:
    result = runner.invoke(app, ["explain", "step_requires_gate"])
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    actual = PolicyRule.get_all_rules()["step_requires_gate"]
    for key in ("description", "params_schema", "example_params", "enforcement_points"):
        assert report[key] == actual[key]


@pytest.mark.parametrize("name", ["PolicyLoadError"])
def test_explain_public_exception_uses_its_docstring_and_catalog_anchor(name: str) -> None:
    import kyvvu_engine

    package = kyvvu_engine
    exception = getattr(package, name)
    result = runner.invoke(app, ["explain", name])
    assert result.exit_code == 0, result.output
    assert inspect.getdoc(exception) in result.stdout
    qualified = f"{package.__name__}.{name}"
    assert "reference/generated/errors/#" + qualified.replace(".", "").lower() in result.stdout


@pytest.mark.parametrize("name", ["not_a_rule", "Behavior", "os.system", "KyvvuAPIError"])
def test_explain_refuses_unknown_or_nonexception_names(name: str) -> None:
    result = runner.invoke(app, ["explain", name])
    assert result.exit_code != 0
    assert "Unknown rule or public exception" in result.output


@pytest.mark.monorepo
def test_schema_prints_the_same_editor_contract_as_the_site() -> None:
    result = runner.invoke(app, ["manifest", "schema"])
    assert result.exit_code == 0, result.output
    root = Path(__file__).resolve().parents[3]
    published = json.loads((root / "docs-site/content/reference/generated/manifest.schema.json").read_text())
    assert json.loads(result.stdout) == published


def manifest_policy(**overrides: object) -> dict[str, object]:
    return {
        "name": "Allowed kind",
        "rule_type": "field_not_empty",
        "severity": "high",
        "enforcement_point": "step_execution",
        "params": {"field": "kind"},
        **overrides,
    }


@pytest.mark.parametrize(
    "policies",
    [
        [],
        [manifest_policy()],
        [manifest_policy(rule_type="not_registered")],
        [manifest_policy(), manifest_policy()],
        [manifest_policy(params={"field": "kind", "misspelled": True})],
        [manifest_policy(rule_type="field_matches_regex", params={"field": "input.body", "pattern": "["})],
    ],
)
def test_schema_validate_uses_native_parser_and_engine_loading(
    policies: list[dict[str, object]],
    tmp_path: Path,
) -> None:
    from kyvvu_engine import PolicyEngine, PolicyLoadError

    text = yaml.safe_dump({"name": "Fixture", "policies": policies})
    parsed = parse_manifest(text)
    valid = parsed.valid
    if valid:
        try:
            PolicyEngine().load_policies(parsed.policy_dicts())
        except PolicyLoadError:
            valid = False
    path = tmp_path / "manifest.yaml"
    path.write_text(text)
    result = runner.invoke(app, ["manifest", "validate", str(path)])
    assert (result.exit_code == 0) == valid, result.output
    if not valid:
        assert result.output.strip()


def test_documentation_commands_do_not_open_sockets_or_use_credentials(tmp_path: Path) -> None:
    code = """
import sys
def deny_network(event, args):
    if event.startswith("socket."):
        raise RuntimeError("documentation command opened a socket")
sys.addaudithook(deny_network)
from typer.testing import CliRunner
from kyvvu_cli.main import app
for args in (["docs"], ["explain", "step_requires_gate"], ["explain", "PolicyLoadError"], ["manifest", "schema"]):
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
print("offline commands passed")
"""
    env = {
        "PATH": os.defpath,
        "HOME": str(tmp_path),
        "KV_API_URL": "http://127.0.0.1:1",
        "KV_API_KEY": "KvKey-offline-fixture",
        "KV_AGENT_KEY": "offline-fixture",
        "KV_LOG_LOCATION": "http://127.0.0.1:1/api/v1/logs/batch",
    }
    # Fixed interpreter and literal program; no shell or user code is executed.
    result = subprocess.run(  # noqa: S603 - fixed interpreter and literal program; no shell
        [sys.executable, "-c", code], cwd=tmp_path, env=env, capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "offline commands passed" in result.stdout
    assert "KvKey-offline-fixture" not in result.stdout + result.stderr
