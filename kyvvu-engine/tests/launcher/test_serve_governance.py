"""The serve command requires an effective policy set unless explicitly opted out."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import uvicorn
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from kyvvu_engine.io.disk_cache import write_disk_cache
from kyvvu_engine.manifests import load_manifest_policies
from kyvvu_engine.serve.launcher import app as cli

_ENFORCING_MANIFEST = """\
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


@pytest.fixture(autouse=True)
def _isolated_policy_source(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("KV_API_URL", "KV_API_KEY", "KV_AGENT_KEY", "KV_POLICY_FILE", "KV_POLICY_CACHE_PATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("KV_LOG_LOCATION", "none")
    monkeypatch.setenv("KV_INCIDENT_LOCATION", "none")
    monkeypatch.setenv("KV_API_URL", "http://127.0.0.1:9")


@pytest.fixture
def served_apps(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    captured: list[Any] = []

    def capture(app: Any, **kwargs: Any) -> None:
        captured.append(app)

    monkeypatch.setattr(uvicorn, "run", capture)
    return captured


def _empty_manifest(tmp_path: Path) -> Path:
    path = tmp_path / "empty.yaml"
    path.write_text("name: Empty set\nversion: '1.0.0'\npolicies: []\n", encoding="utf-8")
    return path


def _unreachable_api(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KV_API_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("KV_API_KEY", "KvKey-test-only")
    monkeypatch.setenv("KV_AGENT_KEY", "test-agent")


def test_empty_policy_file_refuses_to_start_and_names_none_configured(
    tmp_path: Path, served_apps: list[Any]
) -> None:
    result = CliRunner().invoke(cli, [ "--policy-file", str(_empty_manifest(tmp_path))])

    assert result.exit_code != 0
    assert "none_configured" in result.output
    assert served_apps == []


def test_unreachable_policy_api_refuses_to_start_and_names_unavailable(
    monkeypatch: pytest.MonkeyPatch, served_apps: list[Any]
) -> None:
    _unreachable_api(monkeypatch)
    result = CliRunner().invoke(cli, [])

    assert result.exit_code != 0
    assert "unavailable" in result.output
    assert served_apps == []


def test_explicitly_ungoverned_empty_policy_file_starts_and_reports_its_state(
    tmp_path: Path, served_apps: list[Any]
) -> None:
    result = CliRunner().invoke(
        cli, [ "--policy-file", str(_empty_manifest(tmp_path)), "--allow-ungoverned"]
    )

    assert result.exit_code == 0, result.output
    assert len(served_apps) == 1
    response = TestClient(served_apps[0]).get("/health")
    assert response.status_code == 200
    assert response.json()["governed"] is False
    assert response.json()["load_state"] == "none_configured"


def test_explicitly_ungoverned_unreachable_policy_api_starts_and_reports_its_state(
    monkeypatch: pytest.MonkeyPatch, served_apps: list[Any]
) -> None:
    _unreachable_api(monkeypatch)
    result = CliRunner().invoke(cli, [ "--allow-ungoverned"])

    assert result.exit_code == 0, result.output
    assert len(served_apps) == 1
    response = TestClient(served_apps[0]).get("/health")
    assert response.status_code == 200
    assert response.json()["governed"] is False
    assert response.json()["load_state"] == "unavailable"


def test_enforcing_policy_file_starts_and_reports_governed(
    tmp_path: Path, served_apps: list[Any]
) -> None:
    manifest = tmp_path / "enforcing.yaml"
    manifest.write_text(_ENFORCING_MANIFEST, encoding="utf-8")

    result = CliRunner().invoke(cli, [ "--policy-file", str(manifest)])

    assert result.exit_code == 0, result.output
    assert len(served_apps) == 1
    response = TestClient(served_apps[0]).get("/health")
    assert response.status_code == 200
    assert response.json()["governed"] is True
    assert response.json()["load_state"] == "enforcing"
    assert response.json()["policy_count"] == 1


def test_cached_policy_keeps_unreachable_api_server_governed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, served_apps: list[Any]
) -> None:
    manifest = tmp_path / "previously-validated.yaml"
    manifest.write_text(_ENFORCING_MANIFEST, encoding="utf-8")
    cache = tmp_path / "policies.json"
    write_disk_cache(str(cache), load_manifest_policies(manifest))
    _unreachable_api(monkeypatch)
    monkeypatch.setenv("KV_POLICY_CACHE_PATH", str(cache))

    result = CliRunner().invoke(cli, [])

    assert result.exit_code == 0, result.output
    assert len(served_apps) == 1
    response = TestClient(served_apps[0]).get("/health")
    assert response.status_code == 200
    assert response.json()["governed"] is True
    assert response.json()["load_state"] == "stale_cache"
    assert response.json()["policy_count"] == 1
