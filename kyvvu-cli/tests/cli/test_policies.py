"""Tests for kyvvu policy list command."""
from __future__ import annotations

from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from kyvvu_cli.main import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def _tmp_config_with_pat(tmp_path, monkeypatch):
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_DIR", tmp_path / ".kyvvu")
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_FILE", tmp_path / ".kyvvu" / "config.toml")
    from kyvvu_cli.config import save_cli_auth
    save_cli_auth(api_key="KvKey-cli-tok", api_url="http://test")


class TestListPolicies:

    def test_happy_path(self):
        policies = [
            {"id": 1, "name": "require-owner", "enforcement_point": "agent_registration",
             "rule_type": "require_field", "severity": "high", "enabled": True},
            {"id": 2, "name": "block-pii", "enforcement_point": "step_execution",
             "rule_type": "regex_match", "severity": "critical", "enabled": True},
        ]
        with patch("kyvvu_cli.policies.api_get", return_value=policies):
            result = runner.invoke(app, ["policy", "list"])

        assert result.exit_code == 0, result.output
        assert "require-owner" in result.output
        assert "block-pii" in result.output
        assert "critical" in result.output

    def test_empty_result(self):
        with patch("kyvvu_cli.policies.api_get", return_value=[]):
            result = runner.invoke(app, ["policy", "list"])

        assert result.exit_code == 0
        assert "No policies found" in result.output

    def test_no_stored_pat_exits(self, tmp_path, monkeypatch):
        from kyvvu_cli.config import clear_cli_auth
        clear_cli_auth()

        result = runner.invoke(app, ["policy", "list"])
        assert result.exit_code == 5
        assert "kyvvu login" in result.output
