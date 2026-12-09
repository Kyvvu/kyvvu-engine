"""Tests for CLI config module: TOML round-trip, file perms, [cli] section, other sections preserved."""
from __future__ import annotations

import os

import pytest

from kyvvu_cli.config import (
    clear_cli_auth,
    get_api_url,
    get_cli_auth,
    load_config,
    save_cli_auth,
    save_config,
)


@pytest.fixture(autouse=True)
def _tmp_config(tmp_path, monkeypatch):
    """Redirect config to a temp directory."""
    config_dir = tmp_path / ".kyvvu"
    config_file = config_dir / "config.toml"
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_DIR", config_dir)
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_FILE", config_file)
    yield config_file


class TestRoundTrip:

    def test_save_and_load(self, _tmp_config):
        save_config({"cli": {"api_key": "KvKey-cli"}, "default": {"api_key": "KvKey-x"}})
        cfg = load_config()
        assert cfg["cli"]["api_key"] == "KvKey-cli"
        assert cfg["default"]["api_key"] == "KvKey-x"

    def test_empty_if_missing(self, _tmp_config):
        assert load_config() == {}


class TestFilePermissions:

    def test_config_file_mode_0600(self, _tmp_config):
        save_config({"test": True})
        mode = oct(os.stat(_tmp_config).st_mode)[-3:]
        assert mode == "600"


class TestCliAuthHelpers:

    def test_save_and_get_cli_auth(self, _tmp_config):
        save_cli_auth(api_key="KvKey-cli-tok", api_url="http://test")
        cli_auth = get_cli_auth()
        assert cli_auth["api_key"] == "KvKey-cli-tok"
        assert cli_auth["api_url"] == "http://test"

    def test_get_cli_auth_empty_if_missing(self, _tmp_config):
        assert get_cli_auth() == {}

    def test_clear_cli_auth_preserves_default(self, _tmp_config):
        save_config({"cli": {"api_key": "KvKey-cli-tok"}, "default": {"api_key": "k"}})
        clear_cli_auth()
        assert get_cli_auth() == {}
        assert load_config().get("default", {})["api_key"] == "k"

    def test_save_cli_auth_preserves_default(self, _tmp_config):
        save_config({"default": {"api_key": "KvKey-default"}})
        save_cli_auth(api_key="KvKey-cli-tok", api_url="http://test")
        assert load_config().get("default", {})["api_key"] == "KvKey-default"
        assert get_cli_auth()["api_key"] == "KvKey-cli-tok"


class TestApiUrlResolution:

    def test_env_var_takes_priority(self, _tmp_config, monkeypatch):
        monkeypatch.setenv("KV_API_URL", "http://env-url")
        save_cli_auth(api_key="k", api_url="http://cli-url")
        assert get_api_url() == "http://env-url"

    def test_cli_section_used_when_no_env(self, _tmp_config, monkeypatch):
        monkeypatch.delenv("KV_API_URL", raising=False)
        save_cli_auth(api_key="k", api_url="http://cli-url")
        assert get_api_url() == "http://cli-url"

    def test_default_fallback(self, _tmp_config, monkeypatch):
        monkeypatch.delenv("KV_API_URL", raising=False)
        assert get_api_url() == "https://platform.kyvvu.com"
