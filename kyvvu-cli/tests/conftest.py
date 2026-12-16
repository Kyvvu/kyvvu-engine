"""Keep CLI tests independent of the developer's credentials and environment."""

import os
import sys
from pathlib import Path

import pytest

from kyvvu_cli import config

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tests_support.pytest_network import fail_on_external_network, loopback_network  # noqa: E402, F401
from tests_support.monorepo import skip_outside_monorepo  # noqa: E402


@pytest.fixture(autouse=True)
def isolate_cli_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / ".cli-home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    # config.py resolves Path.home() at import time, before fixtures run.
    monkeypatch.setattr(config, "_CONFIG_DIR", home / ".kyvvu")
    monkeypatch.setattr(config, "_CONFIG_FILE", home / ".kyvvu" / "config.toml")
    for name in tuple(os.environ):
        if name.startswith("KV_"):
            monkeypatch.delenv(name)


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    skip_outside_monorepo(items)
