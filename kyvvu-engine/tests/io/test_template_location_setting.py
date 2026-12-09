"""Template location is resolved with the engine's other settings."""

from __future__ import annotations

import pytest

from kyvvu_engine import KyvvuSettings


def test_template_location_reads_the_environment_at_settings_construction(
    monkeypatch: pytest.MonkeyPatch, tmp_path,
) -> None:
    template = tmp_path / "custom.yaml"
    template.write_text("name: custom\nversion: '1.0'\nrules: []\n")
    monkeypatch.setenv("KV_TEMPLATE_LOCATION", str(template))

    settings = KyvvuSettings()

    assert settings.template_location == str(template)


def test_template_location_is_unset_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KV_TEMPLATE_LOCATION", raising=False)

    assert KyvvuSettings().template_location is None


def test_explicit_template_location_overrides_the_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path,
) -> None:
    configured = tmp_path / "configured.yaml"
    configured.write_text("name: configured\nversion: '1.0'\nrules: []\n")
    monkeypatch.setenv("KV_TEMPLATE_LOCATION", str(tmp_path / "environment.yaml"))

    assert KyvvuSettings(template_location=str(configured)).template_location == str(configured)
