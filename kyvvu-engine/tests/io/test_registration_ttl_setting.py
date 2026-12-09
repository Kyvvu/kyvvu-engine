"""Registration cache expiry is resolved by the engine settings."""

from __future__ import annotations

import pytest

from kyvvu_engine import KyvvuSettings


@pytest.mark.parametrize(
    ("raw_value", "seconds"),
    [("30m", 1800), ("24h", 86400), ("7d", 604800), ("3600", 3600), ("", None)],
    ids=["minutes", "hours", "days", "seconds", "no-expiry"],
)
def test_registration_ttl_environment_value_resolves_to_seconds(
    monkeypatch: pytest.MonkeyPatch, raw_value: str, seconds: int | None,
) -> None:
    monkeypatch.setenv("KV_REGISTRATION_TTL", raw_value)

    settings = KyvvuSettings()
    assert hasattr(settings, "registration_ttl"), "engine settings must expose registration_ttl"
    assert settings.registration_ttl == seconds


def test_registration_ttl_refuses_an_unrecognised_duration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KV_REGISTRATION_TTL", "5x")

    with pytest.raises(ValueError, match="TTL"):
        KyvvuSettings()
