"""Choice settings refuse a misspelled value instead of failing open."""

from __future__ import annotations

import pytest

from kyvvu_engine import KyvvuConfigError, KyvvuSettings


@pytest.mark.parametrize(("env_name", "value"), [
    ("KV_POLICY_FAIL_MODE", "close"),
    ("KV_POLICY_FAIL_MODE", "true"),
    ("KV_LOG_PAYLOADS", "metadata-only"),
    ("KV_LOG_PAYLOADS", "none"),
])
def test_a_misspelled_choice_setting_is_refused(
    monkeypatch: pytest.MonkeyPatch, env_name: str, value: str,
) -> None:
    monkeypatch.setenv(env_name, value)
    with pytest.raises(KyvvuConfigError, match=env_name):
        KyvvuSettings()


@pytest.mark.parametrize(("env_name", "value", "field", "expected"), [
    ("KV_POLICY_FAIL_MODE", "open", "fail_mode", "open"),
    ("KV_POLICY_FAIL_MODE", "CLOSED", "fail_mode", "closed"),
    ("KV_LOG_PAYLOADS", "full", "log_payloads", "full"),
    ("KV_LOG_PAYLOADS", "metadata_only", "log_payloads", "metadata_only"),
])
def test_documented_choice_values_are_accepted(
    monkeypatch: pytest.MonkeyPatch, env_name: str, value: str, field: str, expected: str,
) -> None:
    monkeypatch.setenv(env_name, value)
    assert getattr(KyvvuSettings(), field) == expected


def test_a_misspelled_keyword_argument_is_refused_too() -> None:
    with pytest.raises(KyvvuConfigError, match="fail_mode"):
        KyvvuSettings(fail_mode="close")
