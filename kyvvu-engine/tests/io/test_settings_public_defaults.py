# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Keep the public settings names and defaults stable across reference docs."""

from __future__ import annotations

import ast
import os
import re
from dataclasses import fields
from pathlib import Path
from typing import Any

import pytest

from kyvvu_engine.io import settings as settings_module
from kyvvu_engine.io.settings import KyvvuSettings

ROOT = Path(__file__).resolve().parents[3]

# This list deliberately does not derive from the class or documentation: adding,
# removing, or renaming a public setting requires an explicit review here.
SETTING_ENV_NAMES = {
    "api_url": "KV_API_URL",
    "api_key": "KV_API_KEY",
    "agent_key": "KV_AGENT_KEY",
    "declared_tools": "KV_DECLARED_TOOLS",
    "incident_location": "KV_INCIDENT_LOCATION",
    "incident_format": "KV_INCIDENT_FORMAT",
    "instance_id": "KV_INSTANCE_ID",
    "log_payloads": "KV_LOG_PAYLOADS",
    "environment": "KV_ENVIRONMENT",
    "policy_ttl_seconds": "KV_POLICY_TTL_SECONDS",
    "registration_ttl": "KV_REGISTRATION_TTL",
    "http_timeout_seconds": "KV_HTTP_TIMEOUT_SECONDS",
    "payloads_resolution_timeout_seconds": "KV_PAYLOADS_RESOLUTION_TIMEOUT_SECONDS",
    "report_raw_max_bytes": "KV_REPORT_RAW_MAX_BYTES",
    "report_queue_size": "KV_REPORT_QUEUE_SIZE",
    "report_exit_flush_seconds": "KV_REPORT_EXIT_FLUSH_SECONDS",
    "task_max_age_seconds": "KV_TASK_MAX_AGE_SECONDS",
    "sweep_interval_seconds": "KV_SWEEP_INTERVAL_SECONDS",
    "sweep_enabled": "KV_SWEEP_ENABLED",
    "sweep_flush_on_evict": "KV_SWEEP_FLUSH_ON_EVICT",
    "max_clock_skew_seconds": "KV_MAX_CLOCK_SKEW_SECONDS",
    "log_level": "KV_LOG_LEVEL",
    "fail_mode": "KV_POLICY_FAIL_MODE",
    "policy_file": "KV_POLICY_FILE",
    "policy_cache_path": "KV_POLICY_CACHE_PATH",
    "policy_cache_max_age_seconds": "KV_POLICY_CACHE_MAX_AGE_SECONDS",
    "log_location": "KV_LOG_LOCATION",
    "log_format": "KV_LOG_FORMAT",
    "template_location": "KV_TEMPLATE_LOCATION",
}
INTERNAL_FIELDS = {"policies", "explicit_fields"}
ENV_OVERRIDES: dict[str, tuple[str, Any]] = {
    "api_url": ("https://example.test", "https://example.test"),
    "api_key": ("KvKey-example", "KvKey-example"),
    "agent_key": ("example-agent", "example-agent"),
    "declared_tools": ("read,write", ["read", "write"]),
    "incident_location": ("none", "none"),
    "incident_format": ("json", "json"),
    "instance_id": ("worker-1", "worker-1"),
    "log_payloads": ("metadata_only", "metadata_only"),
    "environment": ("development", "development"),
    "policy_ttl_seconds": ("17", 17),
    "registration_ttl": ("30m", 1800),
    "http_timeout_seconds": ("17", 17),
    "payloads_resolution_timeout_seconds": ("0.25", 0.25),
    "report_raw_max_bytes": ("2048", 2048),
    "report_queue_size": ("17", 17),
    "report_exit_flush_seconds": ("2.5", 2.5),
    "task_max_age_seconds": ("17", 17),
    "sweep_interval_seconds": ("17", 17),
    "sweep_enabled": ("false", False),
    "sweep_flush_on_evict": ("false", False),
    "max_clock_skew_seconds": ("17", 17),
    "log_level": ("warning", "WARNING"),
    "fail_mode": ("open", "open"),
    "policy_file": ("policies.yaml", "policies.yaml"),
    "policy_cache_path": ("cache.json", "cache.json"),
    "policy_cache_max_age_seconds": ("17", 17),
    "log_location": ("stdout", "stdout"),
    "log_format": ("json", "json"),
    "template_location": ("template.yaml", "template.yaml"),
}


def _without_kv_environment(monkeypatch: pytest.MonkeyPatch) -> KyvvuSettings:
    for name in tuple(os.environ):
        if name.startswith("KV_"):
            monkeypatch.delenv(name)
    return KyvvuSettings()


def _default(text: str) -> Any:
    value = text.strip().strip("`")
    if value in {"—", "--", "unset", "auto-generated"} or value.startswith("unset ") or value.startswith("unset →"):
        return None
    if value.startswith("empty "):
        return ""
    if value.lower() in {"true", "false"}:
        return value.lower() == "true"
    try:
        return ast.literal_eval(value)
    except (SyntaxError, ValueError):
        return value


def _module_defaults() -> dict[str, Any]:
    doc = settings_module.__doc__
    assert doc is not None
    sections = re.finditer(r"^KV_[A-Z_]+\n.*?(?=^KV_[A-Z_]+\n|\Z)", doc, re.MULTILINE | re.DOTALL)
    defaults: dict[str, Any] = {}
    for section in sections:
        name = section.group().splitlines()[0]
        match = re.search(r"^    Default: (?:``(?P<literal>[^`]+)``|(?P<unset>unset))", section.group(), re.MULTILINE)
        assert match is not None, f"{name} has no default in settings.py"
        defaults[name] = None if match.group("unset") else ast.literal_eval(match.group("literal"))
    return defaults


def _generated_defaults() -> dict[str, Any]:
    reference = (ROOT / "docs-site/content/engine/settings.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| .*? \| `(KV_[A-Z_]+)` \| ([^|]+) \|", reference, re.MULTILINE)
    values = {name: _default(value) for name, value in rows}
    # The reference documents environment strings before conversion, including
    # an empty declared-tools string which resolves to None. Exercise the real
    # conversions instead of duplicating the settings' parsers in this test.
    with pytest.MonkeyPatch.context() as patch:
        _without_kv_environment(patch)
        for name, value in values.items():
            if value is not None:
                patch.setenv(name, str(value))
        configured = KyvvuSettings()
    return {env: None if values[env] is None else getattr(configured, field)
            for field, env in SETTING_ENV_NAMES.items() if env in values}


def _configuration_defaults() -> dict[str, Any]:
    guide = (ROOT / "docs" / "deployment" / "configuration.md").read_text(encoding="utf-8")
    sdk_section = guide.split("## Decorator integration / Engine configuration", 1)[1].split("## Platform API configuration", 1)[0]
    rows = re.findall(r"^\| `(KV_[A-Z_]+)` \| ([^|]+) \|", sdk_section, re.MULTILINE)
    return {name: _default(value) for name, value in rows}


def test_public_settings_field_names_are_frozen() -> None:
    assert {item.name for item in fields(KyvvuSettings)} == set(SETTING_ENV_NAMES) | INTERNAL_FIELDS
    assert len(set(SETTING_ENV_NAMES.values())) == len(SETTING_ENV_NAMES)
    assert ENV_OVERRIDES.keys() == SETTING_ENV_NAMES.keys()


@pytest.mark.parametrize("field_name,env_name", SETTING_ENV_NAMES.items())
def test_each_public_setting_reads_its_documented_environment_variable(monkeypatch: pytest.MonkeyPatch, field_name: str, env_name: str) -> None:
    _without_kv_environment(monkeypatch)
    raw_value, expected = ENV_OVERRIDES[field_name]
    monkeypatch.setenv(env_name, raw_value)
    assert getattr(KyvvuSettings(), field_name) == expected


def test_policy_fail_mode_reads_the_policy_prefixed_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    _without_kv_environment(monkeypatch)
    monkeypatch.setenv("KV_FAIL_MODE", "open")
    assert KyvvuSettings().fail_mode == "closed"

    monkeypatch.setenv("KV_POLICY_FAIL_MODE", "open")
    assert KyvvuSettings().fail_mode == "open"


@pytest.mark.monorepo
@pytest.mark.parametrize(
    "source,documented_defaults",
    [
        ("settings.py module docstring", _module_defaults),
        ("generated runtime configuration reference", _generated_defaults),
        ("deployment configuration reference", _configuration_defaults),
    ],
)
def test_every_public_setting_has_its_runtime_default_documented(
    monkeypatch: pytest.MonkeyPatch,
    source: str,
    documented_defaults: Any,
) -> None:
    resolved = _without_kv_environment(monkeypatch)
    documented = documented_defaults()
    for field_name, env_name in SETTING_ENV_NAMES.items():
        if source != "settings.py module docstring" and field_name in {"incident_location", "incident_format", "log_format"}:
            continue  # Compatibility settings remain tested above, but are no longer documented.
        assert env_name in documented, f"{source} omits {env_name}"
        assert documented[env_name] == getattr(resolved, field_name), (
            f"{source} gives {env_name}={documented[env_name]!r}; KyvvuSettings defaults to {getattr(resolved, field_name)!r}"
        )
