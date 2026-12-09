"""The "Task sweep disabled" warning is for implicit choices only.

A runner with the background sweeper off keeps every abandoned task buffer for
the life of the process. That is a real risk for a long-lived agent, and a
non-risk for a one-shot process (``kyvvu try``, a kyvvu-claude hook) that
exits within seconds. Those callers pass ``sweep_enabled=False`` to
``KyvvuRunner`` by name, which the runner records in ``explicit_fields``; that
is the signal that the choice was deliberate. Every other way of arriving at
"off" (``KV_SWEEP_ENABLED``, a plain ``KyvvuSettings(...)`` as the decorator integration builds
it) still warns.
"""
from __future__ import annotations

import logging

import pytest

from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings

_LINE = "Task sweep disabled"


def _sweep_warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if r.levelno == logging.WARNING and _LINE in r.getMessage()
    ]


def test_explicit_runner_keyword_is_quiet(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="kyvvu_engine"):
        KyvvuRunner(policies=[], log_location="none", incident_location="none", sweep_enabled=False)
    assert _sweep_warnings(caplog) == []


def test_settings_object_without_provenance_still_warns(
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = KyvvuSettings(
        policies=[], log_location="none", incident_location="none", sweep_enabled=False
    )
    with caplog.at_level(logging.WARNING, logger="kyvvu_engine"):
        KyvvuRunner(settings=settings)
    assert len(_sweep_warnings(caplog)) == 1


def test_environment_variable_still_warns(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A long-lived runner configured off through ``KV_SWEEP_ENABLED`` warns."""
    monkeypatch.setenv("KV_SWEEP_ENABLED", "false")
    with caplog.at_level(logging.WARNING, logger="kyvvu_engine"):
        runner = KyvvuRunner(policies=[], log_location="none", incident_location="none")
    assert runner._settings.sweep_enabled is False
    assert len(_sweep_warnings(caplog)) == 1


def test_sweep_enabled_is_quiet(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="kyvvu_engine"):
        KyvvuRunner(policies=[], log_location="none", incident_location="none", sweep_enabled=True)
    assert _sweep_warnings(caplog) == []
