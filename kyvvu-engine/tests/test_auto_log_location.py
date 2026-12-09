# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The default trace destination follows the policy source.

``log_location`` used to default to the literal ``"stdout"``. An agent built
the obvious way -- ``api_url`` + ``api_key`` + ``agent_key`` -- therefore
registered over HTTP, fetched its policies over HTTP, and then *printed* every
step. Nothing errored. It was found against stage as five registered agents
and zero rows in ``log_entries``.

The default is now ``"auto"``, which resolves to the platform when the
platform is the policy source and to ``stdout`` otherwise. The second half is
load-bearing in its own right: keying on "an api_key exists" would have made
the credential-free offline path start shipping a local trial run's
trace to ``platform.kyvvu.com`` for every reader with ``KV_API_KEY``
exported, which is every reader who has ever used the platform.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any
from unittest.mock import patch

import pytest

from kyvvu_engine.io.exporters import build_exporter_from_settings
from kyvvu_engine.io.exporters.http import HttpExporter
from kyvvu_engine.io.exporters.stdout import StdoutExporter
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import AUTO_LOG_LOCATION, KyvvuSettings
from kyvvu_engine.schemas import ActionKind, Behavior, PolicySourceKind
from tests._lifecycle import start_task

_KV_VARS = (
    "KV_LOG_LOCATION",
    "KV_LOG_FORMAT",
    "KV_INCIDENT_LOCATION",
    "KV_API_URL",
    "KV_API_KEY",
    "KV_AGENT_KEY",
    "KV_POLICY_FILE",
    "KV_POLICY_CACHE_PATH",
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve from arguments only, never from the developer's own shell."""
    for var in _KV_VARS:
        monkeypatch.delenv(var, raising=False)


def _behavior(task_id: str = "task-1") -> Behavior:
    return Behavior(
        agent_id="agent-1",
        task_id=task_id,
        action_id="auto-log-step",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=ActionKind.step_model,
        verb=None,
        step_name="call_llm",
        properties={},
        input={"prompt": "hello"},
        output={"text": "world"},
    )


# ---------------------------------------------------------------------------
# The bug automatic trace destination selection reported: a correctly configured agent recorded nothing
# ---------------------------------------------------------------------------


def test_the_platform_gets_the_trace_when_it_is_the_policy_source() -> None:
    """``api_url`` + ``api_key`` + ``agent_key`` and nothing else -> the API."""
    settings = KyvvuSettings(
        api_url="https://platform.kyvvu.com",
        api_key="KvKey-test",
        agent_key="my-agent",
    )

    assert settings.log_location == AUTO_LOG_LOCATION
    assert settings.policy_source_kind() is PolicySourceKind.api
    assert settings.effective_log_location == "https://platform.kyvvu.com"


def test_that_configuration_builds_an_http_exporter_at_the_batch_endpoint() -> None:
    """Resolution is not enough: the sink actually built must be the HTTP one.

    ``effective_log_location`` could return a URL that the exporter factory
    then classified as something else. This asserts the sink, and the URL it
    will POST to.
    """
    settings = KyvvuSettings(
        api_url="https://platform.kyvvu.com",
        api_key="KvKey-test",
        agent_key="my-agent",
    )

    exporters = build_exporter_from_settings(settings)

    assert len(exporters) == 1
    exporter = exporters[0]
    assert isinstance(exporter, HttpExporter)
    assert exporter._url == "https://platform.kyvvu.com/api/v1/logs/batch"


def test_end_task_posts_the_batch_instead_of_printing_it(capsys: Any) -> None:
    """The whole point, end to end: ``end_task`` reaches the network.

    This is the assertion the verification tool had to make against a real
    database because no client-side check could: the decorator integration reported success
    either way. Here the POST is intercepted, so the check is that one was
    attempted at all -- and that nothing was printed instead.
    """
    runner = KyvvuRunner(
        settings=KyvvuSettings(
            api_url="https://platform.kyvvu.com",
            api_key="KvKey-test",
            agent_key="my-agent",
            log_payloads="full",
            sweep_enabled=False,
        )
    )
    runner._engine.load_policies([])
    start_task(runner, "task-1", agent_id=_behavior().agent_id)
    runner.record(_behavior())

    with patch("urllib.request.urlopen") as mock_urlopen:
        mock_urlopen.return_value.__enter__.return_value.read.return_value = b"{}"
        runner.end_task("task-1")
        # end_task only enqueues; wait for the worker inside the patch.
        assert runner.flush(timeout=5)

    assert mock_urlopen.call_count == 1
    request = mock_urlopen.call_args[0][0]
    assert request.full_url == "https://platform.kyvvu.com/api/v1/logs/batch"
    payload = json.loads(request.data.decode())
    assert payload["task_id"] == "task-1"
    assert [step["step_name"] for step in payload["steps"]] == ["task.start", "call_llm"]
    assert capsys.readouterr().out == ""


# ---------------------------------------------------------------------------
# The direction that ships data: an offline run must stay offline
# ---------------------------------------------------------------------------


def test_an_offline_manifest_run_keeps_its_trace_local(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``policy_file=`` with a key exported -> stdout, not the platform.

    The local policy support offline path is the one a reader meets first, and a reader who
    has used the platform has ``KV_API_KEY`` in their shell. If ``auto`` keyed
    on the key rather than on the resolved policy source, that trial run's
    trace would be POSTed to ``platform.kyvvu.com``.
    """
    manifest = tmp_path / "my-policies.yaml"
    manifest.write_text("policies: []\n", encoding="utf-8")
    monkeypatch.setenv("KV_API_KEY", "KvKey-exported-in-my-shell")
    monkeypatch.setenv("KV_AGENT_KEY", "some-agent")

    settings = KyvvuSettings(
        policy_file=str(manifest),
        explicit_fields=frozenset({"policy_file"}),
    )

    assert settings.api_key == "KvKey-exported-in-my-shell"
    assert settings.policy_source_kind() is PolicySourceKind.local
    assert settings.effective_log_location == "stdout"
    assert isinstance(build_exporter_from_settings(settings)[0], StdoutExporter)


def test_a_disk_cache_only_configuration_also_stays_local() -> None:
    """Not the API source -> not the API sink. No half-measures."""
    settings = KyvvuSettings(policy_cache_path="/tmp/kyvvu-policies.json")  # noqa: S108 - literal path is test input, not a temporary file created here

    assert settings.policy_source_kind() is PolicySourceKind.disk_cache
    assert settings.effective_log_location == "stdout"


# ---------------------------------------------------------------------------
# Everything a caller said explicitly still means what it said
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "location,expected",
    [
        ("stdout", "stdout"),
        ("none", None),
        ("off", None),
        ("", None),
        (None, None),
        ("/var/log/kyvvu.jsonl", "/var/log/kyvvu.jsonl"),
        ("https://collector.example.com", "https://collector.example.com"),
    ],
)
def test_an_explicit_location_is_never_overridden_by_auto(
    location: str | None, expected: str | None
) -> None:
    """``auto`` is a default, not a policy. Naming a sink still names it.

    ``log_location=None`` in particular must keep meaning "disabled":
    kyvvu-claude and ``kyvvu try`` both silence the runner's own trace sink
    deliberately, and turning that into "send it to the platform" would make
    two shipped integrations start emitting duplicate traces.
    """
    settings = KyvvuSettings(
        api_url="https://platform.kyvvu.com",
        api_key="KvKey-test",
        agent_key="my-agent",
        log_location=location,
    )

    assert settings.effective_log_location == expected


def test_the_env_var_can_ask_for_auto_by_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """``KV_LOG_LOCATION=auto`` is spellable, not just the unset default."""
    monkeypatch.setenv("KV_LOG_LOCATION", "auto")
    monkeypatch.setenv("KV_API_URL", "https://platform.kyvvu.com")
    monkeypatch.setenv("KV_API_KEY", "KvKey-test")
    monkeypatch.setenv("KV_AGENT_KEY", "my-agent")

    assert KyvvuSettings().effective_log_location == "https://platform.kyvvu.com"


def test_the_incident_sink_understands_auto_by_name() -> None:
    """``KV_INCIDENT_LOCATION=auto`` resolves; it does not become a filename.

    Every document describing this setting says it shares the trace sink's
    vocabulary, and this PR is what makes ``auto`` part of that vocabulary.
    Before the shared resolver, ``effective_incident_location`` returned the
    literal string and the exporter factory fell through to its file branch,
    so a user who wrote the documented word got incidents appended to a file
    called ``auto`` with no error at all.
    """
    from kyvvu_engine.io.exporters.incident import (
        HttpIncidentExporter,
        StdoutIncidentExporter,
        build_incident_exporter_from_settings,
    )

    platform = KyvvuSettings(
        api_url="https://platform.kyvvu.com",
        api_key="KvKey-test",
        agent_key="my-agent",
        incident_location="auto",
    )
    offline = KyvvuSettings(policy_file="my-policies.yaml", incident_location="auto")

    assert platform.effective_incident_location == "https://platform.kyvvu.com"
    assert isinstance(
        build_incident_exporter_from_settings(platform), HttpIncidentExporter
    )
    assert offline.effective_incident_location == "stdout"
    assert isinstance(
        build_incident_exporter_from_settings(offline), StdoutIncidentExporter
    )


def test_incidents_inherit_the_resolved_platform_sink() -> None:
    """Incidents follow traces, so they follow the policy source too.

    An agent whose steps reach the platform while its incidents print to a
    terminal nobody is reading is the same bug in a second place.
    """
    settings = KyvvuSettings(
        api_url="https://platform.kyvvu.com",
        api_key="KvKey-test",
        agent_key="my-agent",
    )

    assert settings.effective_incident_location == "https://platform.kyvvu.com"
