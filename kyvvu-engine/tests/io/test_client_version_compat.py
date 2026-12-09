"""The client announces itself, and degrades rather than dying when refused.

A stub platform on an ephemeral port records the headers it is sent and answers
either a policy list or the typed ``426 client_upgrade_required`` refusal, so
these tests exercise the real urllib transport rather than a patched one.
"""
from __future__ import annotations

import http.server
import json
import logging
import threading
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

import kyvvu_engine.io.runner as runner_mod
from kyvvu_engine import (
    POLICY_SCHEMA_VERSION,
    HttpExporter,
    KyvvuClientUpgradeRequired,
    KyvvuRunner,
    KyvvuSettings,
    PolicyLoadState,
    StaleCause,
    __version__,
    compat,
    register_client,
)
from kyvvu_engine.io.disk_cache import write_disk_cache
from kyvvu_engine.io.exporters.incident import HttpIncidentExporter

POLICY = {
    "id": 1,
    "name": "require-step-name",
    "enforcement_point": "step_execution",
    "rule_type": "field_not_empty",
    "params": {"field": "step_name"},
    "severity": "low",
    "enabled": True,
}

REFUSAL = {
    "detail": "kyvvu-engine 0.12.0 is older than this platform serves.",
    "code": "client_upgrade_required",
    "min_engine_version": "9.0.0",
    "min_policy_schema": 1,
    "upgrade": "pip install -U 'kyvvu' 'kyvvu-engine>=9.0.0'",
}


class _Platform:
    """A stub platform: records request headers, answers what it is told."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, Any]] = []
        self.refuse = False
        self.batch_status = 201
        self.batch_body: dict[str, Any] = {"steps_logged": 1, "hash_tail": "x"}
        platform = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self, status: int, body: Any) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:  # noqa: N802 - http.server API
                platform.requests.append(("GET", self.path, self.headers))
                if platform.refuse:
                    self._answer(426, REFUSAL)
                else:
                    self._answer(200, [POLICY])

            def do_POST(self) -> None:  # noqa: N802 - http.server API
                length = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(length)
                platform.requests.append(("POST", self.path, self.headers))
                self._answer(platform.batch_status, platform.batch_body)

            def log_message(self, *args: Any) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def platform() -> Iterator[_Platform]:
    stub = _Platform()
    yield stub
    stub.close()


@pytest.fixture(autouse=True)
def _fresh_process_state() -> Iterator[None]:
    compat._reset_client()
    runner_mod._reset_policy_signals()
    yield
    compat._reset_client()
    runner_mod._reset_policy_signals()


def _runner(platform: _Platform, **overrides: Any) -> KyvvuRunner:
    settings: dict[str, Any] = dict(
        api_url=platform.url,
        api_key="KvKey-test",
        agent_key="old-agent",
        log_location=None,
        sweep_enabled=False,
        policy_ttl_seconds=3600,
    )
    settings.update(overrides)
    return KyvvuRunner(settings=KyvvuSettings(**settings))


def _upgrade_warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        r.getMessage() for r in caplog.records
        if r.levelno == logging.WARNING and "is too old for this platform" in r.getMessage()
    ]


def test_policy_fetch_announces_engine_schema_and_client(platform: _Platform) -> None:
    register_client("kyvvu-claude", "0.7.0")
    runner = _runner(platform)
    runner.fetch_policies()

    _, _, headers = platform.requests[0]
    assert headers["X-Kyvvu-Engine-Version"] == __version__
    assert headers["X-Kyvvu-Policy-Schema"] == str(POLICY_SCHEMA_VERSION)
    assert headers["X-Kyvvu-Client"] == "kyvvu-claude/0.7.0"
    assert "X-Kyvvu-SDK-Version" not in headers


def test_sdk_version_is_announced_once_registered(platform: _Platform) -> None:
    register_client("kyvvu", "0.23.0", sdk_version="0.23.0")
    register_client("kyvvu-langchain", "0.1.0")  # an integration on the decorator integration wins the name
    runner = _runner(platform)
    runner.fetch_policies()

    _, _, headers = platform.requests[0]
    assert headers["X-Kyvvu-Client"] == "kyvvu-langchain/0.1.0"
    assert headers["X-Kyvvu-SDK-Version"] == "0.23.0"


def test_without_a_registered_client_the_engine_names_itself(platform: _Platform) -> None:
    _runner(platform).fetch_policies()
    assert platform.requests[0][2]["X-Kyvvu-Client"] == f"kyvvu-engine/{__version__}"


def test_held_set_keeps_enforcing_after_a_refusal_and_warns_once(
    platform: _Platform, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str],
) -> None:
    runner = _runner(platform)
    runner.ensure_policies()
    assert runner.policy_status().load_state is PolicyLoadState.enforcing

    platform.refuse = True
    caplog.set_level(logging.WARNING)
    # Two refused refreshes, as a long-lived agent sees on consecutive TTLs.
    for _ in range(2):
        with runner._policy_lock:
            # TTL expired. Relative to now, not 0.0: the monotonic clock
            # starts near zero on a fresh CI runner, where 0.0 is still
            # inside the TTL and nothing would be refetched.
            runner._policies_loaded_at = time.monotonic() - 10 * 24 * 3600
        runner.ensure_policies()

    status = runner.policy_status()
    assert status.load_state is PolicyLoadState.stale_cache
    assert status.stale_cause is StaleCause.client_upgrade_required
    assert status.policy_count == 1
    assert status.governed
    assert status.client_upgrade is not None
    assert status.client_upgrade["min_engine_version"] == "9.0.0"

    warnings = _upgrade_warnings(caplog)
    assert len(warnings) == 1, warnings
    assert "kyvvu-engine>=9.0.0" in warnings[0]
    assert "still enforcing the policies fetched at" in warnings[0]
    assert "pip install -U" in warnings[0]

    # The policy load reporting stderr line names the state and the cause.
    err = capsys.readouterr().err
    assert "cause=client_upgrade_required" in err
    assert "state=stale_cache" in err


def test_refresh_loop_absorbs_the_refusal(platform: _Platform) -> None:
    runner = _runner(platform)
    runner.fetch_policies()
    platform.refuse = True

    with pytest.raises(KyvvuClientUpgradeRequired):
        runner.fetch_policies()
    # The same decision the refresh loop takes.
    assert runner._keep_last_good_set(KyvvuClientUpgradeRequired("x", compat.parse_refusal(426, json.dumps(REFUSAL)))) is True
    assert runner.policy_count() == 1


def test_cold_start_with_no_cache_raises_one_upgrade_line(platform: _Platform) -> None:
    platform.refuse = True
    runner = _runner(platform)

    with pytest.raises(KyvvuClientUpgradeRequired) as excinfo:
        runner.ensure_policies()

    message = str(excinfo.value)
    assert "\n" not in message
    assert message.startswith(f"kyvvu-engine {__version__} is too old for this platform")
    assert "no policies are cached" in message
    assert message.endswith(REFUSAL["upgrade"])
    assert excinfo.value.errors == [message]
    assert excinfo.value.info.min_engine_version == "9.0.0"


def test_cold_start_with_a_disk_cache_keeps_enforcing_it(
    platform: _Platform, tmp_path: Path, caplog: pytest.LogCaptureFixture,
) -> None:
    cache = tmp_path / "policies.json"
    write_disk_cache(str(cache), [POLICY])
    platform.refuse = True
    caplog.set_level(logging.WARNING)

    runner = _runner(platform, policy_cache_path=str(cache))
    status = runner.ensure_policies()

    assert status.load_state is PolicyLoadState.stale_cache
    assert status.stale_cause is StaleCause.client_upgrade_required
    assert status.source == "disk_cache"
    assert status.policy_count == 1
    warnings = _upgrade_warnings(caplog)
    assert len(warnings) == 1
    assert "still enforcing the policies fetched at" in warnings[0]


@pytest.mark.parametrize("bundled_floor", [False, True], ids=["no-inline-set", "bundled-floor"])
def test_cold_start_with_an_empty_disk_cache_raises(
    platform: _Platform, tmp_path: Path, bundled_floor: bool,
) -> None:
    """An empty cache is not a set to keep, and neither is a floor nobody asked for.

    ``bundled_floor`` reproduces what the decorator integration does: it attaches the bundled
    baseline as ``policies`` WITHOUT marking it explicit. Before client compatibility's
    follow-up, a cold-start 426 over an empty cache fell through to that set
    and the too-old agent looked governed.
    """
    cache = tmp_path / "policies.json"
    write_disk_cache(str(cache), [])
    platform.refuse = True
    overrides: dict[str, Any] = {"policy_cache_path": str(cache)}
    if bundled_floor:
        overrides["policies"] = [POLICY]
    runner = _runner(platform, **overrides)

    with pytest.raises(KyvvuClientUpgradeRequired) as excinfo:
        runner.ensure_policies()
    assert "no policies are cached" in str(excinfo.value)
    assert runner.policy_count() == 0

    # Nothing was left behind that a second attempt could mistake for a set
    # already in memory: it is still a cold start, and still raises.
    with pytest.raises(KyvvuClientUpgradeRequired):
        runner.ensure_policies()
    assert runner.policy_status().governed is False


def test_cold_start_keeps_an_inline_set_the_caller_configured(
    platform: _Platform, caplog: pytest.LogCaptureFixture,
) -> None:
    platform.refuse = True
    caplog.set_level(logging.WARNING)
    settings = KyvvuSettings(
        api_url=platform.url, api_key="KvKey-test", agent_key="old-agent",
        log_location=None, sweep_enabled=False, policy_ttl_seconds=3600,
        policies=[POLICY],
        # Passed by name, as KyvvuRunner(policies=...) records it.
        explicit_fields=frozenset({"policies", "api_url", "api_key", "agent_key"}),
    )
    runner = KyvvuRunner(settings=settings)

    status = runner.ensure_policies()

    assert status.load_state is PolicyLoadState.stale_cache
    assert status.stale_cause is StaleCause.client_upgrade_required
    assert status.policy_count == 1
    warnings = _upgrade_warnings(caplog)
    assert len(warnings) == 1
    assert "still enforcing the 1 configured inline policies" in warnings[0]


def test_an_accepted_fetch_clears_the_refusal(platform: _Platform) -> None:
    runner = _runner(platform)
    runner.fetch_policies()
    platform.refuse = True
    with pytest.raises(KyvvuClientUpgradeRequired):
        runner.fetch_policies()
    platform.refuse = False
    runner.fetch_policies()

    status = runner.policy_status()
    assert status.load_state is PolicyLoadState.enforcing
    assert status.stale_cause is None
    assert status.client_upgrade is None


def test_batch_exporter_sends_client_headers(platform: _Platform) -> None:
    from tests._report_client import report_client
    url = f"{platform.url}/api/v1/logs/batch"
    exporter = HttpExporter(url=url, client=report_client(url, "KvKey-test"))
    assert exporter.export_task("agent-1", "task-1", [{"kind": "task.start"}]) is True
    _, _, headers = platform.requests[-1]
    assert headers["X-Kyvvu-Engine-Version"] == __version__
    assert headers["X-Kyvvu-Policy-Schema"] == str(POLICY_SCHEMA_VERSION)


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (400, {"detail": {"code": "unsupported_wire_version", "message": "batch wire version 2"}}),
        (426, REFUSAL),
    ],
)
def test_batch_refusal_logs_the_upgrade_warning_once(
    platform: _Platform, caplog: pytest.LogCaptureFixture, status: int, body: dict[str, Any],
) -> None:
    platform.batch_status = status
    platform.batch_body = body
    caplog.set_level(logging.WARNING)
    from tests._report_client import report_client
    url = f"{platform.url}/api/v1/logs/batch"
    exporter = HttpExporter(url=url, client=report_client(url, "KvKey-test"))

    assert exporter.export_task("agent-1", "task-1", [{"kind": "task.start"}]) is False
    assert exporter.export_task("agent-1", "task-2", [{"kind": "task.start"}]) is False

    warnings = _upgrade_warnings(caplog)
    assert len(warnings) == 1, warnings
    assert "refused this client's report" in warnings[0]
    assert not any("HTTP error" in r.getMessage() for r in caplog.records)


def test_incident_exporter_sends_client_headers_and_warns_on_refusal(
    platform: _Platform, caplog: pytest.LogCaptureFixture,
) -> None:
    platform.batch_status = 426
    platform.batch_body = REFUSAL
    caplog.set_level(logging.WARNING)
    from tests._report_client import report_client
    url = f"{platform.url}/api/v1/incidents"
    HttpIncidentExporter(url=url, client=report_client(url, "KvKey-test")).export_incident(
        {"policy_id": 1, "occurred_at": datetime(2026, 1, 1, tzinfo=timezone.utc).isoformat()}
    )
    _, _, headers = platform.requests[-1]
    assert headers["X-Kyvvu-Client"] == f"kyvvu-engine/{__version__}"
    assert len(_upgrade_warnings(caplog)) == 1


def test_parse_refusal_ignores_ordinary_errors() -> None:
    assert compat.parse_refusal(400, json.dumps({"detail": "bad request"})) is None
    assert compat.parse_refusal(500, json.dumps(REFUSAL)) is None
    bare = compat.parse_refusal(426, b"not json")
    assert bare is not None and bare.code == "client_upgrade_required"


_FETCHED = datetime(2026, 10, 16, 12, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    ("fetched_at", "enforcing", "source", "expected"),
    [
        (_FETCHED, 3, "api", "still enforcing the policies fetched at 2026-10-16T12:00:00+00:00"),
        (_FETCHED, 3, "disk_cache", "still enforcing the policies fetched at 2026-10-16T12:00:00+00:00"),
        (None, 20, "disk_cache", "still enforcing the 20 policies in the on-disk policy cache"),
        (None, 2, "local", "still enforcing the 2 configured inline policies, not the platform's"),
        (None, 0, "disk_cache", "no policies are cached, so nothing can be enforced"),
        (_FETCHED, 0, "api", "no policies are cached, so nothing can be enforced"),
    ],
    ids=["fetched", "disk-cache-with-time", "disk-cache", "inline", "nothing", "empty-set-held"],
)
def test_the_upgrade_line_names_one_held_state(
    fetched_at: datetime | None, enforcing: int, source: str, expected: str,
) -> None:
    """upgrade diagnostics: the cache, the inline set and nothing are three different sentences."""
    info = compat.parse_refusal(426, json.dumps(REFUSAL))
    assert info is not None
    message = compat.upgrade_message(info, fetched_at, enforcing=enforcing, source=source)
    held = message.split("; ")[1]
    assert held == expected
    # Never both halves of a contradiction in one line.
    assert not ("nothing can be enforced" in message and "still enforcing" in message)


def test_a_cache_loaded_after_a_cold_refusal_is_not_called_inline(
    platform: _Platform, capsys: pytest.CaptureFixture[str],
) -> None:
    """upgrade diagnostics, kyvvu-claude's path: refused cold, then its own cache loaded."""
    register_client("kyvvu-claude", "0.7.0")
    platform.refuse = True
    runner = _runner(platform)
    with pytest.raises(KyvvuClientUpgradeRequired):
        runner.fetch_policies()

    runner.load_policies(
        [POLICY], source=runner_mod.PolicySourceKind.disk_cache,
        stale=True, stale_cause=StaleCause.client_upgrade_required,
    )

    err = capsys.readouterr().err
    assert "still enforcing the 1 policies in the on-disk policy cache" in err
    assert "configured inline" not in err
    assert "nothing can be enforced" not in err


def test_a_recorded_refusal_tells_the_kyvvu_command_to_upgrade_with_uv() -> None:
    """``kyvvu serve`` is the kyvvu-cli uv tool, which pip would not upgrade."""
    register_client("kyvvu-cli", "1.0.0", upgrade_command="uv tool upgrade kyvvu-cli")
    assert compat.recorded_refusal().upgrade == "uv tool upgrade kyvvu-cli"


def test_a_set_recorded_as_refused_announces_the_upgrade(
    platform: _Platform, capsys: pytest.CaptureFixture[str],
) -> None:
    """upgrade diagnostics: a process that only READ the refusal still names it, not "could not be loaded"."""
    register_client("kyvvu-claude", "0.7.0", upgrade_command="uv tool upgrade kyvvu-claude")
    runner = _runner(platform)

    runner.load_policies(
        [], source=runner_mod.PolicySourceKind.disk_cache,
        stale=True, stale_cause=StaleCause.client_upgrade_required,
    )

    err = capsys.readouterr().err
    assert "state=stale_cache" in err
    assert "kyvvu-claude 0.7.0" in err and "is too old for this platform" in err
    # kyvvu-claude is installed as kyvvu-cli[claude-code] with uv tool; pip
    # would upgrade some other environment.
    assert "uv tool upgrade kyvvu-claude" in err
    assert "pip install -U kyvvu-claude" not in err
    assert "could not be loaded" not in err
    assert platform.requests == []


@pytest.mark.parametrize("command", ["uv tool upgrade example-agent", "pipx upgrade example-agent"])
def test_registered_upgrade_command_is_used(command: str) -> None:
    register_client("example-agent", "1.0", upgrade_command=command)
    assert compat.recorded_refusal().upgrade == command


def test_old_registration_does_not_inherit_another_clients_installer() -> None:
    register_client("example-agent", "1.0", upgrade_command="pipx upgrade example-agent")
    register_client("another-agent", "2.0")
    hint = compat.recorded_refusal().upgrade
    assert "another-agent" in hint
    assert "pipx" not in hint and "pip install" not in hint


def test_unregistered_upgrade_hint_does_not_assume_an_installer() -> None:
    compat._reset_client()
    hint = compat.recorded_refusal().upgrade
    assert "kyvvu-engine" in hint and "https://docs.kyvvu.com" in hint


@pytest.mark.parametrize("command", [None, "", "  "])
def test_blank_upgrade_command_uses_generic_hint(command: str | None) -> None:
    register_client("example-agent", "1.0", upgrade_command=command)
    assert compat.recorded_refusal().upgrade == (
        "Upgrade example-agent using its installer; see https://docs.kyvvu.com/"
    )
