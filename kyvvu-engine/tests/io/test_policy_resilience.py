# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Unit tests for engine policy fetch resilience features.

Tests cover:
- PolicyStatus enrichment (loaded, stale, source fields)
- Fail-mode open/closed behavior
- Disk cache write-on-success and read-on-failure
- Disk cache staleness warning and corrupt file handling
- Atomic disk cache writes
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from kyvvu_engine.io.disk_cache import read_disk_cache, write_disk_cache
from kyvvu_engine.io.exceptions import KyvvuBlockedError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import (
    Action,
    ActionKind,
    Behavior,
    EvalContext,
)
from tests._lifecycle import start_task

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _settings(**overrides: Any) -> KyvvuSettings:
    defaults: dict[str, Any] = dict(
        api_url="http://localhost:8000",
        api_key="KvKey-test",
        agent_key="test-agent",
        log_location=None,
        sweep_enabled=False,
    )
    defaults.update(overrides)
    return KyvvuSettings(**defaults)


def _behavior(task_id: str = "task-1", **kwargs: Any) -> Behavior:
    defaults: dict[str, Any] = dict(
        agent_id="agent-1",
        task_id=task_id,
        # A live preflight: KyvvuRunner.evaluate() bounds clock skew.
        timestamp=datetime.now(timezone.utc),
        kind=ActionKind.step_model,
        verb=None,
        step_name="call_llm",
        properties={},
        input={"prompt": "hello"},
    )
    defaults.update(kwargs)
    return Behavior(**defaults)



def _open(runner: Any, behavior: Behavior) -> Behavior:
    """Open *behavior*'s task on *runner* (record its task.start) if not yet open.

    A runner refuses any write into a task whose ``task.start`` it has not
    recorded; these tests are about policy loading, so each opens its task the
    way a real caller does before evaluating in it.
    """
    if behavior.kind is ActionKind.task_start:
        return behavior  # evaluating a task.start is how a task is opened
    if not runner.is_task_open(behavior.task_id) and not runner.is_task_closed(behavior.task_id):
        start_task(runner, behavior.task_id, agent_id=behavior.agent_id)
    return behavior

def _context() -> EvalContext:
    return EvalContext(agent_id="agent-1", task_id="task-1", environment="development")


def _sample_policies() -> list[dict[str, Any]]:
    return [
        {
            "id": 1,
            "name": "test-policy",
            "enforcement_point": "step_execution",
            "rule_type": "field_not_empty",
            "params": {"field": "step_name"},
            "severity": "low",
            "enabled": True,
        }
    ]


def _make_http_response(body: bytes, headers: dict[str, str] | None = None) -> MagicMock:
    """Create a mock HTTP response with headers."""
    mock = MagicMock()
    mock.read.return_value = body
    mock.headers = headers or {}
    mock.__enter__ = lambda s: s
    mock.__exit__ = MagicMock(return_value=False)
    return mock


# ---------------------------------------------------------------------------
# 1. PolicyStatus enrichment
# ---------------------------------------------------------------------------


class TestPolicyStatusEnriched:
    def test_policy_status_after_successful_fetch(self) -> None:
        """loaded=True, stale=False, source='api' after successful fetch."""
        runner = KyvvuRunner(settings=_settings())
        policies = _sample_policies()
        body = json.dumps(policies).encode()
        mock_resp = _make_http_response(body)

        with patch("urllib.request.urlopen", return_value=mock_resp):
            runner.fetch_policies()

        status = runner.policy_status()
        assert status.loaded is True
        assert status.stale is False
        assert status.source == "api"
        assert status.last_success is not None
        assert status.last_attempt is not None
        assert status.last_fetch_succeeded is True
        assert status.policy_count == 1

    def test_policy_status_after_failed_fetch(self) -> None:
        """loaded=False, source='none' when fetch fails on cold start."""
        runner = KyvvuRunner(settings=_settings())

        with patch("urllib.request.urlopen", side_effect=Exception("down")):
            runner.fetch_policies()

        status = runner.policy_status()
        assert status.loaded is False
        assert status.source == "none"
        assert status.last_fetch_succeeded is False
        assert status.last_attempt is not None

    def test_policy_status_stale_after_ttl_expired_failed_refetch(self) -> None:
        """stale=True when cache is beyond TTL and last fetch failed."""
        runner = KyvvuRunner(settings=_settings(policy_ttl_seconds=1))
        # Simulate: loaded once, then TTL expired and refetch failed
        with runner._policy_lock:
            runner._policies_loaded_at = time.monotonic() - 10  # well past TTL
            runner._last_fetch_succeeded = False

        status = runner.policy_status()
        assert status.stale is True


# ---------------------------------------------------------------------------
# 2. Fail-mode
# ---------------------------------------------------------------------------


class TestFailMode:
    def test_fail_mode_open_allows_when_no_policies(self) -> None:
        """fail_mode='open': evaluate() returns allow when no policies loaded."""
        runner = KyvvuRunner(settings=_settings(fail_mode="open"))
        # Pre-load empty policies to avoid actual fetch
        runner._engine.load_policies([])
        with runner._policy_lock:
            runner._policies_loaded_at = time.monotonic()
            runner._last_fetch_succeeded = True

        result = runner.evaluate(_open(runner, _behavior()), _context())
        assert result.action == Action.allow

    def test_fail_mode_closed_blocks_when_no_policies(self) -> None:
        """fail_mode='closed': evaluate() raises KyvvuBlockedError with zero policies."""
        runner = KyvvuRunner(settings=_settings(fail_mode="closed"))
        # Simulate: TTL set but zero policies loaded
        with runner._policy_lock:
            runner._policies_loaded_at = time.monotonic()
            runner._last_fetch_succeeded = False

        with pytest.raises(KyvvuBlockedError) as exc_info:
            runner.evaluate(_open(runner, _behavior()), _context())

        assert "no_policies_available" in str(exc_info.value)

    def test_fail_mode_closed_allows_when_policies_loaded(self) -> None:
        """fail_mode='closed': normal evaluation when policies are loaded."""
        runner = KyvvuRunner(settings=_settings(fail_mode="closed"))
        runner._engine.load_policies(_sample_policies())
        with runner._policy_lock:
            runner._policies_loaded_at = time.monotonic()
            runner._last_fetch_succeeded = True
            runner._policy_source = "api"

        # Should not raise — policies are loaded
        result = runner.evaluate(_open(runner, _behavior()), _context())
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# 3. Disk cache
# ---------------------------------------------------------------------------


class TestDiskCache:
    def test_disk_cache_write_on_success(self, tmp_path: Any) -> None:
        """Disk cache file created after successful fetch."""
        cache_path = str(tmp_path / "policies.json")
        runner = KyvvuRunner(settings=_settings(policy_cache_path=cache_path))
        body = json.dumps(_sample_policies()).encode()
        mock_resp = _make_http_response(body)

        with patch("urllib.request.urlopen", return_value=mock_resp):
            runner.fetch_policies()

        assert os.path.exists(cache_path)
        with open(cache_path) as f:
            data = json.load(f)
        assert data["policy_count"] == 1
        assert len(data["policies"]) == 1

    def test_disk_cache_read_on_cold_start_failure(self, tmp_path: Any) -> None:
        """Policies loaded from disk when API is down on cold start."""
        cache_path = str(tmp_path / "policies.json")
        write_disk_cache(cache_path, _sample_policies())

        runner = KyvvuRunner(settings=_settings(policy_cache_path=cache_path))
        # Simulate API failure on cold start
        with patch("urllib.request.urlopen", side_effect=Exception("down")):
            runner._ensure_policies()

        assert runner._engine.policy_count() == 1
        assert runner._policy_source == "disk_cache"

    def test_disk_cache_not_used_when_api_succeeds(self, tmp_path: Any) -> None:
        """Fresh fetch from API takes precedence over disk cache."""
        cache_path = str(tmp_path / "policies.json")
        # Write old cache with 2 policies
        old_policies = _sample_policies() + [
            {"id": 2, "name": "old", "enforcement_point": "step_execution",
             "rule_type": "field_not_empty", "params": {"field": "step_name"},
             "severity": "low", "enabled": True}
        ]
        write_disk_cache(cache_path, old_policies)

        runner = KyvvuRunner(settings=_settings(policy_cache_path=cache_path))
        body = json.dumps(_sample_policies()).encode()  # 1 policy from API
        mock_resp = _make_http_response(body)

        with patch("urllib.request.urlopen", return_value=mock_resp):
            runner._ensure_policies()

        assert runner._engine.policy_count() == 1  # from API, not disk
        assert runner._policy_source == "api"

    def test_disk_cache_stale_warning(self, tmp_path: Any, caplog: Any) -> None:
        """Old disk cache logs warning but still loads."""
        cache_path = str(tmp_path / "policies.json")
        # Write a cache with a very old timestamp
        payload = {
            "written_at": time.time() - 200_000,  # way past 86400 default
            "policy_count": 1,
            "policies": _sample_policies(),
        }
        with open(cache_path, "w") as f:
            json.dump(payload, f)

        runner = KyvvuRunner(
            settings=_settings(policy_cache_path=cache_path, policy_cache_max_age_seconds=86400)
        )
        with patch("urllib.request.urlopen", side_effect=Exception("down")):
            runner._ensure_policies()

        assert runner._engine.policy_count() == 1
        assert any("stale" in r.message.lower() for r in caplog.records)

    def test_disk_cache_corrupt_file_handled(self, tmp_path: Any) -> None:
        """Malformed JSON in cache file is handled gracefully."""
        cache_path = str(tmp_path / "policies.json")
        with open(cache_path, "w") as f:
            f.write("{corrupt data!")

        policies, written_at = read_disk_cache(cache_path)
        assert policies is None
        assert written_at is None

    def test_disk_cache_atomic_write(self, tmp_path: Any) -> None:
        """Partial write does not corrupt an existing cache."""
        cache_path = str(tmp_path / "policies.json")
        # Write initial valid cache
        write_disk_cache(cache_path, _sample_policies())

        # Simulate a write failure (permission error on rename)
        with patch("os.replace", side_effect=OSError("permission denied")):
            write_disk_cache(cache_path, [{"id": 99, "name": "bad"}])

        # Original cache should still be intact
        policies, _ = read_disk_cache(cache_path)
        assert policies is not None
        assert policies[0]["id"] == 1

    def test_disk_cache_no_write_when_disabled(self) -> None:
        """No disk I/O when policy_cache_path is empty."""
        runner = KyvvuRunner(settings=_settings(policy_cache_path=""))
        body = json.dumps(_sample_policies()).encode()
        mock_resp = _make_http_response(body)

        with (
            patch("urllib.request.urlopen", return_value=mock_resp),
            patch("kyvvu_engine.io.platform.write_policy_cache") as mock_write,
        ):
            runner.fetch_policies()

        mock_write.assert_not_called()


# ---------------------------------------------------------------------------
# 4. Policy fetch response
# ---------------------------------------------------------------------------


class TestPolicyFetchResponse:
    def test_fetch_accepts_response_without_signature_header(self) -> None:
        body = json.dumps(_sample_policies()).encode()
        mock_resp = _make_http_response(body, {})

        runner = KyvvuRunner(settings=_settings())
        with patch("urllib.request.urlopen", return_value=mock_resp):
            runner.fetch_policies()

        assert runner._engine.policy_count() == 1
        assert runner._last_fetch_succeeded is True


# ---------------------------------------------------------------------------
# 5. Integration scenarios
# ---------------------------------------------------------------------------


class TestPolicyResilienceIntegration:
    def test_cold_start_api_down_disk_cache_available(self, tmp_path: Any) -> None:
        """Cold start + API down + disk cache: loads from disk, logs warning."""
        cache_path = str(tmp_path / "policies.json")
        write_disk_cache(cache_path, _sample_policies())

        runner = KyvvuRunner(settings=_settings(policy_cache_path=cache_path))
        with patch("urllib.request.urlopen", side_effect=Exception("down")):
            runner._ensure_policies()

        status = runner.policy_status()
        assert status.source == "disk_cache"
        assert status.policy_count == 1

    def test_cold_start_api_down_no_disk_cache_fail_open(self) -> None:
        """Cold start + API down + no disk cache + fail_mode=open: allows all."""
        runner = KyvvuRunner(settings=_settings(fail_mode="open"))
        with patch("urllib.request.urlopen", side_effect=Exception("down")):
            runner._ensure_policies()

        result = runner.evaluate(_open(runner, _behavior()), _context())
        assert result.action == Action.allow

    def test_cold_start_api_down_no_disk_cache_fail_closed(self) -> None:
        """Cold start + API down + no disk cache + fail_mode=closed: blocks all."""
        runner = KyvvuRunner(settings=_settings(fail_mode="closed"))
        with patch("urllib.request.urlopen", side_effect=Exception("down")):
            runner._ensure_policies()

        with pytest.raises(KyvvuBlockedError):
            runner.evaluate(_open(runner, _behavior()), _context())

    def test_api_recovery_after_stale_period(self, tmp_path: Any) -> None:
        """Once API comes back, fresh policies replace disk cache."""
        cache_path = str(tmp_path / "policies.json")
        # Start with disk cache
        old_policies = _sample_policies()
        write_disk_cache(cache_path, old_policies)

        runner = KyvvuRunner(
            settings=_settings(policy_cache_path=cache_path, policy_ttl_seconds=1)
        )
        # First: API down → loads from disk
        with patch("urllib.request.urlopen", side_effect=Exception("down")):
            runner._ensure_policies()
        assert runner._policy_source == "disk_cache"

        # Expire the TTL
        with runner._policy_lock:
            runner._policies_loaded_at = time.monotonic() - 10

        # Second: API recovers
        new_policies = _sample_policies() + [
            {"id": 2, "name": "new-policy", "enforcement_point": "step_execution",
             "rule_type": "field_not_empty", "params": {"field": "step_name"},
             "severity": "medium", "enabled": True}
        ]
        body = json.dumps(new_policies).encode()
        mock_resp = _make_http_response(body)

        with patch("urllib.request.urlopen", return_value=mock_resp):
            runner._ensure_policies()

        assert runner._policy_source == "api"
        assert runner._engine.policy_count() == 2

    def test_background_refresh_failure_keeps_cached(self) -> None:
        """Refresh failure keeps previously loaded policies."""
        runner = KyvvuRunner(settings=_settings())
        # Successfully load first
        body = json.dumps(_sample_policies()).encode()
        mock_resp = _make_http_response(body)
        with patch("urllib.request.urlopen", return_value=mock_resp):
            runner.fetch_policies()
        assert runner._engine.policy_count() == 1

        # Refresh fails
        with patch("urllib.request.urlopen", side_effect=Exception("down")):
            runner.fetch_policies()

        # Policies still loaded from previous success
        assert runner._engine.policy_count() == 1


# ---------------------------------------------------------------------------
# Policy TTL in fetch URL
# ---------------------------------------------------------------------------


class TestPolicyTtlInUrl:
    def test_fetch_url_includes_policy_ttl(self) -> None:
        """fetch_policies() URL includes &policy_ttl=<ttl>."""
        runner = KyvvuRunner(settings=_settings(policy_ttl_seconds=600))
        body = json.dumps(_sample_policies()).encode()
        mock_resp = _make_http_response(body)

        with patch("urllib.request.urlopen", return_value=mock_resp) as mock_open:
            runner.fetch_policies()

        called_url = mock_open.call_args[0][0].full_url
        assert "&policy_ttl=600" in called_url

    def test_fetch_url_default_ttl(self) -> None:
        """Default policy_ttl_seconds=300 appears in URL."""
        runner = KyvvuRunner(settings=_settings())
        body = json.dumps(_sample_policies()).encode()
        mock_resp = _make_http_response(body)

        with patch("urllib.request.urlopen", return_value=mock_resp) as mock_open:
            runner.fetch_policies()

        called_url = mock_open.call_args[0][0].full_url
        assert "&policy_ttl=300" in called_url
