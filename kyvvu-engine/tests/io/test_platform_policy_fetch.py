"""Platform policy fetches preserve their result for the agent that received them."""

from __future__ import annotations

import http.server
import json
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from kyvvu_engine import (
    AgentBindingError,
    KyvvuBlockedError,
    KyvvuClientUpgradeRequired,
    KyvvuRunner,
    KyvvuSettings,
    PlatformClient,
    PolicyLoadState,
)
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext
from tests._lifecycle import start_task

AGENT_ID = "agent_3f9c2a7b1d4e6f80"
OTHER_AGENT_ID = "agent_9a8b7c6d5e4f3210"
AGENT_KEY = "support-agent"
API_KEY = "KvKey-policy-fetch-test"
ETAG = '"policy-set-1"'


def _blocking_policy() -> dict[str, Any]:
    return {
        "id": 1,
        "name": "only-approved-steps",
        "enforcement_point": "step_execution",
        "rule_type": "field_in_list",
        "params": {"field": "step_name", "values": ["approved", "task.start"]},
        "severity": "critical",
        "enabled": True,
        "agent_id": AGENT_ID,
    }


@dataclass
class _Reply:
    status: int
    body: object = None
    headers: dict[str, str] = field(default_factory=dict)


class _Platform:
    def __init__(self) -> None:
        self.replies = [_Reply(200, [_blocking_policy()], {"X-Kyvvu-Agent-Id": AGENT_ID})]
        self.requests: list[dict[str, str | None]] = []
        platform = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - http.server's handler API
                platform.requests.append({
                    "path": self.path,
                    "authorization": self.headers.get("Authorization"),
                    "if_none_match": self.headers.get("If-None-Match"),
                    "instance_id": self.headers.get("X-Kyvvu-Instance-Id"),
                    "engine_version": self.headers.get("X-Kyvvu-Engine-Version"),
                    "policy_schema": self.headers.get("X-Kyvvu-Policy-Schema"),
                    "client": self.headers.get("X-Kyvvu-Client"),
                })
                reply = platform.replies[min(len(platform.requests) - 1, len(platform.replies) - 1)]
                body = b"" if reply.body is None else json.dumps(reply.body).encode()
                self.send_response(reply.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for name, value in reply.headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: Any) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


@pytest.fixture
def platform() -> Iterator[_Platform]:
    server = _Platform()
    yield server
    server.close()


def _settings(
    platform: _Platform, cache: Path, *, agent_key: str = AGENT_KEY,
) -> KyvvuSettings:
    return KyvvuSettings(
        api_url=platform.url,
        api_key=API_KEY,
        agent_key=agent_key,
        policy_cache_path=str(cache),
        log_location="none",
        incident_location="none",
        sweep_enabled=False,
    )


def _cache_only_settings(cache: Path) -> KyvvuSettings:
    return KyvvuSettings(
        api_url="",
        api_key=None,
        agent_key=AGENT_KEY,
        policy_cache_path=str(cache),
        log_location="none",
        incident_location="none",
        sweep_enabled=False,
    )


def _cache(cache: Path) -> dict[str, Any]:
    assert cache.is_file(), "the policy fetch should leave one disk-cache envelope"
    return json.loads(cache.read_text(encoding="utf-8"))


def _unapproved_step() -> Behavior:
    return Behavior(
        agent_id=AGENT_ID,
        task_id="task-1",
        action_id="action-1",
        timestamp=datetime.now(timezone.utc),
        kind=ActionKind.step_model,
        step_name="call_llm",
    )


class TestPlatformPolicyFetch:
    def test_successful_fetch_requests_the_agent_set_and_caches_its_identity(
        self, platform: _Platform, tmp_path: Path,
    ) -> None:
        platform.replies = [_Reply(
            200, [_blocking_policy()], {"ETag": ETAG, "X-Kyvvu-Agent-Id": AGENT_ID},
        )]
        cache = tmp_path / "policies.json"
        client = PlatformClient(_settings(platform, cache))

        client.fetch_policies()

        assert len(platform.requests) == 1
        request = platform.requests[0]
        path = urlsplit(request["path"] or "")
        query = parse_qs(path.query)
        assert path.path == "/api/v1/policies"
        assert query["agent_key"] == [AGENT_KEY]
        assert query["instance"][0]
        assert request["instance_id"] == query["instance"][0]
        assert request["authorization"] == f"Bearer {API_KEY}"
        assert request["engine_version"]
        assert request["policy_schema"]
        assert request["client"]
        envelope = _cache(cache)
        assert envelope["policies"] == [_blocking_policy()]
        assert envelope.get("fetch_outcome") == "success"
        assert envelope.get("etag") == ETAG
        assert envelope.get("agent_id") == AGENT_ID
        assert envelope.get("agent_key") == AGENT_KEY

    def test_successful_empty_fetch_is_recorded_as_an_answer(
        self, platform: _Platform, tmp_path: Path,
    ) -> None:
        platform.replies = [_Reply(200, [], {"X-Kyvvu-Agent-Id": AGENT_ID})]
        cache = tmp_path / "policies.json"

        PlatformClient(_settings(platform, cache)).fetch_policies()

        envelope = _cache(cache)
        assert envelope["policies"] == []
        assert envelope.get("fetch_outcome") == "success"
        assert envelope.get("agent_id") == AGENT_ID
        assert envelope.get("agent_key") == AGENT_KEY

    def test_client_refuses_an_upgrade_floor_without_discarding_cached_policies(
        self, platform: _Platform, tmp_path: Path,
    ) -> None:
        platform.replies = [
            _Reply(200, [_blocking_policy()], {"X-Kyvvu-Agent-Id": AGENT_ID}),
            _Reply(426, {
                "code": "client_upgrade_required",
                "detail": "This client is too old for the platform.",
                "min_engine_version": "9.0.0",
                "min_policy_schema": 1,
                "upgrade": "pip install -U kyvvu-engine",
            }),
        ]
        cache = tmp_path / "policies.json"
        client = PlatformClient(_settings(platform, cache))
        client.fetch_policies()

        with pytest.raises(KyvvuClientUpgradeRequired):
            client.fetch_policies()

        assert len(platform.requests) == 2
        envelope = _cache(cache)
        assert envelope["policies"] == [_blocking_policy()]
        assert envelope.get("fetch_outcome") == "client_upgrade_required"


class TestRunnerPlatformPolicyFetch:
    def test_a_supplied_client_fetches_the_set_that_governs_the_runner(
        self, platform: _Platform, tmp_path: Path,
    ) -> None:
        class ObservedClient(PlatformClient):
            def __init__(self, settings: KyvvuSettings) -> None:
                super().__init__(settings)
                self.fetch_calls = 0

            def fetch_policies(self) -> Any:
                self.fetch_calls += 1
                return super().fetch_policies()

        client = ObservedClient(_settings(platform, tmp_path / "policies.json"))

        runner = KyvvuRunner(platform=client)
        runner.fetch_policies()

        assert client.fetch_calls == 1
        assert len(platform.requests) == 1
        assert runner.policy_status().agent_id == AGENT_ID
        assert runner.policy_status().load_state is PolicyLoadState.enforcing
        start_task(runner, "task-1", agent_id=AGENT_ID)
        with pytest.raises(KyvvuBlockedError) as blocked:
            runner.evaluate(_unapproved_step(), EvalContext(agent_id=AGENT_ID))
        assert blocked.value.result.action is Action.block

    def test_unfetched_cache_is_absent_while_empty_and_failed_fetches_are_recorded(
        self, platform: _Platform, tmp_path: Path,
    ) -> None:
        platform.replies = [
            _Reply(200, [], {"X-Kyvvu-Agent-Id": AGENT_ID}),
            _Reply(503, {"detail": "temporarily unavailable"}),
        ]
        never_cache = tmp_path / "never.json"
        empty_cache = tmp_path / "empty.json"
        failed_cache = tmp_path / "failed.json"
        KyvvuRunner(settings=_settings(platform, never_cache))
        assert not never_cache.exists()
        assert platform.requests == []

        KyvvuRunner(settings=_settings(platform, empty_cache)).fetch_policies()
        KyvvuRunner(settings=_settings(platform, failed_cache)).fetch_policies()

        assert len(platform.requests) == 2
        empty = _cache(empty_cache)
        failed = _cache(failed_cache)
        assert empty["policies"] == failed["policies"] == []
        assert empty.get("fetch_outcome") == "success"
        assert failed.get("fetch_outcome") == "failed"

    def test_a_refresh_sends_the_previous_etag(
        self, platform: _Platform, tmp_path: Path,
    ) -> None:
        platform.replies = [
            _Reply(200, [_blocking_policy()], {"ETag": ETAG, "X-Kyvvu-Agent-Id": AGENT_ID}),
            _Reply(304),
        ]
        cache = tmp_path / "policies.json"
        runner = KyvvuRunner(settings=_settings(platform, cache))

        runner.fetch_policies()
        runner.fetch_policies()

        assert len(platform.requests) == 2
        assert platform.requests[1]["if_none_match"] == ETAG

    def test_not_modified_keeps_the_loaded_policy_set_current(
        self, platform: _Platform, tmp_path: Path,
    ) -> None:
        platform.replies = [
            _Reply(200, [_blocking_policy()], {"ETag": ETAG, "X-Kyvvu-Agent-Id": AGENT_ID}),
            _Reply(304),
        ]
        cache = tmp_path / "policies.json"
        runner = KyvvuRunner(settings=_settings(platform, cache))

        runner.fetch_policies()
        runner.fetch_policies()

        status = runner.policy_status()
        assert status.load_state is PolicyLoadState.enforcing
        assert status.policy_count == 1
        assert status.agent_id == AGENT_ID
        start_task(runner, "task-1", agent_id=AGENT_ID)
        with pytest.raises(KyvvuBlockedError) as blocked:
            runner.evaluate(_unapproved_step(), EvalContext(agent_id=AGENT_ID))
        assert blocked.value.result.action is Action.block
        envelope = _cache(cache)
        assert envelope["policies"] == [_blocking_policy()]
        assert envelope.get("etag") == ETAG
        assert envelope.get("agent_id") == AGENT_ID
        assert envelope.get("agent_key") == AGENT_KEY
        assert envelope.get("fetch_outcome") == "success"

    def test_first_failed_fetch_records_that_no_answer_was_received(
        self, platform: _Platform, tmp_path: Path,
    ) -> None:
        platform.replies = [_Reply(503, {"detail": "temporarily unavailable"})]
        cache = tmp_path / "policies.json"
        runner = KyvvuRunner(settings=_settings(platform, cache))

        runner.fetch_policies()

        envelope = _cache(cache)
        assert envelope["policies"] == []
        assert envelope.get("fetch_outcome") == "failed"
        assert envelope.get("agent_key") == AGENT_KEY

    def test_failed_refresh_retains_the_previous_set_and_records_failure(
        self, platform: _Platform, tmp_path: Path,
    ) -> None:
        platform.replies = [
            _Reply(200, [_blocking_policy()], {"X-Kyvvu-Agent-Id": AGENT_ID}),
            _Reply(503, {"detail": "temporarily unavailable"}),
        ]
        cache = tmp_path / "policies.json"
        runner = KyvvuRunner(settings=_settings(platform, cache))
        runner.fetch_policies()

        runner.fetch_policies()

        assert runner.policy_status().load_state is PolicyLoadState.stale_cache
        envelope = _cache(cache)
        assert envelope["policies"] == [_blocking_policy()]
        assert envelope.get("fetch_outcome") == "failed"
        assert envelope.get("agent_id") == AGENT_ID
        assert envelope.get("agent_key") == AGENT_KEY

    def test_failed_refresh_cache_stays_stale_and_enforced_after_restart(
        self, platform: _Platform, tmp_path: Path,
    ) -> None:
        platform.replies = [
            _Reply(200, [_blocking_policy()], {"X-Kyvvu-Agent-Id": AGENT_ID}),
            _Reply(503, {"detail": "temporarily unavailable"}),
        ]
        cache = tmp_path / "policies.json"
        running = KyvvuRunner(settings=_settings(platform, cache))
        running.fetch_policies()
        running.fetch_policies()

        restarted = KyvvuRunner(settings=_cache_only_settings(cache))
        status = restarted.ensure_policies()

        assert status.load_state is PolicyLoadState.stale_cache
        assert status.policy_count == 1
        start_task(restarted, "task-1", agent_id=AGENT_ID)
        with pytest.raises(KyvvuBlockedError) as blocked:
            restarted.evaluate(_unapproved_step(), EvalContext(agent_id=AGENT_ID))
        assert blocked.value.result.action is Action.block

    def test_cached_set_for_another_agent_key_is_not_adopted(
        self, platform: _Platform, tmp_path: Path,
    ) -> None:
        platform.replies = [
            _Reply(200, [_blocking_policy()], {"X-Kyvvu-Agent-Id": AGENT_ID}),
            _Reply(503, {"detail": "temporarily unavailable"}),
        ]
        cache = tmp_path / "policies.json"
        KyvvuRunner(settings=_settings(platform, cache)).fetch_policies()

        other = KyvvuRunner(settings=_settings(platform, cache, agent_key="other-agent"))
        other.ensure_policies()

        assert len(platform.requests) == 2
        query = parse_qs(urlsplit(platform.requests[1]["path"] or "").query)
        assert query["agent_key"] == ["other-agent"]
        status = other.policy_status()
        assert status.policy_count == 0
        assert status.load_state is PolicyLoadState.unavailable

    def test_cached_header_identity_still_binds_workspace_policies_after_restart(
        self, platform: _Platform, tmp_path: Path,
    ) -> None:
        workspace_policy = {**_blocking_policy(), "agent_id": None}
        platform.replies = [
            _Reply(200, [workspace_policy], {"X-Kyvvu-Agent-Id": AGENT_ID}),
            _Reply(503, {"detail": "temporarily unavailable"}),
        ]
        cache = tmp_path / "policies.json"
        KyvvuRunner(settings=_settings(platform, cache)).fetch_policies()

        restarted = KyvvuRunner(settings=_settings(platform, cache))
        restarted.ensure_policies()

        assert restarted.policy_status().agent_id == AGENT_ID
        with pytest.raises(AgentBindingError):
            start_task(restarted, "other-task", agent_id=OTHER_AGENT_ID)
        start_task(restarted, "task-1", agent_id=AGENT_ID)
        with pytest.raises(KyvvuBlockedError) as blocked:
            restarted.evaluate(_unapproved_step(), EvalContext(agent_id=AGENT_ID))
        assert blocked.value.result.action is Action.block


@pytest.mark.parametrize('local', [None, 'full'])
def test_platform_payload_default_refresh_and_cache(platform, tmp_path, monkeypatch, capsys, local):
    monkeypatch.delenv('KV_LOG_PAYLOADS', raising=False)
    if local:
        monkeypatch.setenv('KV_LOG_PAYLOADS', local)
    platform.replies = [_Reply(200, [], {'X-Kyvvu-Agent-Id': AGENT_ID, 'X-Kyvvu-Log-Payloads': 'metadata_only'})]
    path = tmp_path / 'policies.json'
    settings = KyvvuSettings(api_url=platform.url, api_key=API_KEY, agent_key=AGENT_KEY, policy_cache_path=str(path))
    runner = KyvvuRunner(settings=settings, sweep_enabled=False)
    runner.ensure_policies()
    first_line = capsys.readouterr().err.splitlines()[0]
    assert first_line.startswith('Kyvvu trace: ' + platform.url)
    assert ('values included' if local else 'values omitted') in first_line
    assert runner.settings.log_payloads == (local or 'metadata_only')
    assert json.loads(path.read_text())['log_payloads'] == 'metadata_only'
    runner.stop()
    monkeypatch.delenv('KV_LOG_PAYLOADS', raising=False)
    platform.replies = [_Reply(503)]
    restarted = KyvvuRunner(
        settings=KyvvuSettings(api_url=platform.url, api_key=API_KEY, agent_key=AGENT_KEY, policy_cache_path=str(path)),
        sweep_enabled=False,
    )
    restarted.ensure_policies()
    assert restarted.settings.log_payloads == 'metadata_only'
    restarted.stop()
