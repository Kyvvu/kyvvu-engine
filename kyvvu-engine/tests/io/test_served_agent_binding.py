"""A platform-sourced runner governs the agent the platform serves, and refuses any other.

Every agent-specific policy the platform serves for an ``agent_key`` carries
the platform ``agent_id`` (``agent_…``), and the engine applies a policy only to
the agent it names. A caller sending any other ``agent_id`` -- the docs used
``agent-123``, people also send their ``agent_key`` -- used to get zero of those
policies and an ``allow``, while ``policy_status()`` reported the full set as
enforcing. Worse, the runner bound to the first ``agent_id`` it saw, so one
wrong first caller turned every correct call afterwards into a refusal.

These tests pin the fix: the runner learns the served ``agent_id`` from the
fetch (the ``X-Kyvvu-Agent-Id`` header, else the one agent its policies name),
binds to it, refuses any other id with a message naming both, and reports the
governed agent and how many loaded policies apply to it.
"""
from __future__ import annotations

import json
import logging
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from kyvvu_engine.io import runner as runner_mod
from kyvvu_engine.io.disk_cache import write_disk_cache
from kyvvu_engine.io.exceptions import AgentBindingError, KyvvuBlockedError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext
from tests._lifecycle import start_task

SERVED = "agent_3f9c2a7b1d4e6f80"
WRONG = "agent-123"
AGENT_KEY = "support-agent"


@pytest.fixture(autouse=True)
def _fresh_signals() -> Any:
    """Clear the process-wide warning ledger, which these runners write to."""
    runner_mod._reset_policy_signals()
    yield
    runner_mod._reset_policy_signals()


class _Response:
    """A ``urlopen`` answer: a JSON body and, optionally, the agent header."""

    def __init__(self, policies: list[dict[str, Any]], agent_id: str | None) -> None:
        self._body = json.dumps(policies).encode()
        self.headers = {} if agent_id is None else {"X-Kyvvu-Agent-Id": agent_id}

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


def _platform(policies: list[dict[str, Any]], agent_id: str | None = SERVED) -> Any:
    """Patch ``urlopen`` to answer every policy fetch with *policies*."""
    return patch(
        "urllib.request.urlopen",
        side_effect=lambda *a, **k: _Response(policies, agent_id),
    )


def _blocking(agent_id: str | None = SERVED, policy_id: int = 1) -> dict[str, Any]:
    """A critical step policy a ``call_llm`` step violates, served for *agent_id*.

    ``task.start`` is in the list, so a task still opens under it.
    """
    return {
        "id": policy_id,
        "name": f"only-allowed-{policy_id}",
        "enforcement_point": "step_execution",
        "rule_type": "field_in_list",
        "params": {"field": "step_name", "values": ["allowed_only", "task.start"]},
        "severity": "critical",
        "enabled": True,
        "agent_id": agent_id,
    }


def _registration_blocker(agent_id: str | None = SERVED) -> dict[str, Any]:
    """A critical registration policy an agent without an owner violates."""
    return {
        "id": 50,
        "name": "owner-required",
        "enforcement_point": "agent_registration",
        "rule_type": "field_not_empty",
        "params": {"field": "owner_id"},
        "severity": "critical",
        "enabled": True,
        "agent_id": agent_id,
    }


def _runner(**overrides: Any) -> KyvvuRunner:
    settings: dict[str, Any] = dict(
        api_url="http://localhost:8000",
        api_key="KvKey-test",
        agent_key=AGENT_KEY,
        log_location="none",
        incident_location="none",
        sweep_enabled=False,
    )
    settings.update(overrides)
    return KyvvuRunner(settings=KyvvuSettings(**settings))


def _start(agent_id: str, task_id: str = "task-1") -> Behavior:
    return Behavior(
        agent_id=agent_id, task_id=task_id, kind=ActionKind.task_start, step_name="task.start",
    )


def _step(agent_id: str, task_id: str = "task-1", action_id: str = "act-1") -> Behavior:
    return Behavior(
        agent_id=agent_id,
        task_id=task_id,
        action_id=action_id,
        # A live preflight: KyvvuRunner.evaluate() bounds clock skew.
        timestamp=datetime.now(timezone.utc),
        kind=ActionKind.step_model,
        step_name="call_llm",
    )


def _context(agent_id: str) -> EvalContext:
    return EvalContext(agent_id=agent_id, environment="development")


def _assert_names_both(error: AgentBindingError) -> None:
    message = str(error)
    assert SERVED in message
    assert WRONG in message
    assert f"agent_key={AGENT_KEY!r}" in message
    assert f"send agent_id {SERVED!r}" in message


class TestRefusedAfterTheFetch:
    def test_a_wrong_agent_id_is_refused_and_the_served_one_is_enforced(self) -> None:
        runner = _runner()
        with _platform([_blocking()]):
            runner.fetch_policies()

            with pytest.raises(AgentBindingError) as caught:
                runner.evaluate(_start(WRONG), _context(WRONG))
            _assert_names_both(caught.value)

            start_task(runner, "task-1", agent_id=SERVED)
            with pytest.raises(KyvvuBlockedError) as blocked:
                runner.evaluate(_step(SERVED), _context(SERVED))
        assert blocked.value.result.action is Action.block

    def test_record_and_restore_are_refused_too(self) -> None:
        runner = _runner()
        with _platform([_blocking()]):
            runner.fetch_policies()
        with pytest.raises(AgentBindingError):
            start_task(runner, "task-1", agent_id=WRONG)
        with pytest.raises(AgentBindingError):
            runner.restore_task("task-2", WRONG)
        assert not runner.is_task_open("task-1")
        assert not runner.is_task_open("task-2")
        with pytest.raises(AgentBindingError):
            runner.check_agent(WRONG)
        runner.check_agent(SERVED)

    def test_a_set_of_only_workspace_policies_still_names_its_agent(self) -> None:
        """The header names the agent even when no policy does."""
        runner = _runner()
        with _platform([_blocking(agent_id=None)]):
            runner.fetch_policies()
        assert runner.policy_status().agent_id == SERVED
        with pytest.raises(AgentBindingError):
            start_task(runner, "task-1", agent_id=WRONG)

    def test_registration_under_a_wrong_agent_id_is_refused(self) -> None:
        """A blocking registration policy for the agent must not pass under another id."""
        runner = _runner()
        with _platform([_registration_blocker()]):
            with pytest.raises(AgentBindingError) as caught:
                runner.evaluate_registration({"name": "support"}, _context(WRONG))
            _assert_names_both(caught.value)
            with pytest.raises(KyvvuBlockedError):
                runner.evaluate_registration({"name": "support"}, _context(SERVED))
        assert runner.policy_status().registration_blocked is True


class TestBeforeFirstFetch:
    def test_a_cold_evaluate_loads_before_it_binds(self) -> None:
        """The wrong caller is refused, and the task id it used stays free."""
        runner = _runner()
        with _platform([_blocking()]):
            with pytest.raises(AgentBindingError):
                runner.evaluate(_start(WRONG), _context(WRONG))
            assert not runner.is_task_open("task-1")

            result = runner.evaluate(_start(SERVED), _context(SERVED))
            assert result.action is Action.allow
            start_task(runner, "task-1", agent_id=SERVED)
            with pytest.raises(KyvvuBlockedError):
                runner.evaluate(_step(SERVED), _context(SERVED))

    def test_a_record_before_the_first_fetch_keeps_its_binding(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A later fetch cannot transfer an already recorded task to another agent."""
        runner = _runner()
        start_task(runner, "early", agent_id=WRONG)
        assert runner.policy_status().agent_id == WRONG

        with _platform([_blocking()]), caplog.at_level(logging.WARNING):
            # The correct caller's first evaluate is what fetches.
            with pytest.raises(AgentBindingError):
                runner.evaluate(_start(SERVED), _context(SERVED))

        assert runner.policy_status().agent_id == SERVED
        assert any(
            WRONG in r.getMessage() and SERVED in r.getMessage() for r in caplog.records
        )
        assert [step.agent_id for step in runner._engine.get_history("early")] == [WRONG]
        assert runner._engine.get_history("task-1") == []
        with pytest.raises(AgentBindingError):
            runner.evaluate(_step(WRONG, task_id="early"), _context(WRONG))


class TestWithoutTheHeader:
    def test_an_older_platform_is_read_from_its_policies(self) -> None:
        runner = _runner()
        with _platform([_blocking(), _blocking(agent_id=None, policy_id=2)], agent_id=None):
            with pytest.raises(AgentBindingError) as caught:
                runner.evaluate(_start(WRONG), _context(WRONG))
        _assert_names_both(caught.value)
        assert runner.policy_status().agent_id == SERVED

    def test_an_older_platform_serving_only_workspace_policies_binds_as_before(self) -> None:
        """Nothing names an agent, and every policy applies to any: unchanged."""
        runner = _runner()
        with _platform([_blocking(agent_id=None)], agent_id=None):
            start_task(runner, "task-1", agent_id=WRONG)
            with pytest.raises(KyvvuBlockedError):
                runner.evaluate(_step(WRONG), _context(WRONG))
        status = runner.policy_status()
        assert status.agent_id == WRONG
        assert status.applicable_policy_count == status.policy_count == 1

    def test_the_disk_cache_of_a_failed_cold_fetch_names_the_agent(self, tmp_path: Path) -> None:
        cache = tmp_path / "policies.json"
        write_disk_cache(str(cache), [_blocking()])
        runner = _runner(policy_cache_path=str(cache))
        with patch(
            "urllib.request.urlopen", side_effect=urllib.error.URLError("unreachable"),
        ):
            with pytest.raises(AgentBindingError):
                runner.evaluate(_start(WRONG), _context(WRONG))
        assert runner.policy_status().agent_id == SERVED
        assert runner.policy_status().source == "disk_cache"

    def test_a_failed_fetch_with_nothing_cached_is_unchanged(self) -> None:
        """No answer names no agent: fail_mode decides, as it did."""
        runner = _runner(fail_mode="closed")
        with patch(
            "urllib.request.urlopen", side_effect=urllib.error.URLError("unreachable"),
        ):
            start_task(runner, "task-1", agent_id=WRONG)
            with pytest.raises(KyvvuBlockedError) as blocked:
                runner.evaluate(_step(WRONG), _context(WRONG))
        assert blocked.value.result.policies[0].name == "no_policies_available"
        assert runner.policy_status().agent_id == WRONG


class TestLocalSourcesAreUnaffected:
    def test_any_agent_id_binds_a_local_runner(self) -> None:
        runner = KyvvuRunner(
            policies=[_blocking(agent_id=None)],
            log_location="none",
            incident_location="none",
            sweep_enabled=False,
        )
        assert runner.policy_status().agent_id is None
        start_task(runner, "task-1", agent_id=WRONG)
        with pytest.raises(KyvvuBlockedError):
            runner.evaluate(_step(WRONG), _context(WRONG))
        status = runner.policy_status()
        assert status.agent_id == WRONG
        assert status.applicable_policy_count == status.policy_count == 1

    def test_a_cache_only_runner_learns_no_served_agent(self, tmp_path: Path) -> None:
        cache = tmp_path / "policies.json"
        write_disk_cache(str(cache), [_blocking()])
        runner = KyvvuRunner(
            policy_cache_path=str(cache),
            api_url="",
            api_key="",
            agent_key="",
            log_location="none",
            incident_location="none",
            sweep_enabled=False,
        )
        runner.ensure_policies()
        start_task(runner, "task-1", agent_id=WRONG)
        status = runner.policy_status()
        assert status.source == "disk_cache"
        assert status.agent_id == WRONG
        # The cache's one policy names another agent, and the health says so.
        assert (status.policy_count, status.applicable_policy_count) == (1, 0)


class TestHealthNamesTheGovernedAgent:
    def test_before_anything_is_known_both_fields_are_none(self) -> None:
        status = _runner().policy_status()
        assert status.agent_id is None
        assert status.applicable_policy_count is None

    def test_after_the_fetch_they_name_the_served_agent(self) -> None:
        runner = _runner()
        with _platform([_blocking(), _blocking(agent_id=None, policy_id=2)]):
            runner.fetch_policies()
        status = runner.policy_status()
        assert status.agent_id == SERVED
        assert (status.policy_count, status.applicable_policy_count) == (2, 2)
        dumped = status.model_dump(mode="json")
        assert dumped["agent_id"] == SERVED
        assert dumped["applicable_policy_count"] == 2


class TestLoadPoliciesTakesTheServedAgent:
    """A caller that obtains the set itself can name its agent too.

    kyvvu-claude's hook processes never fetch: they read the cache an earlier
    process wrote and hand it to ``load_policies()``, which learned no served
    agent, so the runner bound to whatever ``agent_id`` the hook sent.
    """

    def test_it_binds_and_refuses_another_agent_afterwards(self) -> None:
        runner = _runner()
        status = runner.load_policies([_blocking()], served_agent_id=SERVED)
        assert status.agent_id == SERVED
        assert status.applicable_policy_count == 1

        with pytest.raises(AgentBindingError) as caught:
            runner.evaluate(_start(WRONG), _context(WRONG))
        _assert_names_both(caught.value)
        with pytest.raises(AgentBindingError):
            runner.restore_task("task-2", WRONG)
        assert not runner.is_task_open("task-2")

        start_task(runner, "task-1", agent_id=SERVED)
        with pytest.raises(KyvvuBlockedError):
            runner.evaluate(_step(SERVED), _context(SERVED))

    def test_it_binds_a_set_of_only_workspace_policies(self) -> None:
        """The caller's word is what names the agent, as the header is for a fetch."""
        runner = _runner()
        runner.load_policies([_blocking(agent_id=None)], served_agent_id=SERVED)
        assert runner.policy_status().agent_id == SERVED
        with pytest.raises(AgentBindingError):
            start_task(runner, "task-1", agent_id=WRONG)

    def test_it_cannot_rebind_a_runner_another_caller_bound_first(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        runner = _runner()
        start_task(runner, "early", agent_id=WRONG)
        with caplog.at_level(logging.WARNING):
            runner.load_policies([_blocking()], served_agent_id=SERVED)
        assert runner.policy_status().agent_id == SERVED
        assert any(WRONG in r.getMessage() and SERVED in r.getMessage() for r in caplog.records)
        with pytest.raises(AgentBindingError):
            runner.evaluate(_start(SERVED), _context(SERVED))
        assert [step.agent_id for step in runner._engine.get_history("early")] == [WRONG]

    def test_without_it_the_binding_is_unchanged(self) -> None:
        """The default is additive: the first agent bound is the one governed."""
        runner = _runner()
        runner.load_policies([_blocking(agent_id=None)])
        assert runner.policy_status().agent_id is None
        start_task(runner, "task-1", agent_id=WRONG)
        assert runner.policy_status().agent_id == WRONG

    @pytest.mark.parametrize("value", ["", "agent id with spaces", "x" * 256])
    def test_an_unusable_id_is_refused_and_nothing_is_loaded(self, value: str) -> None:
        runner = _runner()
        with pytest.raises(ValueError, match="served_agent_id"):
            runner.load_policies([_blocking()], served_agent_id=value)
        status = runner.policy_status()
        assert status.policy_count == 0
        assert status.agent_id is None
