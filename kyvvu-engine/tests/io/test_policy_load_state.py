# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Tests for policy load state and the loud non-enforcement signal.

Four situations used to be indistinguishable — all of them reported
``policy_count() == 0`` and all of them evaluated as ``allow``:

1. The load succeeded and the source genuinely has no policies.
2. The fetch failed and a disk-cached set is in use.
3. The fetch failed and nothing is loaded at all.
4. The source offered policies and every one was dropped as unloadable.

Since atomic policy loading the fourth is gone: a policy that cannot be loaded raises
:class:`~kyvvu_engine.errors.PolicyLoadError` instead of being dropped, so there
is no "some policies were dropped" state to report. These tests pin the
remaining situations to distinct
:class:`~kyvvu_engine.schemas.PolicyLoadState` values, pin the stderr signal
that an empty enforcing set produces, pin that every cause of a refused load
raises with a message naming the policy, and pin the construction-time refusal
of a runner that could never reach a policy source at all.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import threading
import time
import urllib.error
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.io import runner as runner_mod
from kyvvu_engine.io.disk_cache import write_disk_cache
from kyvvu_engine.io.exceptions import KyvvuBlockedError, KyvvuConfigError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import (
    Action,
    ActionKind,
    Behavior,
    EvalContext,
    PolicyLoadState,
    PolicySourceKind,
)
from tests._lifecycle import start_task

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _fresh_signals() -> Any:
    """Clear the process-global signal ledger around every test.

    The once-per-process guard is the feature under test, which also makes it a
    cross-test contaminant: the first test to emit a signal would suppress it
    for every test after. Clearing before *and* after keeps each case honest
    without weakening the guard itself.
    """
    runner_mod._reset_policy_signals()
    yield
    runner_mod._reset_policy_signals()


def _settings(**overrides: Any) -> KyvvuSettings:
    defaults: dict[str, Any] = dict(
        api_url="http://localhost:8000",
        api_key="KvKey-test",
        agent_key="test-agent",
        log_location=None,
        incident_location=None,
        sweep_enabled=False,
    )
    defaults.update(overrides)
    return KyvvuSettings(**defaults)


def _good_policy(policy_id: int = 1, name: str = "ok-policy") -> dict[str, Any]:
    """A policy that loads and enforces cleanly."""
    return {
        "id": policy_id,
        "name": name,
        "enforcement_point": "step_execution",
        "rule_type": "field_not_empty",
        "params": {"field": "step_name"},
        "severity": "low",
        "enabled": True,
    }


def _blocking_policy(policy_id: int = 9, name: str = "only-allowed") -> dict[str, Any]:
    """A critical policy that a ``call_llm`` step violates, so it blocks.

    Needed wherever a test has to prove that enforcement actually *happened*.
    Construction succeeding, or a status field reading well, proves nothing
    about whether a step would be stopped.
    """
    return {
        "id": policy_id,
        "name": name,
        "enforcement_point": "step_execution",
        "rule_type": "field_in_list",
        "params": {"field": "step_name", "values": ["allowed_only"]},
        "severity": "critical",
        "enabled": True,
    }


def _unknown_rule_policy(name: str = "bad-rule-type") -> dict[str, Any]:
    """A policy whose ``rule_type`` is not in the registry: refused at load."""
    return {
        "id": 2,
        "name": name,
        "enforcement_point": "step_execution",
        "rule_type": "no_such_rule_function",
        "params": {},
        "severity": "high",
        "enabled": True,
    }


def _invalid_policy(name: str = "bad-shape") -> dict[str, Any]:
    """A policy refused on pydantic validation.

    ``rule_type`` is registered; the missing required ``enforcement_point`` is
    what ``PolicyDefinition`` rejects.
    """
    return {
        "id": 3,
        "name": name,
        "rule_type": "field_not_empty",
        "params": {"field": "step_name"},
        "severity": "high",
        "enabled": True,
    }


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


def _http_response(policies: list[dict[str, Any]]) -> MagicMock:
    mock = MagicMock()
    mock.read.return_value = json.dumps(policies).encode()
    mock.headers = {}
    mock.__enter__ = lambda s: s
    mock.__exit__ = MagicMock(return_value=False)
    return mock


# ---------------------------------------------------------------------------
# 1. The states are distinguishable
# ---------------------------------------------------------------------------


class TestFourStatesAreDistinguishable:
    """One test per situation the old policy count collapsed into "0"."""

    def test_state_1_source_has_no_policies(self) -> None:
        """Fetch succeeded, the source returned an empty set."""
        runner = KyvvuRunner(settings=_settings())
        with patch("urllib.request.urlopen", return_value=_http_response([])):
            runner.fetch_policies()

        status = runner.policy_status()
        assert status.load_state is PolicyLoadState.none_configured
        assert status.policy_count == 0
        assert status.policies_offered == 0
        assert status.last_fetch_succeeded is True
        assert status.source == PolicySourceKind.api.value

    def test_state_2_fetch_failed_with_disk_cache(self, tmp_path: Any) -> None:
        """Fetch failed, a disk-cached set is enforcing (possibly stale)."""
        cache = str(tmp_path / "policies.json")
        write_disk_cache(cache, [_good_policy()])
        runner = KyvvuRunner(settings=_settings(policy_cache_path=cache))

        exc = urllib.error.URLError("connection refused")
        with patch("urllib.request.urlopen", side_effect=exc):
            runner.evaluate(_open(runner, _behavior()), _context())

        status = runner.policy_status()
        assert status.load_state is PolicyLoadState.stale_cache
        assert status.policy_count == 1
        assert status.source == PolicySourceKind.disk_cache.value
        assert status.last_fetch_succeeded is False

    def test_state_3_fetch_failed_with_nothing_loaded(self) -> None:
        """Fetch failed and there was no cache to fall back on."""
        runner = KyvvuRunner(settings=_settings())
        exc = urllib.error.URLError("connection refused")
        with patch("urllib.request.urlopen", side_effect=exc):
            with pytest.raises(KyvvuBlockedError, match="no_policies_available"):
                runner.evaluate(_open(runner, _behavior()), _context())

        status = runner.policy_status()
        assert status.load_state is PolicyLoadState.unavailable
        assert status.policy_count == 0
        assert status.last_fetch_succeeded is False

    def test_state_4_a_refused_set_raises_and_loads_nothing(self) -> None:
        """The source offered an unloadable set: it raises, nothing is loaded."""
        runner = KyvvuRunner(settings=_settings())
        offered = [_unknown_rule_policy(), _invalid_policy()]
        with patch("urllib.request.urlopen", return_value=_http_response(offered)):
            with pytest.raises(PolicyLoadError) as excinfo:
                runner.fetch_policies()

        message = str(excinfo.value)
        assert "bad-rule-type" in message
        assert "bad-shape" in message
        status = runner.policy_status()
        assert status.load_state is PolicyLoadState.unavailable
        assert status.policy_count == 0
        assert status.last_fetch_succeeded is False

    def test_the_load_states_are_distinct_values(self) -> None:
        """Four states, and no "all_dropped": a refused set raises instead."""
        assert {s.value for s in PolicyLoadState} == {
            "enforcing", "none_configured", "unavailable", "stale_cache",
        }

    def test_healthy_load_reports_enforcing(self) -> None:
        """The fifth state: policies loaded and being enforced."""
        runner = KyvvuRunner(settings=_settings())
        with patch("urllib.request.urlopen", return_value=_http_response([_good_policy()])):
            runner.fetch_policies()

        status = runner.policy_status()
        assert status.load_state is PolicyLoadState.enforcing
        assert status.policy_count == 1
        assert status.policies_offered == 1

    def test_no_load_attempted_is_unavailable_not_none_configured(self) -> None:
        """A runner that has not loaded anything must not claim "no policies".

        "Nothing is assigned" is an answer from the source; "nothing has been
        loaded" is the absence of one, and conflating them is the bug.
        """
        runner = KyvvuRunner(settings=_settings())
        assert runner.policy_status().load_state is PolicyLoadState.unavailable


# ---------------------------------------------------------------------------
# 2. The engine's own load report
# ---------------------------------------------------------------------------


class TestEngineLoadReport:
    def test_offered_and_enforcing_are_both_visible(self) -> None:
        engine = PolicyEngine()
        engine.load_policies([_good_policy(1, "a"), _good_policy(2, "b"), _good_policy(3, "c")])

        report = engine.load_report()
        assert report.offered == 3
        assert report.enforcing == 3
        assert report.state is PolicyLoadState.enforcing

    def test_fresh_engine_is_unavailable(self) -> None:
        assert PolicyEngine().load_report().state is PolicyLoadState.unavailable

    def test_empty_load_is_none_configured(self) -> None:
        engine = PolicyEngine()
        engine.load_policies([])
        assert engine.load_report().state is PolicyLoadState.none_configured

    def test_a_refused_load_leaves_the_report_of_the_previous_load(self) -> None:
        engine = PolicyEngine()
        engine.load_policies([_good_policy()])
        with pytest.raises(PolicyLoadError):
            engine.load_policies([_unknown_rule_policy()])
        report = engine.load_report()
        assert (report.state, report.offered, report.enforcing) == (
            PolicyLoadState.enforcing, 1, 1,
        )

    def test_reload_replaces_the_previous_report(self) -> None:
        engine = PolicyEngine()
        engine.load_policies([_good_policy(1, "a"), _good_policy(2, "b")])
        engine.load_policies([_good_policy()])
        report = engine.load_report()
        assert (report.offered, report.enforcing) == (1, 1)

    def test_nothing_is_reported_as_dropped_any_more(self) -> None:
        engine = PolicyEngine()
        engine.load_policies([_good_policy()])
        assert not hasattr(engine, "dropped")
        assert not hasattr(engine.load_report(), "dropped")
        assert not hasattr(KyvvuRunner(settings=_settings()), "dropped_policies")


# ---------------------------------------------------------------------------
# 3. Every load failure raises
# ---------------------------------------------------------------------------


class TestEveryLoadFailureRaises:
    """There is no "dropped policy": each cause refuses the load and says which."""

    def test_unknown_rule_type_raises_naming_policy_and_rule(self) -> None:
        engine = PolicyEngine()
        with pytest.raises(PolicyLoadError) as excinfo:
            engine.load_policies([_good_policy(), _unknown_rule_policy()])
        message = str(excinfo.value)
        assert "bad-rule-type" in message
        assert "no_such_rule_function" in message
        assert engine.policy_count() == 0, "nothing was loaded"

    def test_validation_failure_raises_naming_the_policy(self) -> None:
        engine = PolicyEngine()
        with pytest.raises(PolicyLoadError) as excinfo:
            engine.load_policies([_good_policy(), _invalid_policy()])
        assert "bad-shape" in str(excinfo.value)
        assert "enforcement_point" in str(excinfo.value)

    def test_duplicate_name_raises_naming_the_policy(self) -> None:
        engine = PolicyEngine()
        with pytest.raises(PolicyLoadError) as excinfo:
            engine.load_policies([_good_policy(1, "same"), _good_policy(2, "same")])
        assert "duplicate policy name" in str(excinfo.value)
        assert "'same'" in str(excinfo.value)

    def test_non_mapping_params_raise(self) -> None:
        policy = _good_policy()
        policy["params"] = [1, 2]
        with pytest.raises(PolicyLoadError) as excinfo:
            PolicyEngine().load_policies([policy])
        assert "params must be a mapping" in str(excinfo.value)

    def test_invalid_regex_raises(self) -> None:
        policy = _good_policy()
        policy.update(rule_type="field_matches_regex", params={"field": "input.x", "pattern": "[bad"})
        with pytest.raises(PolicyLoadError) as excinfo:
            PolicyEngine().load_policies([policy])
        assert "invalid regex" in str(excinfo.value)

    def test_every_problem_is_reported_in_one_error(self) -> None:
        with pytest.raises(PolicyLoadError) as excinfo:
            PolicyEngine().load_policies([_unknown_rule_policy(), _invalid_policy()])
        assert len(excinfo.value.errors) == 2

    def test_a_refused_load_leaves_the_previous_set_enforcing(self) -> None:
        engine = PolicyEngine()
        engine.load_policies([_good_policy()])
        with pytest.raises(PolicyLoadError):
            engine.load_policies([_good_policy(), _unknown_rule_policy()])
        assert engine.policy_count() == 1

    def test_the_runner_raises_on_a_cold_fetch_of_a_refused_set(self) -> None:
        runner = KyvvuRunner(settings=_settings())
        offered = [_good_policy(), _unknown_rule_policy(), _invalid_policy()]
        with patch("urllib.request.urlopen", return_value=_http_response(offered)):
            with pytest.raises(PolicyLoadError):
                runner.evaluate(_open(runner, _behavior()), _context())
        assert runner.policy_count() == 0

    def test_a_refused_refresh_keeps_the_previous_set_and_marks_it_stale(self) -> None:
        """The one tolerated path: a background refresh that raises.

        ``_refresh_loop`` catches it, logs it and the old, validated set keeps
        enforcing; the state says it is no longer current.
        """
        runner = KyvvuRunner(settings=_settings())
        with patch("urllib.request.urlopen", return_value=_http_response([_good_policy()])):
            runner.fetch_policies()
        with patch(
            "urllib.request.urlopen",
            return_value=_http_response([_good_policy(), _unknown_rule_policy()]),
        ):
            with pytest.raises(PolicyLoadError):
                runner.fetch_policies()

        status = runner.policy_status()
        assert status.policy_count == 1
        assert status.load_state is PolicyLoadState.stale_cache
        assert status.last_fetch_succeeded is False


# ---------------------------------------------------------------------------
# 4. The loud signal
# ---------------------------------------------------------------------------


class TestLoudSignal:
    def test_empty_set_names_the_state_and_is_not_reassuring(self, capfd: Any) -> None:
        runner = KyvvuRunner(settings=_settings())
        with patch("urllib.request.urlopen", return_value=_http_response([])):
            runner.evaluate(_open(runner, _behavior()), _context())

        err = capfd.readouterr().err
        assert "0 policies in effect" in err
        assert "UNGOVERNED" in err
        assert "state=none_configured" in err

    def test_one_message_for_one_repeated_outcome(self, capfd: Any) -> None:
        """Several evaluates and several runners for the SAME agent: one message.

        Deliberately same-``agent_key``: that is the repetition the guard is
        for. Two *different* agents is a different outcome and is covered by
        :class:`TestSignalDedupeDoesNotSilenceADifferentAgent`.
        """
        with patch("urllib.request.urlopen", return_value=_http_response([])):
            first = KyvvuRunner(settings=_settings())
            first.evaluate(_open(first, _behavior()), _context())
            first.evaluate(_open(first, _behavior(step_name="again")), _context())
            second = KyvvuRunner(settings=_settings())
            second.evaluate(_open(second, _behavior(task_id="task-2")), _context())

        assert capfd.readouterr().err.count("KYVVU: 0 policies in effect") == 1

    def test_a_different_outcome_is_still_announced(self, capfd: Any) -> None:
        """The guard dedupes a repeated outcome, not every outcome."""
        runner = KyvvuRunner(settings=_settings())
        runner.load_policies([], source=PolicySourceKind.api)
        runner.load_policies([], source=PolicySourceKind.api, stale=True)

        err = capfd.readouterr().err
        assert "state=none_configured" in err
        assert "state=stale_cache" in err

    def test_unavailable_signal_names_the_failure(self, capfd: Any) -> None:
        runner = KyvvuRunner(settings=_settings())
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            with pytest.raises(KyvvuBlockedError, match="no_policies_available"):
                runner.evaluate(_open(runner, _behavior()), _context())

        err = capfd.readouterr().err
        assert "state=unavailable" in err
        assert "last fetch failed" in err

    def test_clean_load_is_silent(self, capfd: Any) -> None:
        """A fully enforcing set must not print anything to stderr."""
        runner = KyvvuRunner(settings=_settings())
        with patch("urllib.request.urlopen", return_value=_http_response([_good_policy()])):
            runner.evaluate(_open(runner, _behavior()), _context())

        assert "KYVVU:" not in capfd.readouterr().err

    def test_stale_cache_fallback_does_not_claim_ungoverned(
        self, capfd: Any, tmp_path: Any
    ) -> None:
        """A failed fetch rescued by the disk cache is not an ungoverned agent.

        The signal fires once, after the whole load sequence, precisely so the
        intermediate "nothing loaded" moment is never announced as the outcome.
        """
        cache = str(tmp_path / "policies.json")
        write_disk_cache(cache, [_good_policy()])
        runner = KyvvuRunner(settings=_settings(policy_cache_path=cache))
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            runner.evaluate(_open(runner, _behavior()), _context())

        assert "UNGOVERNED" not in capfd.readouterr().err
        assert runner.policy_status().load_state is PolicyLoadState.stale_cache

    def test_signal_names_the_agent_key(self, capfd: Any) -> None:
        runner = KyvvuRunner(settings=_settings(agent_key="billing-bot"))
        with patch("urllib.request.urlopen", return_value=_http_response([])):
            runner.evaluate(_open(runner, _behavior()), _context())

        assert "billing-bot" in capfd.readouterr().err

    def test_a_refused_set_does_not_silently_allow(self, capfd: Any) -> None:
        """The acceptance criterion, stated as one test.

        A policy set that cannot be loaded does not evaluate as ``allow`` with
        a warning: ``evaluate()`` raises, naming the policies.
        """
        runner = KyvvuRunner(settings=_settings())
        offered = [_unknown_rule_policy(), _invalid_policy()]
        with patch("urllib.request.urlopen", return_value=_http_response(offered)):
            with pytest.raises(PolicyLoadError) as excinfo:
                runner.evaluate(_open(runner, _behavior()), _context())

        assert "bad-rule-type" in str(excinfo.value)
        assert "bad-shape" in str(excinfo.value)

    def test_signal_reaches_stderr_not_stdout(self, capfd: Any) -> None:
        runner = KyvvuRunner(settings=_settings())
        with patch("urllib.request.urlopen", return_value=_http_response([])):
            runner.evaluate(_open(runner, _behavior()), _context())

        captured = capfd.readouterr()
        assert "KYVVU:" in captured.err
        assert "KYVVU:" not in captured.out


# ---------------------------------------------------------------------------
# 5. Public load helper
# ---------------------------------------------------------------------------


class TestPublicLoadPolicies:
    def test_load_policies_marks_source_and_freshness(self) -> None:
        """The public replacement for poking ``_engine`` and ``_policies_loaded_at``."""
        runner = KyvvuRunner(settings=_settings())
        status = runner.load_policies([_good_policy()])

        assert status.policy_count == 1
        assert status.source == PolicySourceKind.disk_cache.value
        assert runner._policies_loaded_at is not None

    def test_load_policies_accepts_an_explicit_source(self) -> None:
        runner = KyvvuRunner(settings=_settings())
        status = runner.load_policies([_good_policy()], source=PolicySourceKind.api)
        assert status.source == PolicySourceKind.api.value

    def test_load_policies_announces_an_empty_set(self, capfd: Any) -> None:
        runner = KyvvuRunner(settings=_settings())
        runner.load_policies([])
        assert "UNGOVERNED" in capfd.readouterr().err

    def test_an_explicit_load_is_treated_as_current(self) -> None:
        """A caller handing over a set is asserting it is the source's answer.

        Reporting a just-refreshed set as ``stale_cache`` would make the idiom
        the decorator integration documents — refuse to run unless ``load_state is enforcing`` —
        refuse a perfectly governed session. This is kyvvu-claude's PreToolUse
        shape, which non-enforcement reporting migrates onto this method.
        """
        runner = KyvvuRunner(settings=_settings())
        status = runner.load_policies([_good_policy()])

        assert status.load_state is PolicyLoadState.enforcing
        assert status.source == PolicySourceKind.disk_cache.value

    def test_an_explicit_empty_load_is_none_configured(self) -> None:
        """The source answered "nothing", which is not the same as no answer."""
        runner = KyvvuRunner(settings=_settings())
        status = runner.load_policies([])

        assert status.load_state is PolicyLoadState.none_configured

    def test_a_caller_can_declare_its_set_stale(self) -> None:
        """A caller that knows its cache is old can say so."""
        runner = KyvvuRunner(settings=_settings())
        status = runner.load_policies([_good_policy()], stale=True)

        assert status.load_state is PolicyLoadState.stale_cache

    def test_load_policies_prevents_a_refetch_within_ttl(self) -> None:
        """A caller that loaded its own set must not trigger an HTTP fetch."""
        runner = KyvvuRunner(settings=_settings(policy_ttl_seconds=300))
        runner.load_policies([_good_policy()])

        with patch("urllib.request.urlopen", side_effect=AssertionError("fetched")):
            runner.evaluate(_open(runner, _behavior()), _context())

        assert runner.policy_count() == 1


# ---------------------------------------------------------------------------
# 6. Construction-time policy-source validation
# ---------------------------------------------------------------------------


class TestConstructionTimePolicySource:
    def test_no_policy_source_raises_at_construction(self) -> None:
        """The whole point of construction-time validation: the raise moves to where config is supplied."""
        with pytest.raises(KyvvuConfigError) as exc_info:
            KyvvuRunner(
                settings=KyvvuSettings(
                    api_key=None,
                    agent_key=None,
                    policy_cache_path="",
                    log_location="none",
                )
            )

        message = str(exc_info.value)
        assert "no policy source" in message

    def test_error_names_both_the_kwarg_and_the_env_var(self) -> None:
        """Either is a legitimate way to configure it, so name both."""
        with pytest.raises(KyvvuConfigError) as exc_info:
            KyvvuRunner(
                settings=KyvvuSettings(
                    api_key=None,
                    agent_key=None,
                    policy_cache_path="",
                    log_location="none",
                )
            )

        message = str(exc_info.value)
        assert "api_key=" in message
        assert "KV_API_KEY" in message
        assert "agent_key=" in message
        assert "KV_AGENT_KEY" in message
        assert "policy_cache_path=" in message
        assert "KV_POLICY_CACHE_PATH" in message

    def test_missing_agent_key_alone_raises(self) -> None:
        """The exact reproduction from construction-time validation, minus the deferral."""
        with pytest.raises(KyvvuConfigError, match="KV_AGENT_KEY"):
            KyvvuRunner(
                settings=KyvvuSettings(
                    api_url="http://localhost:8000",
                    api_key="KvKey-test",
                    agent_key=None,
                    policy_cache_path="",
                    log_location="none",
                )
            )

    def test_disk_cache_alone_is_a_valid_policy_source(self, tmp_path: Any) -> None:
        """No credentials, but a cache path — constructible **and enforcing**.

        The assertion that matters is the last one. A configuration that this
        class blesses as a policy source and that the construction error
        advertises as the alternative to the API has to actually *load*;
        ``policy_source_kind()`` returning ``disk_cache`` establishes nothing
        on its own.
        """
        cache = str(tmp_path / "policies.json")
        write_disk_cache(cache, [_good_policy()])
        runner = KyvvuRunner(
            settings=KyvvuSettings(
                api_key=None,
                agent_key=None,
                api_url="",
                policy_cache_path=cache,
                log_location="none",
                sweep_enabled=False,
            )
        )
        assert runner.settings.policy_source_kind() is PolicySourceKind.disk_cache

        runner.evaluate(_open(runner, _behavior()), _context())

        status = runner.policy_status()
        assert status.policy_count == 1
        assert status.load_state is PolicyLoadState.enforcing
        assert status.source == PolicySourceKind.disk_cache.value

    def test_configured_cache_path_need_not_exist_yet(self, tmp_path: Any) -> None:
        """Construction judges configuration, never filesystem state.

        A cache file that has not been written yet is runtime state. Failing
        construction on it would fail a first run and pass the second, and on
        an enforcement path that converts exceptions into "allow" it would turn
        a loud "0 policies" into a silent permit.
        """
        runner = KyvvuRunner(
            settings=KyvvuSettings(
                api_key=None,
                agent_key=None,
                policy_cache_path=str(tmp_path / "not-written-yet.json"),
                log_location="none",
                sweep_enabled=False,
            )
        )
        assert runner.policy_status().load_state is PolicyLoadState.unavailable

    def test_evaluate_does_not_raise_the_deferred_config_error(self, capfd: Any) -> None:
        """A cache-only runner with no cache file reaches the signal and blocks.

        The previous version of this test never called ``evaluate()`` — it
        asserted that ``fetch_policies()`` raises, which is the *opposite* of
        what its name claimed and is true on ``main`` as well. construction-time validation is about
        the first ``evaluate()``, so that is what is exercised here.
        """
        runner = KyvvuRunner(
            settings=KyvvuSettings(
                api_key=None,
                agent_key=None,
                api_url="",
                policy_cache_path="/nonexistent/kyvvu-policy-cache.json",
                log_location="none",
                sweep_enabled=False,
            )
        )

        with pytest.raises(KyvvuBlockedError, match="no_policies_available"):
            runner.evaluate(_open(runner, _behavior()), _context())

        assert runner.policy_status().load_state is PolicyLoadState.unavailable
        # The runner just blocked the step, so the signal must not call the
        # agent ungoverned (the default fail mode is closed).
        signal = "\n".join(_signal_lines(capfd.readouterr().err))
        assert "state=unavailable" in signal
        assert "UNGOVERNED" not in signal
        assert "block" in signal.lower()

    def test_fetch_policies_keeps_its_raise_for_direct_callers(self) -> None:
        """``fetch_policies`` is the API transport primitive and still says so."""
        runner = KyvvuRunner(
            settings=KyvvuSettings(
                api_key=None,
                agent_key=None,
                api_url="",
                policy_cache_path="/nonexistent/kyvvu-policy-cache.json",
                log_location="none",
                sweep_enabled=False,
            )
        )
        with pytest.raises(KyvvuConfigError, match="agent_key is required"):
            runner.fetch_policies()

    def test_settings_report_which_source_they_resolve_to(self) -> None:
        assert _settings().policy_source_kind() is PolicySourceKind.api
        assert _settings().has_policy_source() is True

        sourceless = KyvvuSettings(api_key=None, agent_key=None, policy_cache_path="")
        assert sourceless.policy_source_kind() is PolicySourceKind.none
        assert sourceless.has_policy_source() is False
        assert sourceless.missing_policy_source_settings() == [
            "api_key= / KV_API_KEY",
            "agent_key= / KV_AGENT_KEY",
        ]

    def test_api_source_requires_all_three_settings(self) -> None:
        assert KyvvuSettings(
            api_url="", api_key="k", agent_key="a", policy_cache_path=""
        ).policy_source_kind() is PolicySourceKind.none
        assert KyvvuSettings(
            api_url="http://x", api_key="k", agent_key="a", policy_cache_path=""
        ).policy_source_kind() is PolicySourceKind.api


# ---------------------------------------------------------------------------
# 7. Regression guards
# ---------------------------------------------------------------------------


class TestExistingStatusFieldsUnchanged:
    def test_every_pre_441_field_survives(self) -> None:
        """``PolicyStatus`` is consumed by kyvvu-serve's /health; additive only."""
        runner = KyvvuRunner(settings=_settings())
        with patch("urllib.request.urlopen", return_value=_http_response([_good_policy()])):
            runner.fetch_policies()

        status = runner.policy_status()
        for field in (
            "loaded",
            "last_success",
            "last_attempt",
            "policy_count",
            "stale",
            "source",
            "last_fetch_at",
            "last_fetch_succeeded",
            "instance_id",
            "ttl_remaining_seconds",
        ):
            assert hasattr(status, field), field
        assert status.loaded is True
        assert status.stale is False
        assert status.instance_id

    def test_fail_mode_closed_allows_steps_when_the_api_has_no_policies(self) -> None:
        """A successful empty API response means nothing was assigned."""
        runner = KyvvuRunner(settings=_settings(fail_mode="closed"))
        try:
            with patch("urllib.request.urlopen", return_value=_http_response([])):
                result = runner.evaluate(_open(runner, _behavior()), _context())
            assert runner.policy_status().load_state is PolicyLoadState.none_configured
            assert result.action is Action.allow
        finally:
            runner.stop()

    def test_ttl_remaining_still_counts_down(self) -> None:
        runner = KyvvuRunner(settings=_settings(policy_ttl_seconds=600))
        with patch("urllib.request.urlopen", return_value=_http_response([_good_policy()])):
            runner.fetch_policies()
        assert 0 < runner.policy_status().ttl_remaining_seconds <= 600
        assert time.monotonic() > 0


# ---------------------------------------------------------------------------
# 8. The signal must not be able to cause what it reports
# ---------------------------------------------------------------------------


class _BrokenStderr:
    """A stderr whose every write fails, the way a closed fd does."""

    def __init__(self, exc: BaseException) -> None:
        self._exc = exc
        self.attempts = 0

    def write(self, _data: str) -> int:
        self.attempts += 1
        raise self._exc

    def flush(self) -> None:
        raise self._exc


class TestSignalCannotCauseNonEnforcement:
    """Audit and telemetry on the enforcement path must be incapable of throwing.

    ``signal_policy_state()`` is reached from ``evaluate()``, and kyvvu-claude's
    hook handler converts any exception on that path into an *allow* verdict.
    An unwritable stderr — a closed fd, or a ``BrokenPipeError`` when a hook
    subprocess's parent has gone away — would therefore let the *report* of
    non-enforcement cause non-enforcement, letting through a step that a
    perfectly valid policy was about to block.
    """

    def _runner(self, tmp_path: Any, *policies: dict[str, Any]) -> KyvvuRunner:
        """A runner whose configured manifest is unreadable, over inline policies.

        That is the one partial-degradation shape that still announces on
        stderr while something enforces: the inline set enforces, and
        the signal names the manifest that could not be read. The blocker is
        what proves enforcement survived the announcement.
        """
        return KyvvuRunner(
            settings=KyvvuSettings(
                api_key=None,
                agent_key=None,
                api_url="",
                policies=list(policies),
                policy_file=str(tmp_path / "missing.yaml"),
                log_location="none",
                sweep_enabled=False,
            )
        )

    @pytest.mark.parametrize(
        "exc",
        [
            OSError(9, "Bad file descriptor"),
            BrokenPipeError(32, "Broken pipe"),
            ValueError("I/O operation on closed file"),
        ],
        ids=["ebadf", "brokenpipe", "closed-file"],
    )
    def test_evaluate_still_blocks_when_stderr_is_unwritable(
        self, tmp_path: Any, monkeypatch: Any, exc: BaseException
    ) -> None:
        runner = self._runner(tmp_path, _blocking_policy())
        monkeypatch.setattr(sys, "stderr", _BrokenStderr(exc))

        with pytest.raises(KyvvuBlockedError):
            runner.evaluate(_open(runner, _behavior()), _context())

    def test_evaluate_returns_normally_when_stderr_is_unwritable(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        """The allow path too: no exception may escape the announcement."""
        runner = self._runner(tmp_path, _good_policy())
        monkeypatch.setattr(sys, "stderr", _BrokenStderr(OSError(9, "Bad fd")))

        result = runner.evaluate(_open(runner, _behavior()), _context())

        assert result.action is Action.allow

    def test_signal_policy_state_swallows_a_broken_sink(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        runner = self._runner(tmp_path, _blocking_policy())
        broken = _BrokenStderr(OSError(9, "Bad file descriptor"))
        monkeypatch.setattr(sys, "stderr", broken)

        runner.ensure_policies()
        runner.signal_policy_state()  # must not raise

        assert broken.attempts >= 1  # it really did try to write

    def test_a_broken_sink_is_not_retried_on_every_evaluate(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        """A failed announcement must not become a per-step write storm."""
        runner = self._runner(tmp_path, _good_policy())
        broken = _BrokenStderr(OSError(9, "Bad file descriptor"))
        monkeypatch.setattr(sys, "stderr", broken)

        for i in range(5):
            runner.evaluate(_open(runner, _behavior(step_name=f"step-{i}")), _context())

        assert broken.attempts == 1

    def test_a_formatting_failure_is_also_swallowed(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        """The guard covers formatting, not only emission."""
        runner = self._runner(tmp_path, _blocking_policy())
        monkeypatch.setattr(
            runner_mod,
            "_format_policy_signal",
            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("formatter exploded")),
        )

        with pytest.raises(KyvvuBlockedError):
            runner.evaluate(_open(runner, _behavior()), _context())


# ---------------------------------------------------------------------------
# 9. A cache-only configuration is a source that actually loads
# ---------------------------------------------------------------------------


class TestCacheOnlySourceLoads:
    """construction-time validation for the one source this change introduced.

    ``policy_source_kind()`` blesses a configured ``policy_cache_path``, and the
    construction error advertises it as the alternative to the API. Before this
    fix, ``_ensure_policies()`` still called ``fetch_policies()``
    unconditionally, so the first ``evaluate()`` raised ``agent_key is required
    to fetch policies`` with a perfectly good cache file sitting unread — the
    verbatim bug of construction-time validation, at the wrong moment, for the very source that was
    supposed to make the configuration legal.
    """

    def _runner(self, cache: str, **overrides: Any) -> KyvvuRunner:
        defaults: dict[str, Any] = dict(
            api_key=None,
            agent_key=None,
            api_url="",
            policy_cache_path=cache,
            log_location="none",
            sweep_enabled=False,
        )
        defaults.update(overrides)
        return KyvvuRunner(settings=KyvvuSettings(**defaults))

    def test_cached_blocking_policy_is_enforced(self, tmp_path: Any) -> None:
        cache = str(tmp_path / "policies.json")
        write_disk_cache(cache, [_blocking_policy()])
        runner = self._runner(cache)

        with pytest.raises(KyvvuBlockedError):
            runner.evaluate(_open(runner, _behavior()), _context())

    def test_no_http_call_is_attempted(self, tmp_path: Any) -> None:
        """A cache-only runner must not reach for the network at all."""
        cache = str(tmp_path / "policies.json")
        write_disk_cache(cache, [_good_policy()])
        runner = self._runner(cache)

        with patch("urllib.request.urlopen", side_effect=AssertionError("fetched")):
            runner.evaluate(_open(runner, _behavior()), _context())

        assert runner.policy_count() == 1

    def test_a_fresh_cache_is_not_reported_as_stale(self, tmp_path: Any) -> None:
        """With no API configured the cache *is* the source, not a fallback."""
        cache = str(tmp_path / "policies.json")
        write_disk_cache(cache, [_good_policy()])
        runner = self._runner(cache)
        runner.evaluate(_open(runner, _behavior()), _context())

        assert runner.policy_status().load_state is PolicyLoadState.enforcing

    def test_a_cache_past_its_max_age_is_reported_as_stale(self, tmp_path: Any) -> None:
        cache = str(tmp_path / "policies.json")
        write_disk_cache(cache, [_good_policy()])
        runner = self._runner(cache, policy_cache_max_age_seconds=0)
        runner.evaluate(_open(runner, _behavior()), _context())

        assert runner.policy_status().load_state is PolicyLoadState.stale_cache

    def test_a_missing_cache_is_probed_once_per_ttl_not_once_per_step(
        self, tmp_path: Any
    ) -> None:
        """The TTL clock must advance even when the cache read found nothing."""
        runner = self._runner(str(tmp_path / "absent.json"), policy_ttl_seconds=300)
        with pytest.raises(KyvvuBlockedError, match="no_policies_available"):
            runner.evaluate(_open(runner, _behavior()), _context())

        first_loaded_at = runner._policies_loaded_at
        assert first_loaded_at is not None

        with patch.object(
            runner_mod, "read_policy_cache", side_effect=AssertionError("re-probed")
        ):
            with pytest.raises(KyvvuBlockedError, match="no_policies_available"):
                runner.evaluate(_open(runner, _behavior(step_name="second")), _context())

        assert runner.policy_status().load_state is PolicyLoadState.unavailable

    def test_serve_boots_a_cache_only_server(self, tmp_path: Any) -> None:
        """``kyvvu serve`` used to exit 1 on a configuration it blesses."""
        from kyvvu_engine.serve.app import create_app

        cache = str(tmp_path / "policies.json")
        write_disk_cache(cache, [_good_policy()])

        app = create_app(
            api_url="",
            api_key="",
            policy_cache_path=cache,
            log_location=None,
            incident_location=None,
            sweep_enabled=False,
        )

        assert app is not None


# ---------------------------------------------------------------------------
# 10. Staleness is a property of the load, not of the source
# ---------------------------------------------------------------------------


class TestStalenessIsAPropertyOfTheLoad:
    """The production shape of "fetch failed with cache" is not a cold start.

    A long-lived agent whose API has been down for a day keeps its in-memory
    set, never touches the disk, and used to report a confident ``enforcing``
    — so the acceptance criterion "distinguish fetch failed with cache" only
    held for the cold-start shape nobody meets in production.
    """

    def _expire_ttl(self, runner: KyvvuRunner) -> None:
        with runner._policy_lock:
            runner._policies_loaded_at = time.monotonic() - 10_000

    def test_failed_refresh_over_a_live_set_reports_stale_cache(self) -> None:
        runner = KyvvuRunner(settings=_settings())
        with patch("urllib.request.urlopen", return_value=_http_response([_good_policy()])):
            runner.evaluate(_open(runner, _behavior()), _context())
        assert runner.policy_status().load_state is PolicyLoadState.enforcing

        self._expire_ttl(runner)
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            runner.evaluate(_open(runner, _behavior(step_name="second")), _context())

        status = runner.policy_status()
        assert status.load_state is PolicyLoadState.stale_cache
        assert status.policy_count == 1  # still enforcing the set it has
        assert status.source == PolicySourceKind.api.value

    def test_a_stale_set_is_still_enforced(self) -> None:
        """Reporting staleness must not change what is enforced."""
        runner = KyvvuRunner(settings=_settings())
        with patch("urllib.request.urlopen", return_value=_http_response([_blocking_policy()])):
            runner.evaluate(_open(runner, _behavior(step_name="allowed_only")), _context())

        self._expire_ttl(runner)
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            with pytest.raises(KyvvuBlockedError):
                runner.evaluate(_open(runner, _behavior()), _context())

    def test_http_failure_over_a_live_set_reports_stale_cache(self) -> None:
        """A failed refresh keeps the already loaded policy set as stale."""
        runner = KyvvuRunner(settings=_settings())
        with patch("urllib.request.urlopen", return_value=_http_response([_good_policy()])):
            runner.fetch_policies()
        assert runner.policy_status().load_state is PolicyLoadState.enforcing

        self._expire_ttl(runner)
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            runner.fetch_policies()

        status = runner.policy_status()
        assert status.load_state is PolicyLoadState.stale_cache
        assert status.policy_count == 1
        assert status.source == PolicySourceKind.api.value

    def test_a_successful_refresh_clears_staleness(self) -> None:
        runner = KyvvuRunner(settings=_settings())
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            runner.fetch_policies()

        with patch("urllib.request.urlopen", return_value=_http_response([_good_policy()])):
            runner.fetch_policies()

        assert runner.policy_status().load_state is PolicyLoadState.enforcing

    def test_an_empty_successful_set_survives_a_failed_refresh_as_stale_cache(self) -> None:
        """An empty successful answer is a last good set, too."""
        runner = KyvvuRunner(settings=_settings())
        with patch("urllib.request.urlopen", return_value=_http_response([])):
            runner.fetch_policies()
        assert runner.policy_status().load_state is PolicyLoadState.none_configured

        self._expire_ttl(runner)
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            runner.fetch_policies()

        assert runner.policy_status().load_state is PolicyLoadState.stale_cache

    def test_stale_field_keeps_its_pre_441_meaning(self) -> None:
        """``PolicyStatus.stale`` is consumed by /health; it is not redefined.

        ``load_state`` is the field that answers "is this set current?".
        ``stale`` keeps answering the narrower documented question, so the two
        can legitimately disagree — that is not a bug, it is the reason
        ``load_state`` had to exist.
        """
        runner = KyvvuRunner(settings=_settings(policy_ttl_seconds=300))
        with patch("urllib.request.urlopen", return_value=_http_response([_good_policy()])):
            runner.fetch_policies()
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            runner.fetch_policies()

        status = runner.policy_status()
        assert status.stale is False  # within TTL, unchanged behavior
        assert status.load_state is PolicyLoadState.stale_cache


# ---------------------------------------------------------------------------
# 11. The process-global guard must not silence a different agent
# ---------------------------------------------------------------------------


class TestSignalDedupeDoesNotSilenceADifferentAgent:
    """Two ungoverned agents in one process are two outcomes, not one message.

    ``none_configured`` is the default state of every new account, so two
    freshly created agents in one worker process is the *typical* case, not an
    edge case — and the signature used to collapse them, leaving the second
    agent silently ungoverned.
    """

    def test_two_agents_in_the_same_state_both_announce(self, capfd: Any) -> None:
        with patch("urllib.request.urlopen", return_value=_http_response([])):
            payroll = KyvvuRunner(settings=_settings(agent_key="payroll-bot"))
            billing = KyvvuRunner(settings=_settings(agent_key="billing-bot"))
            payroll.evaluate(_open(payroll, _behavior()), _context())
            billing.evaluate(_open(billing, _behavior()), _context())

        err = capfd.readouterr().err
        assert err.count("KYVVU: 0 policies in effect") == 2
        assert "payroll-bot" in err
        assert "billing-bot" in err

    def test_the_same_failure_on_different_paths_announces_each(
        self, capfd: Any, tmp_path: Any
    ) -> None:
        """Two unreadable manifests are two outcomes, not one repeated message."""
        for name in ("one.yaml", "two.yaml"):
            KyvvuRunner(
                settings=KyvvuSettings(
                    api_key=None,
                    agent_key=None,
                    api_url="",
                    policies=[_good_policy()],
                    policy_file=str(tmp_path / name),
                    log_location="none",
                    sweep_enabled=False,
                )
            ).ensure_policies()

        err = capfd.readouterr().err
        assert err.count("the configured manifest could not be read") == 2
        assert "one.yaml" in err
        assert "two.yaml" in err

    def test_the_ledger_does_not_grow_without_bound(self) -> None:
        runner_mod._reset_policy_signals()
        for i in range(runner_mod._SIGNAL_LEDGER_MAX + 20):
            runner = KyvvuRunner(settings=_settings(agent_key=f"agent-{i}"))
            runner.load_policies([])
        assert len(runner_mod._SIGNALLED_OUTCOMES) <= runner_mod._SIGNAL_LEDGER_MAX

    def test_a_forked_child_starts_with_an_empty_ledger(self) -> None:
        """A child inherits a ledger describing writes nobody in it has seen.

        Run in a **fresh single-threaded interpreter** rather than forking the
        pytest process: this suite starts threads elsewhere, and forking a
        multi-threaded process is deprecated and can deadlock.
        """
        if not hasattr(os, "register_at_fork") or not hasattr(os, "fork"):
            pytest.skip("fork not available on this platform")

        script = textwrap.dedent(
            """
            import os, sys
            from kyvvu_engine import KyvvuRunner, KyvvuSettings
            from kyvvu_engine.io import runner as rm

            runner = KyvvuRunner(settings=KyvvuSettings(
                api_url="http://localhost:8000", api_key="KvKey-test",
                agent_key="test-agent", log_location="none", sweep_enabled=False,
            ))
            runner.load_policies([])
            assert rm._SIGNALLED_OUTCOMES, "parent ledger should be populated"

            pid = os.fork()
            if pid == 0:
                print("child=%d" % len(rm._SIGNALLED_OUTCOMES), flush=True)
                os._exit(0)
            os.waitpid(pid, 0)
            print("parent=%d" % len(rm._SIGNALLED_OUTCOMES), flush=True)
            """
        )
        proc = subprocess.run(  # noqa: S603 - test invokes a fixed local command with no shell
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert proc.returncode == 0, proc.stderr
        assert "child=0" in proc.stdout, proc.stdout
        assert "parent=1" in proc.stdout, proc.stdout


# ---------------------------------------------------------------------------
# 12. The load report never tears across a concurrent load
# ---------------------------------------------------------------------------


class TestReportIsConsistentUnderConcurrency:
    """``offered=0, enforcing=4000`` is a report of a load that never happened.

    Reading the store size and the drop bookkeeping independently let a poller
    observe the writes of ``load_policies`` half-applied. The mirror image is
    worse than a wrong number: an emptied store with the previous load's
    ``policies_offered`` prints a loud, false UNGOVERNED signal.
    """

    def test_engine_report_is_never_internally_inconsistent(self) -> None:
        engine = PolicyEngine()
        big = [_good_policy(policy_id=i, name=f"p-{i}") for i in range(400)]
        stop = threading.Event()
        bad: list[str] = []

        def loader() -> None:
            while not stop.is_set():
                engine.load_policies(big)
                engine.load_policies([])

        def poller() -> None:
            while not stop.is_set():
                report = engine.load_report()
                if report.enforcing > report.offered:
                    bad.append(f"enforcing={report.enforcing} > offered={report.offered}")
                if report.enforcing > 0 and report.state is PolicyLoadState.unavailable:
                    bad.append("unavailable while enforcing")

        threads = [threading.Thread(target=loader), threading.Thread(target=poller)]
        for t in threads:
            t.start()
        time.sleep(0.4)
        stop.set()
        for t in threads:
            t.join(timeout=5)

        assert bad == [], bad[:5]

    def test_runner_status_is_never_internally_inconsistent(self) -> None:
        runner = KyvvuRunner(settings=_settings())
        big = [_good_policy(policy_id=i, name=f"p-{i}") for i in range(200)]
        stop = threading.Event()
        bad: list[str] = []

        def loader() -> None:
            while not stop.is_set():
                runner.load_policies(big)
                runner.load_policies([])

        def poller() -> None:
            while not stop.is_set():
                status = runner.policy_status()
                if status.policy_count > status.policies_offered:
                    bad.append(
                        f"policy_count={status.policy_count} > "
                        f"policies_offered={status.policies_offered}"
                    )
                if status.policy_count > 0 and status.load_state in (
                    PolicyLoadState.unavailable,
                    PolicyLoadState.none_configured,
                ):
                    bad.append(f"{status.load_state.value} while enforcing")

        threads = [threading.Thread(target=loader), threading.Thread(target=poller)]
        for t in threads:
            t.start()
        time.sleep(0.4)
        stop.set()
        for t in threads:
            t.join(timeout=5)

        assert bad == [], bad[:5]


# ---------------------------------------------------------------------------
# 13. A runner that blocks every step does not call itself ungoverned
# ---------------------------------------------------------------------------


def _signal_lines(err: str) -> list[str]:
    """The operator-facing ``KYVVU:`` lines in *err*, and nothing else.

    The fail-closed block also logs ``blocking step ...`` at error level, and
    that log line can reach the same stderr. Asserting on the signal alone
    keeps the log from satisfying a check that is about the signal.
    """
    return [line for line in err.splitlines() if line.startswith("KYVVU:")]


class TestAFailClosedRunnerSaysItBlocks:
    """``state=unavailable`` under ``fail_mode=closed`` is not "ungoverned".

    With no usable policy set, a fail-closed runner refuses every action step
    with ``no_policies_available``. A message calling that agent UNGOVERNED,
    saying nothing is being enforced, tells the operator the opposite of what
    the runner does. Under ``fail_mode=open`` the same load really does govern
    nothing, and ``none_configured`` never blocks, so both keep the word.
    """

    def test_an_unreachable_source_under_fail_closed_announces_blocking(
        self, capfd: Any
    ) -> None:
        runner = KyvvuRunner(settings=_settings(fail_mode="closed"))
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            with pytest.raises(KyvvuBlockedError, match="no_policies_available"):
                runner.evaluate(_open(runner, _behavior()), _context())

        signal = "\n".join(_signal_lines(capfd.readouterr().err))
        assert "0 policies in effect" in signal
        assert "state=unavailable" in signal
        assert "last fetch failed" in signal
        assert "UNGOVERNED" not in signal
        assert "Nothing is being enforced" not in signal
        assert "fail_mode=closed" in signal
        assert "block" in signal.lower()

    def test_an_unreachable_source_under_fail_open_is_still_ungoverned(
        self, capfd: Any
    ) -> None:
        runner = KyvvuRunner(settings=_settings(fail_mode="open"))
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            result = runner.evaluate(_open(runner, _behavior()), _context())

        assert result.action is not Action.block
        signal = "\n".join(_signal_lines(capfd.readouterr().err))
        assert "UNGOVERNED" in signal
        assert "state=unavailable" in signal
        assert "fail_mode=closed" not in signal

    def test_an_empty_source_under_fail_closed_is_still_ungoverned(
        self, capfd: Any
    ) -> None:
        """``none_configured`` allows every step, whatever the fail mode."""
        runner = KyvvuRunner(settings=_settings(fail_mode="closed"))
        with patch("urllib.request.urlopen", return_value=_http_response([])):
            result = runner.evaluate(_open(runner, _behavior()), _context())

        assert result.action is not Action.block
        signal = "\n".join(_signal_lines(capfd.readouterr().err))
        assert "UNGOVERNED" in signal
        assert "state=none_configured" in signal

    def test_a_cache_only_runner_with_no_cache_announces_blocking(
        self, capfd: Any
    ) -> None:
        runner = KyvvuRunner(
            settings=KyvvuSettings(
                api_key=None,
                agent_key=None,
                api_url="",
                policy_cache_path="/nonexistent/kyvvu-policy-cache.json",
                log_location="none",
                sweep_enabled=False,
                fail_mode="closed",
            )
        )
        with pytest.raises(KyvvuBlockedError, match="no_policies_available"):
            runner.evaluate(_open(runner, _behavior()), _context())

        signal = "\n".join(_signal_lines(capfd.readouterr().err))
        assert "state=unavailable" in signal
        assert "UNGOVERNED" not in signal
        assert "block" in signal.lower()

    def test_the_same_agent_under_each_fail_mode_announces_each(
        self, capfd: Any
    ) -> None:
        """Same agent, same load, different fail mode: two different truths.

        One runner blocks every step and the other allows every step, so a
        single shared message would be wrong for one of them.
        """
        closed = KyvvuRunner(settings=_settings(fail_mode="closed"))
        opened = KyvvuRunner(settings=_settings(fail_mode="open"))
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            closed.ensure_policies()
            opened.ensure_policies()

        assert closed.policy_status().load_state is PolicyLoadState.unavailable
        assert opened.policy_status().load_state is PolicyLoadState.unavailable
        lines = _signal_lines(capfd.readouterr().err)
        assert len(lines) == 2, lines
        assert sum("UNGOVERNED" in line for line in lines) == 1, lines
        assert sum("block" in line.lower() for line in lines) == 1, lines


@pytest.mark.parametrize("age", [0, 100000])
def test_empty_successful_cache_with_failed_refresh_keeps_allowing_steps(tmp_path, age):
    from kyvvu_engine.io.disk_cache import PolicyCacheEnvelope, write_policy_cache

    cache = str(tmp_path / "policies.json")
    assert write_policy_cache(cache, PolicyCacheEnvelope(
        policies=[], written_at=time.time() - age, fetch_outcome="failed",
    ))
    runner = KyvvuRunner(settings=_settings(
        api_url="", api_key="", agent_key="", policy_cache_path=cache, fail_mode="closed",
    ))
    try:
        result = runner.evaluate(_open(runner, _behavior()), _context())
        assert runner.policy_status().load_state is PolicyLoadState.stale_cache
        assert result.action is Action.allow
    finally:
        runner.stop()
