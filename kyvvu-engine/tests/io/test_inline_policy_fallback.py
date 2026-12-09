# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The inline policy set as a cold-start fallback on the API path.

"Governed by default" has to survive an unreachable platform. The server
applies the baseline at registration, so an agent that can talk to the API
fetches it on the first ``evaluate()`` — but a cold start whose fetch *fails*
used to load zero policies, and with the default ``fail_mode="open"`` that
agent then allowed everything. A caller that supplied an inline set (the decorator integration
passes ``kyvvu.baseline.load_fixture_policies()``) now enforces it instead.

Two properties, and both are asserted by *blocking a step*, not by reading a
status field:

1. A failed cold-start fetch falls back to the inline set, and it enforces.
2. A successful fetch **replaces** it rather than merging — which is what keeps
   the reconciled set at 15 rather than 30 (package data validation verified the silent
   double-application: ``offered=30 enforcing=30``).
"""
from __future__ import annotations

import json
import urllib.error
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from kyvvu_engine.io import runner as runner_mod
from kyvvu_engine.io.disk_cache import write_disk_cache
from kyvvu_engine.io.exceptions import KyvvuBlockedError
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


@pytest.fixture(autouse=True)
def _fresh_signals() -> Any:
    """Clear the process-global signal ledger around every test."""
    runner_mod._reset_policy_signals()
    yield
    runner_mod._reset_policy_signals()


@pytest.fixture()
def make_runner() -> Any:
    """Build runners and stop them all afterwards.

    Not tidiness. ``KyvvuRunner`` starts a background refresh thread on the API
    path, and a thread that outlives its test calls ``urllib.request.urlopen``
    inside the *next* test's ``patch`` -- which is how these tests broke
    ``test_policy_resilience.py::test_fetch_url_includes_policy_ttl`` in CI:
    that test read ``mock_open.call_args`` and got a leaked runner's URL
    instead of its own.
    """
    built: list[KyvvuRunner] = []

    def build(**overrides: Any) -> KyvvuRunner:
        runner = KyvvuRunner(_settings(**overrides))
        built.append(runner)
        return runner

    yield build
    for runner in built:
        runner.stop()


def _expire(runner: KyvvuRunner) -> None:
    """Force the next ``evaluate()`` to reload, without a zero TTL.

    ``policy_ttl_seconds=0`` would do it and would also make the background
    refresh thread spin continuously for the life of the process. Clearing the
    load clock is the same instruction to ``_ensure_policies`` with none of
    that.
    """
    with runner._policy_lock:
        runner._policies_loaded_at = None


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


def _blocking(name: str) -> dict[str, Any]:
    """A critical policy that any step not called ``allowed_only`` violates."""
    return {
        "name": name,
        "enforcement_point": "step_execution",
        "rule_type": "field_in_list",
        "params": {"field": "step_name", "values": ["allowed_only"]},
        "severity": "critical",
        "enabled": True,
    }


def _permissive(name: str) -> dict[str, Any]:
    """A policy nothing in these tests violates."""
    return {
        "name": name,
        "enforcement_point": "step_execution",
        "rule_type": "field_not_empty",
        "params": {"field": "step_name"},
        "severity": "low",
        "enabled": True,
    }


def _http_response(policies: list[dict[str, Any]]) -> MagicMock:
    mock = MagicMock()
    mock.read.return_value = json.dumps(policies).encode()
    mock.headers = {}
    mock.__enter__ = lambda s: s
    mock.__exit__ = MagicMock(return_value=False)
    return mock


def _step() -> Behavior:
    return Behavior(
        agent_id="a1",
        task_id="t1",
        kind=ActionKind.step_model,
        verb=None,
        step_name="call_llm",
        input={"prompt": "hi"},
    )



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
    return EvalContext(agent_id="a1", task_id="t1")


class TestColdStartFallback:
    """A first run that cannot reach the API is still governed."""

    def test_a_failed_cold_start_fetch_enforces_the_inline_set(self, make_runner: Any) -> None:
        """The step blocks, from the inline set, with the API unreachable."""
        runner = make_runner(policies=[_blocking("inline-floor")])

        with patch(
            "urllib.request.urlopen", side_effect=urllib.error.URLError("down"),
        ), pytest.raises(KyvvuBlockedError) as blocked:
            runner.evaluate(_open(runner, _step()), _context())

        assert blocked.value.result.action is Action.block
        assert [p.name for p in blocked.value.result.policies if p.violated] == [
            "inline-floor"
        ]

    def test_the_fallback_reports_local_and_stale_rather_than_api(self, make_runner: Any) -> None:
        """An operator is told what is actually enforcing, and that it is not current."""
        runner = make_runner(policies=[_permissive("inline-floor")])

        with patch(
            "urllib.request.urlopen", side_effect=urllib.error.URLError("down"),
        ):
            runner.evaluate(_open(runner, _step()), _context())

        status = runner.policy_status()
        assert status.policy_count == 1
        assert status.source == PolicySourceKind.local.value
        assert status.load_state is PolicyLoadState.stale_cache

    def test_without_an_inline_set_a_failed_cold_start_still_enforces_nothing(
        self, make_runner: Any,
    ) -> None:
        """The counterfactual, so the test above cannot pass for another reason."""
        runner = make_runner()

        with patch(
            "urllib.request.urlopen", side_effect=urllib.error.URLError("down"),
        ):
            with pytest.raises(KyvvuBlockedError, match="no_policies_available"):
                runner.evaluate(_open(runner, _step()), _context())

        assert runner.policy_count() == 0
        assert runner.policy_status().load_state is PolicyLoadState.unavailable

    def test_the_disk_cache_wins_over_the_inline_set(
        self, tmp_path: Any, make_runner: Any,
    ) -> None:
        """The agent's own last answer from the API beats a generic floor."""
        cache = tmp_path / "policies.json"
        write_disk_cache(str(cache), [_permissive("from-disk-cache")])
        runner = make_runner(
            policies=[_blocking("inline-floor")], policy_cache_path=str(cache),
        )

        with patch(
            "urllib.request.urlopen", side_effect=urllib.error.URLError("down"),
        ):
            result = runner.evaluate(_open(runner, _step()), _context())

        assert runner.policy_status().source == PolicySourceKind.disk_cache.value
        assert result.action is Action.allow


class TestReconciliation:
    """A successful fetch replaces the floor; it never unions with it."""

    def test_a_successful_fetch_replaces_a_LOADED_inline_set_rather_than_adding_to_it(
        self, make_runner: Any,
    ) -> None:
        """15 + 15 would be 30. The dedupe is "replace", and it is asserted here.

        The fallback is **actually loaded first** -- by failing the cold-start
        fetch -- and only then does a fetch succeed. An earlier version of this
        test let the first fetch succeed, so the inline set never entered the
        engine and the assertion could not have seen a union even if one
        existed: mutating ``fetch_policies()`` to refuse replacement left every
        test in this file passing.

        The recovering fetch carries the *same policy name* as the floor, which
        is the only key a union could deduplicate on (a bundled copy has no
        ``id``), plus a name the floor does not have.
        """
        runner = make_runner(
            policies=[_blocking("shared-name"), _permissive("floor-only")],
        )

        # 1. Cold start fails -> the floor is what is enforcing.
        with patch(
            "urllib.request.urlopen", side_effect=urllib.error.URLError("down"),
        ), pytest.raises(KyvvuBlockedError):
            runner.evaluate(_open(runner, _step()), _context())
        assert runner.policy_count() == 2
        assert runner.policy_status().source == PolicySourceKind.local.value

        # 2. The platform comes back with a DIVERGENT set.
        _expire(runner)
        with patch(
            "urllib.request.urlopen",
            return_value=_http_response([
                _permissive("shared-name"), _permissive("server-only"),
            ]),
        ):
            result = runner.evaluate(_open(runner, _step()), _context())

        assert runner.policy_count() == 2, "the floor was unioned in, not replaced"
        assert sorted(p.name for p in result.policies) == ["server-only", "shared-name"]
        assert "floor-only" not in {p.name for p in result.policies}
        report = runner.load_report()
        assert (report.offered, report.enforcing) == (2, 2)
        # "shared-name" arrived permissive from the server, so what was a block
        # under the floor is an allow now. That is the replacement, observable.
        assert result.action is Action.allow
        assert runner.policy_status().source == PolicySourceKind.api.value

    def test_an_EMPTY_server_answer_replaces_the_floor_too(self, make_runner: Any) -> None:
        """The sharpest form: the server says "no policies", and that wins.

        A merge would keep enforcing the floor here, which is precisely the
        "an owner cannot remove a baseline policy" failure. The engine must
        end up enforcing nothing and saying so.
        """
        runner = make_runner(policies=[_blocking("inline-floor")])

        with patch(
            "urllib.request.urlopen", side_effect=urllib.error.URLError("down"),
        ), pytest.raises(KyvvuBlockedError):
            runner.evaluate(_open(runner, _step()), _context())
        assert runner.policy_count() == 1

        _expire(runner)
        with patch("urllib.request.urlopen", return_value=_http_response([])):
            result = runner.evaluate(_open(runner, _step()), _context())

        assert runner.policy_count() == 0
        assert result.policies == []
        assert result.action is Action.allow
        assert runner.policy_status().load_state is PolicyLoadState.none_configured

    def test_a_server_set_without_the_floor_does_not_get_the_floor_back(
        self, make_runner: Any,
    ) -> None:
        """Default-on, not a floor: unassigning server-side actually takes effect."""
        runner = make_runner(policies=[_blocking("inline-floor")])

        with patch(
            "urllib.request.urlopen", side_effect=urllib.error.URLError("down"),
        ), pytest.raises(KyvvuBlockedError):
            runner.evaluate(_open(runner, _step()), _context())

        _expire(runner)
        with patch(
            "urllib.request.urlopen",
            return_value=_http_response([_permissive("org-policy")]),
        ):
            result = runner.evaluate(_open(runner, _step()), _context())

        assert [p.name for p in result.policies] == ["org-policy"]
        assert result.action is Action.allow

    def test_a_later_failed_refresh_keeps_the_fetched_set_not_the_floor(
        self, make_runner: Any,
    ) -> None:
        """The fallback is cold-start only: a warm runner keeps what it fetched."""
        runner = make_runner(policies=[_blocking("inline-floor")])

        with patch(
            "urllib.request.urlopen",
            return_value=_http_response([_permissive("org-policy")]),
        ):
            runner.evaluate(_open(runner, _step()), _context())

        _expire(runner)
        with patch(
            "urllib.request.urlopen", side_effect=urllib.error.URLError("down"),
        ):
            result = runner.evaluate(_open(runner, _step()), _context())

        assert [p.name for p in result.policies] == ["org-policy"]
