# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Fail closed only when a policy source cannot provide a usable set."""
from __future__ import annotations

import urllib.error
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from kyvvu_engine.io.exceptions import KyvvuBlockedError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import (
    Action,
    ActionKind,
    Behavior,
    EvalContext,
    PolicyLoadState,
    Verb,
)
from tests._lifecycle import start_task


@pytest.fixture()
def runner_factory(tmp_path: Any) -> Any:
    runners: list[KyvvuRunner] = []

    def build(
        *,
        fail_mode: str | None = None,
        policies: list[dict[str, Any]] | None = None,
        api_source: bool = False,
    ) -> KyvvuRunner:
        options: dict[str, Any] = {
            "api_url": "",
            "api_key": None,
            "agent_key": None,
            "policy_cache_path": str(tmp_path / "missing-policies.json"),
            "log_location": "none",
            "incident_location": "none",
            "sweep_enabled": False,
        }
        if fail_mode is not None:
            options["fail_mode"] = fail_mode
        if policies is not None:
            options["policies"] = policies
        if api_source:
            options.update(
                api_url="http://localhost:8000",
                api_key="KvKey-test",
                agent_key="test-agent",
            )
        runner = KyvvuRunner(settings=KyvvuSettings(**options))
        runners.append(runner)
        return runner

    yield build
    for runner in runners:
        runner.stop()


def _behavior(kind: ActionKind) -> Behavior:
    verb = Verb.GET if kind in {
        ActionKind.step_resource,
        ActionKind.step_message,
        ActionKind.step_self,
        ActionKind.step_credential,
    } else None
    return Behavior(
        agent_id="agent-1",
        task_id="task-1",
        kind=kind,
        verb=verb,
        step_name=kind.value,
        properties={},
        input={} if kind.value.startswith("step.") else None,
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
    return EvalContext(agent_id="agent-1", task_id="task-1", environment="development")


class TestPolicyLoadFailureMode:
    def test_settings_default_to_closed_when_no_override_is_supplied(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("KV_POLICY_FAIL_MODE", raising=False)
        assert KyvvuSettings().fail_mode == "closed"

    @pytest.mark.parametrize(
        "kind",
        [
            ActionKind.step_resource,
            ActionKind.step_message,
            ActionKind.step_self,
            ActionKind.step_model,
            ActionKind.step_credential,
            ActionKind.step_exec,
            ActionKind.step_gate,
            ActionKind.step_unknown,
        ],
    )
    def test_unavailable_policies_block_steps_with_a_named_reason(
        self, runner_factory: Any, kind: ActionKind
    ) -> None:
        runner = runner_factory(fail_mode="closed")

        with pytest.raises(KyvvuBlockedError, match="no_policies_available") as excinfo:
            runner.evaluate(_open(runner, _behavior(kind)), _context())

        assert runner.policy_status().load_state is PolicyLoadState.unavailable
        assert excinfo.value.result.action is Action.block
        assert any(
            policy.name == "no_policies_available" and policy.violated
            for policy in excinfo.value.result.policies
        )

    @pytest.mark.parametrize(
        "kind",
        [
            ActionKind.task_start,
            ActionKind.task_end,
            ActionKind.task_error,
            ActionKind.task_idle,
        ],
    )
    def test_task_boundary_markers_are_allowed_when_policies_are_unavailable(
        self, runner_factory: Any, kind: ActionKind
    ) -> None:
        runner = runner_factory(fail_mode="closed")

        result = runner.evaluate(_open(runner, _behavior(kind)), _context())

        assert runner.policy_status().load_state is PolicyLoadState.unavailable
        assert result.action is Action.allow

    def test_an_empty_assigned_policy_set_allows_steps_in_closed_mode(
        self, runner_factory: Any
    ) -> None:
        runner = runner_factory(fail_mode="closed", policies=[])

        result = runner.evaluate(_open(runner, _behavior(ActionKind.step_model)), _context())

        assert runner.policy_status().load_state is PolicyLoadState.none_configured
        assert result.action is Action.allow

    def test_an_empty_api_policy_response_allows_steps_in_closed_mode(
        self, runner_factory: Any
    ) -> None:
        runner = runner_factory(fail_mode="closed", api_source=True)
        response = MagicMock()
        response.read.return_value = b"[]"
        response.headers = {}
        response.__enter__.return_value = response

        with patch("urllib.request.urlopen", return_value=response):
            result = runner.evaluate(_open(runner, _behavior(ActionKind.step_model)), _context())

        assert runner.policy_status().load_state is PolicyLoadState.none_configured
        assert result.action is Action.allow

    def test_failed_api_fetch_without_a_usable_cache_blocks_steps(
        self, monkeypatch: pytest.MonkeyPatch, runner_factory: Any
    ) -> None:
        monkeypatch.delenv("KV_POLICY_FAIL_MODE", raising=False)
        runner = runner_factory(api_source=True)

        with patch(
            "urllib.request.urlopen",
            side_effect=urllib.error.URLError("connection refused"),
        ):
            with pytest.raises(KyvvuBlockedError, match="no_policies_available") as excinfo:
                runner.evaluate(_open(runner, _behavior(ActionKind.step_model)), _context())

        assert runner.policy_status().load_state is PolicyLoadState.unavailable
        assert excinfo.value.result.action is Action.block
        assert any(
            policy.name == "no_policies_available" and policy.violated
            for policy in excinfo.value.result.policies
        )

    def test_environment_override_to_open_allows_steps_when_policies_are_unavailable(
        self, monkeypatch: pytest.MonkeyPatch, runner_factory: Any
    ) -> None:
        monkeypatch.setenv("KV_POLICY_FAIL_MODE", "open")
        runner = runner_factory()

        result = runner.evaluate(_open(runner, _behavior(ActionKind.step_model)), _context())

        assert runner.settings.fail_mode == "open"
        assert runner.policy_status().load_state is PolicyLoadState.unavailable
        assert result.action is Action.allow
