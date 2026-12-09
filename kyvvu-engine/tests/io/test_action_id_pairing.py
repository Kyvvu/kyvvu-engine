"""Action IDs keep a step's policy decision attached to its own outcome."""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Any

import pytest

from kyvvu_engine.io.exceptions import KyvvuBlockedError, KyvvuConfigError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext
from tests._lifecycle import start_task


def _runner(
    policies: list[dict[str, Any]] | None = None, *, fail_mode: str = "open",
    open_task: bool = True,
) -> KyvvuRunner:
    runner = KyvvuRunner(settings=KyvvuSettings(
        api_url="http://localhost:9999",
        api_key="KvKey-test",
        agent_key="test-agent",
        log_location=None,
        incident_location=None,
        sweep_enabled=False,
        fail_mode=fail_mode,
    ))
    runner._engine.load_policies(policies or [])
    runner._policies_loaded_at = time.monotonic()
    if open_task:
        start_task(runner, "task-1", agent_id="agent-1")
    return runner


def _step(**changes: Any) -> Behavior:
    fields: dict[str, Any] = {
        "agent_id": "agent-1",
        "task_id": "task-1",
        # A live preflight: KyvvuRunner.evaluate() bounds clock skew.
        "timestamp": datetime.now(timezone.utc),
        "kind": ActionKind.step_exec,
        "step_name": "Bash",
    }
    fields.update(changes)
    return Behavior(**fields)


def _context() -> EvalContext:
    return EvalContext(agent_id="agent-1", task_id="task-1", environment="development")


class TestActionIdPairing:
    def test_caller_supplied_action_id_survives_evaluation_and_serialization(self) -> None:
        intended = _step(action_id="tool-use-17")

        result = _runner().evaluate(intended, _context())

        assert result.action_id == "tool-use-17"
        assert intended.model_dump(mode="json")["action_id"] == "tool-use-17"

    def test_evaluation_generates_a_distinct_uuid4_hex_id_for_each_call(self) -> None:
        runner = _runner()
        intended = _step()

        first = runner.evaluate(intended, _context())
        second = runner.evaluate(intended, _context())

        assert re.fullmatch(r"[0-9a-f]{12}4[0-9a-f]{19}", first.action_id)
        assert re.fullmatch(r"[0-9a-f]{12}4[0-9a-f]{19}", second.action_id)
        assert first.action_id != second.action_id

    def test_reverse_completion_keeps_each_identical_steps_own_evaluation(self) -> None:
        runner = _runner([{
            "id": 1,
            "name": "safe-target",
            "enforcement_point": "step_execution",
            "rule_type": "field_matches_regex",
            "params": {"field": "properties.target.host", "pattern": "^safe$"},
            "severity": "high",
            "enabled": True,
        }])
        allowed = _step(action_id="action-allow", properties={"target": {"host": "safe"}})
        warned = _step(action_id="action-warn", properties={"target": {"host": "other"}})

        allow_result = runner.evaluate(allowed, _context())
        with pytest.warns(UserWarning):
            warn_result = runner.evaluate(warned, _context())
        assert allow_result.action == Action.allow
        assert warn_result.action == Action.warn

        recorded_warn = runner.record(warned.model_copy(update={"output": {"status": "success"}}))
        recorded_allow = runner.record(allowed.model_copy(update={"output": {"status": "success"}}))

        assert recorded_warn.action_id == "action-warn"
        assert recorded_allow.action_id == "action-allow"
        assert recorded_warn.meta is not None
        assert recorded_allow.meta is not None
        assert recorded_warn.meta["kyvvu.eval"]["action"] == "warn"
        assert recorded_allow.meta["kyvvu.eval"]["action"] == "allow"

    def test_step_outcomes_require_an_action_id_but_task_markers_do_not(self) -> None:
        runner = _runner(open_task=False)

        with pytest.raises((ValueError, KyvvuConfigError)):
            runner.record(_step(output={"status": "success"}))

        marker = _step(kind=ActionKind.task_start, step_name="start")
        assert runner.record(marker).seq == 1

    def test_blocked_evaluation_returns_its_action_id_for_the_denied_outcome(self) -> None:
        runner = _runner([{
            "id": 2,
            "name": "required-field",
            "enforcement_point": "step_execution",
            "rule_type": "field_not_empty",
            "params": {"field": "input.missing_field"},
            "severity": "critical",
            "enabled": True,
        }])
        intended = _step(action_id="denied-42")

        with pytest.raises(KyvvuBlockedError) as caught:
            runner.evaluate(intended, _context())

        assert caught.value.result.action_id == "denied-42"
        # D1: the runner recorded the denied outcome itself, with its decision.
        assert caught.value.result.recorded_seq is not None
        recorded = runner._engine.get_history("task-1")[-1]
        assert recorded.seq == caught.value.result.recorded_seq
        assert recorded.action_id == "denied-42"
        assert recorded.output is not None and recorded.output["status"] == "blocked"
        assert recorded.meta is not None
        assert recorded.meta["kyvvu.eval"]["action"] == "block"
        with pytest.raises(ValueError, match="already recorded"):
            runner.record(intended.model_copy(update={"output": {"status": "blocked"}}))

    @pytest.mark.parametrize(
        "supplied_id", [None, "external-42"], ids=["generated", "caller-supplied"],
    )
    def test_fail_closed_without_policies_returns_an_action_id(
        self, supplied_id: str | None,
    ) -> None:
        runner = _runner(fail_mode="closed")
        intended = _step(**({"action_id": supplied_id} if supplied_id is not None else {}))

        with pytest.raises(KyvvuBlockedError) as caught:
            runner.evaluate(intended, _context())

        result = caught.value.result
        assert result.action == Action.block
        assert result.policies[0].name == "no_policies_available"
        # A fail-closed block is recorded like any other block (D1).
        assert result.recorded_seq is not None
        assert runner._engine.get_history("task-1")[-1].action_id == result.action_id
        if supplied_id is None:
            assert re.fullmatch(r"[0-9a-f]{12}4[0-9a-f]{19}", result.action_id)
        else:
            assert result.action_id == supplied_id

    def test_step_with_unknown_action_id_records_as_an_already_settled_outcome(self) -> None:
        runner = _runner()

        recorded = runner.record(_step(action_id="history-replay-42", output={"status": "success"}))

        assert recorded.action_id == "history-replay-42"
        assert recorded.meta is None or "kyvvu.eval" not in recorded.meta
