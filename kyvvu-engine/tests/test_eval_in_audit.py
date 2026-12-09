# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Tests for policy evaluation results attached to the audit trail (Phase 1, audit export)."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from io import StringIO
from typing import Any

import pytest

from kyvvu_engine.io.exceptions import KyvvuBlockedError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import (
    ActionKind,
    Behavior,
    EvalContext,
)
from tests._lifecycle import start_task


def _settings(**overrides: Any) -> KyvvuSettings:
    """Build test settings with an unreachable local platform."""
    defaults: dict[str, Any] = {
        "api_url": "http://127.0.0.1:1",
        "api_key": "KvKey-test",
        "agent_key": "test-agent",
        "log_location": "stdout",
        "sweep_enabled": False,
    }
    defaults.update(overrides)
    return KyvvuSettings(**defaults)


def _runner(policies: list[dict[str, Any]], **kw: Any) -> KyvvuRunner:
    """Build a runner with pre-loaded policies (no network fetch)."""
    runner = KyvvuRunner(settings=_settings(**kw))
    runner._engine.load_policies(policies)
    runner._policies_loaded_at = 1.0  # type: ignore[attr-defined]
    return runner


def _behavior(
    task_id: str = "task-1",
    step_type: ActionKind = ActionKind.step_exec,
    step_name: str = "Bash",
    output: dict[str, Any] | None = None,
) -> Behavior:
    return Behavior(
        agent_id="agent-1",
        task_id=task_id,
        action_id=f"{task_id}:{step_type.value}:{step_name}",
        # A live preflight: KyvvuRunner.evaluate() bounds clock skew.
        timestamp=datetime.now(timezone.utc),
        kind=step_type,
        verb=None,
        step_name=step_name,
        output=output,
    )


def _ctx() -> EvalContext:
    return EvalContext(
        agent_id="agent-1",
        environment="development",
    )


_PASS_POLICY: dict[str, Any] = {
    "id": 1,
    "name": "field_check",
    "enforcement_point": "step_execution",
    "rule_type": "field_not_empty",
    "params": {"field": "step_name"},
    "severity": "medium",
    "enabled": True,
}

_BLOCK_POLICY: dict[str, Any] = {
    "id": 2,
    "name": "require_nonexistent_field",
    "enforcement_point": "step_execution",
    "rule_type": "field_not_empty",
    "params": {"field": "input.this_field_does_not_exist"},
    "severity": "critical",
    "enabled": True,
}


class TestEvalResultAttached:
    """Verify that evaluate() results are attached to recorded steps."""

    def test_eval_result_attached_to_recorded_step(self) -> None:
        runner = _runner([_PASS_POLICY])
        start_task(runner, "task-1", agent_id="agent-1")
        b = _behavior()
        runner.evaluate(b, _ctx())
        recorded = runner.record(b.model_copy(update={"output": {"ok": True}}))

        assert recorded.meta is not None
        assert "kyvvu.eval" in recorded.meta
        eval_data = recorded.meta["kyvvu.eval"]
        assert eval_data["action"] == "allow"
        assert isinstance(eval_data["risk_score"], float)
        assert len(eval_data["policies"]) == 1
        assert eval_data["policies"][0]["name"] == "field_check"
        assert eval_data["policies"][0]["rule_type"] == "field_not_empty"
        assert eval_data["policies"][0]["violated"] is False

    def test_eval_result_not_present_for_unevaluated_step(self) -> None:
        runner = _runner([_PASS_POLICY])
        start_task(runner, "task-1", agent_id="agent-1")
        b = _behavior()
        recorded = runner.record(b.model_copy(update={"output": {"ok": True}}))

        # No evaluate() was called, so no kyvvu.eval in meta
        if recorded.meta is not None:
            assert "kyvvu.eval" not in recorded.meta

    def test_eval_result_for_blocked_step(self) -> None:
        runner = _runner([_BLOCK_POLICY])
        start_task(runner, "task-1", agent_id="agent-1")
        b = _behavior(step_name="Bash")

        with pytest.raises(KyvvuBlockedError) as exc_info:
            runner.evaluate(b, _ctx())

        # D1: the runner records the blocked step itself, with its decision.
        assert exc_info.value.result.recorded_seq is not None
        recorded = runner._engine.get_history("task-1")[-1]
        assert recorded.seq == exc_info.value.result.recorded_seq
        assert recorded.output is not None and recorded.output["status"] == "blocked"
        assert recorded.meta is not None
        eval_data = recorded.meta["kyvvu.eval"]
        assert eval_data["action"] == "block"
        assert any(p["violated"] for p in eval_data["policies"])
        # The caller must not record it again: the action_id is settled.
        with pytest.raises(ValueError, match="already recorded"):
            runner.record(b.model_copy(update={"output": {"blocked": True}}))

    def test_eval_result_in_flushed_payload(self) -> None:
        runner = _runner([_PASS_POLICY], log_location="stdout")
        start_task(runner, "task-1", agent_id="agent-1")
        b = _behavior()
        runner.evaluate(b, _ctx())
        runner.record(b.model_copy(update={"output": {"ok": True}}))

        captured = StringIO()
        old_stdout = sys.stdout
        sys.stdout = captured
        try:
            runner.end_task("task-1")
        finally:
            sys.stdout = old_stdout

        output = captured.getvalue()
        payload = json.loads(output)
        assert payload["steps"][0]["kind"] == "task.start"
        step = payload["steps"][1]
        assert step["meta"] is not None
        assert "kyvvu.eval" in step["meta"]
        assert step["meta"]["kyvvu.eval"]["action"] == "allow"

    def test_eval_result_cleaned_up_on_end_task(self) -> None:
        runner = _runner([_PASS_POLICY])
        start_task(runner, "task-1", agent_id="agent-1")
        b = _behavior()
        runner.evaluate(b, _ctx())
        # Don't call record() — eval result stays stashed

        runner.end_task("task-1")

        # Verify stash is empty
        assert len(runner._eval_results) == 0
