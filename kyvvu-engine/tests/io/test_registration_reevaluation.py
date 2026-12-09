# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""A manifest assigned to a running agent takes effect without re-registration.

The runner holds the registration it last evaluated. A policy load whose
``agent_registration`` policies differ re-evaluates it: warnings become a
registration incident, a block puts the runner in the registration-blocked
state, in which every ``step.*`` is refused (and recorded) until a later
evaluation passes.
"""
from __future__ import annotations

import warnings
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.io.exceptions import KyvvuBlockedError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext
from tests._lifecycle import start_task

AGENT = "agent-1"

# What the client sent at registration: no owner.
AGENT_DATA: dict[str, Any] = {
    "agent_id": AGENT,
    "name": "Mail assistant",
    "purpose": "Drafts replies to customer mail for review",
    "store_metadata": True,
}


def _policy(
    pid: int,
    name: str,
    *,
    enforcement_point: str = "agent_registration",
    field: str = "purpose",
    severity: str = "medium",
) -> dict[str, Any]:
    return {
        "id": pid,
        "name": name,
        "enforcement_point": enforcement_point,
        "rule_type": "field_not_empty",
        "params": {"field": field},
        "severity": severity,
        "enabled": True,
    }


# Set A: a registration policy the payload passes, and a step policy.
SET_A = [
    _policy(1, "purpose required"),
    _policy(2, "step input", enforcement_point="step_execution", field="input.prompt"),
]
OWNER_CRITICAL = _policy(3, "owner required", field="owner_id", severity="critical")
OWNER_HIGH = _policy(3, "owner required", field="owner_id", severity="high")


def _runner() -> KyvvuRunner:
    return KyvvuRunner(settings=KyvvuSettings(
        api_url="http://localhost:8000",
        api_key="KvKey-test",
        agent_key="test-agent",
        log_location=None,
        incident_location="none",
        sweep_enabled=False,
    ))


@pytest.fixture
def runner() -> Any:
    r = _runner()
    yield r
    r.stop()


def _serve(runner: KyvvuRunner, policies: list[dict[str, Any]]) -> None:
    """Make the next fetch answer with *policies* and run it."""
    with patch.object(runner._platform, "_fetch_policy_pages", return_value=(list(policies), None, "")):
        runner.fetch_policies()


def _register(runner: KyvvuRunner, policies: list[dict[str, Any]]) -> None:
    with patch.object(runner._platform, "_fetch_policy_pages", return_value=(list(policies), None, "")):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            runner.evaluate_registration(dict(AGENT_DATA), EvalContext(agent_id=AGENT))


def _step(task_id: str, name: str = "draft_reply") -> Behavior:
    return Behavior(
        agent_id=AGENT,
        task_id=task_id,
        # A live preflight: KyvvuRunner.evaluate() bounds clock skew.
        timestamp=datetime.now(timezone.utc),
        kind=ActionKind.step_model,
        step_name=name,
        input={"prompt": "hello"},
    )


def _ctx(task_id: str) -> EvalContext:
    return EvalContext(agent_id=AGENT, task_id=task_id)


def _run_step(runner: KyvvuRunner, task_id: str) -> Any:
    if not runner.is_task_open(task_id):
        start_task(runner, task_id, agent_id=AGENT)
    return runner.evaluate(_step(task_id), _ctx(task_id))


def test_a_critical_registration_policy_blocks_every_step_until_a_load_clears_it(
    runner: KyvvuRunner,
) -> None:
    _register(runner, SET_A)
    assert _run_step(runner, "t-1").action is Action.allow
    assert runner.policy_status().registration_blocked is False

    _serve(runner, [*SET_A, OWNER_CRITICAL])

    with pytest.raises(KyvvuBlockedError, match="owner required") as exc:
        _run_step(runner, "t-2")
    status = runner.policy_status()
    assert status.registration_blocked is True
    assert status.registration_blocked_by == ["owner required"]

    # Recorded through the engine's own block path, like any other block.
    result = exc.value.result
    assert result.recorded_seq is not None
    recorded = runner._engine.get_history("t-2")[-1]
    assert recorded.output == {"status": "blocked", "error": str(exc.value)}
    assert recorded.meta is not None
    eval_record = recorded.meta["kyvvu.eval"]
    assert eval_record["action"] == "block"
    assert [p["name"] for p in eval_record["policies"]] == ["owner required"]
    assert eval_record["policies"][0]["violation_details"]["enforcement_point"] == (
        "agent_registration"
    )

    # Task boundaries are not refused: the blocked task can still close.
    runner.end_task("t-2")

    _serve(runner, SET_A)
    assert _run_step(runner, "t-3").action is Action.allow
    status = runner.policy_status()
    assert status.registration_blocked is False
    assert status.registration_blocked_by == []


def test_a_high_registration_policy_reports_an_incident_and_steps_continue(
    runner: KyvvuRunner,
) -> None:
    _register(runner, SET_A)
    incidents: list[dict[str, Any]] = []
    with patch.object(runner, "report_incident", side_effect=incidents.append):
        _serve(runner, [*SET_A, OWNER_HIGH])
        assert _run_step(runner, "t-1").action is Action.allow

    assert len(incidents) == 1
    incident = incidents[0]
    assert incident["enforcement_point"] == "agent_registration"
    assert incident["action"] == "warn"
    assert [v["policy_name"] for v in incident["violations"]] == ["owner required"]
    assert runner.policy_status().registration_blocked is False


@pytest.mark.filterwarnings("ignore::UserWarning")
def test_no_reevaluation_on_first_load_or_an_unchanged_set(runner: KyvvuRunner) -> None:
    engine_eval = MagicMock(wraps=runner._engine.evaluate_registration)
    with patch.object(runner._engine, "evaluate_registration", engine_eval):
        _register(runner, SET_A)
        assert engine_eval.call_count == 1  # register_agent's own evaluation
        _run_step(runner, "t-1")
        assert engine_eval.call_count == 1

        _serve(runner, SET_A)
        _run_step(runner, "t-2")
        assert engine_eval.call_count == 1

        # The same registration policies in another order, and a changed step
        # policy, leave the registration policies as they were.
        changed_step = _policy(
            2, "step input", enforcement_point="step_execution", field="input.other",
        )
        _serve(runner, [changed_step, SET_A[0]])
        _run_step(runner, "t-3")
        assert engine_eval.call_count == 1

        _serve(runner, [*SET_A, OWNER_HIGH])
        _run_step(runner, "t-4")
        assert engine_eval.call_count == 2

        # A severity change is a change.
        _serve(runner, [*SET_A, OWNER_CRITICAL])
        with pytest.raises(KyvvuBlockedError):
            _run_step(runner, "t-5")
        assert engine_eval.call_count == 3


def test_no_reevaluation_without_a_held_registration(runner: KyvvuRunner) -> None:
    engine_eval = MagicMock(wraps=runner._engine.evaluate_registration)
    with patch.object(runner._engine, "evaluate_registration", engine_eval):
        _serve(runner, SET_A)
        _run_step(runner, "t-1")
        _serve(runner, [*SET_A, OWNER_CRITICAL])
        assert _run_step(runner, "t-2").action is Action.allow
    engine_eval.assert_not_called()
    assert runner.policy_status().registration_blocked is False


def test_a_blocked_registration_at_register_time_blocks_steps_until_re_registered(
    runner: KyvvuRunner,
) -> None:
    with pytest.raises(KyvvuBlockedError, match="owner required"):
        _register(runner, [*SET_A, OWNER_CRITICAL])
    assert runner.policy_status().registration_blocked_by == ["owner required"]
    with pytest.raises(KyvvuBlockedError, match="owner required"):
        _run_step(runner, "t-1")

    runner.evaluate_registration(
        {**AGENT_DATA, "owner_id": "ops@example.com"}, EvalContext(agent_id=AGENT),
    )
    assert runner.policy_status().registration_blocked is False
    assert _run_step(runner, "t-2").action is Action.allow


def test_re_registering_does_not_first_re_evaluate_the_old_payload(
    runner: KyvvuRunner,
) -> None:
    _register(runner, SET_A)
    engine_eval = MagicMock(wraps=runner._engine.evaluate_registration)
    with patch.object(runner._engine, "evaluate_registration", engine_eval):
        # The TTL has expired, so this registration's own load is a change.
        runner._policies_loaded_at = None
        with pytest.raises(KyvvuBlockedError):
            _register(runner, [*SET_A, OWNER_CRITICAL])
    assert engine_eval.call_count == 1


def _drive_refresh_loop(runner: KyvvuRunner, stop: MagicMock) -> None:
    """Run the refresh loop on this thread for as many rounds as *stop* allows.

    The real stop event is put back afterwards so that ``runner.stop()`` can
    still end the background refresh thread the registration started.
    """
    real_stop = runner._refresh_stop
    runner._refresh_stop = stop
    try:
        runner._refresh_loop()
    finally:
        runner._refresh_stop = real_stop


def test_a_failing_reevaluation_never_raises_out_of_the_refresh_loop(
    runner: KyvvuRunner,
) -> None:
    _register(runner, SET_A)
    stop = MagicMock()
    stop.wait.side_effect = [False, False, True]
    with (
        patch.object(
            runner._platform, "_fetch_policy_pages",
            side_effect=[([*SET_A, OWNER_CRITICAL], None, ""), OSError("platform down")],
        ),
        patch.object(
            runner._engine, "evaluate_registration", side_effect=RuntimeError("boom"),
        ),
    ):
        _drive_refresh_loop(runner, stop)  # must return, not raise

    # The failed re-evaluation left the previous outcome in effect, and the
    # failed fetch is tolerated as before.
    status = runner.policy_status()
    assert status.registration_blocked is False
    assert status.load_state.value == "stale_cache"


def test_the_refresh_loop_applies_a_changed_registration_set(runner: KyvvuRunner) -> None:
    _register(runner, SET_A)
    stop = MagicMock()
    stop.wait.side_effect = [False, True]
    with patch.object(
        runner._platform, "_fetch_policy_pages", return_value=([*SET_A, OWNER_CRITICAL], None, ""),
    ):
        _drive_refresh_loop(runner, stop)
    assert runner.policy_status().registration_blocked_by == ["owner required"]


def test_load_policies_reevaluates_a_held_registration(runner: KyvvuRunner) -> None:
    _register(runner, SET_A)
    status = runner.load_policies([*SET_A, OWNER_CRITICAL])
    assert status.registration_blocked is True


def test_registration_digest_covers_what_decides_the_outcome() -> None:
    def digest(policies: list[dict[str, Any]]) -> str:
        engine = PolicyEngine()
        engine.load_policies(policies)
        return engine.registration_policy_digest()

    base = digest(SET_A)
    assert digest(list(reversed(SET_A))) == base
    assert digest([SET_A[0]]) == base  # step policies are not covered
    assert digest([{**SET_A[0], "severity": "critical"}, SET_A[1]]) != base
    assert digest([{**SET_A[0], "enabled": False}, SET_A[1]]) != base
    assert digest([{**SET_A[0], "params": {"field": "owner_id"}}, SET_A[1]]) != base
    assert digest([{**SET_A[0], "id": 9}, SET_A[1]]) != base
