"""Round-3 chain-v2 contract: D1, task lifecycle, I-JSON gaps, delivery.

Each test pins one behavior the 1.0 freeze relies on:

- D1: the engine records a blocked ``step.*`` behavior itself, with
  ``kyvvu.eval``, and a caller's second record of it is refused.
- Lifecycle: no write before ``task.start``, none after a recorded
  ``task.end``/``task.error`` except ``end_task()``, one ``task.start`` per
  task, and ``PolicyEngine`` remembers closed ids.
- I-JSON: intents, policy strings, ``violation_details``, ``risk_score`` and
  every exported record.
"""

from __future__ import annotations

import json
import math
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import kyvvu_engine
from kyvvu_engine import (
    Action,
    ActionKind,
    Behavior,
    EvalContext,
    EvalResult,
    KyvvuBlockedError,
    KyvvuRunner,
    KyvvuSettings,
    PolicyEngine,
    PolicyLoadError,
    PolicyResult,
    ReportStatus,
    TaskClosedError,
    TaskStateError,
    UnresolvedPath,
    blocked_step,
    build_step_dicts,
)
from kyvvu_engine.io.dispatch import ReportDispatcher
from kyvvu_engine.io.exporters.file import FileExporter
from kyvvu_engine.io.exporters.http import HttpExporter
from kyvvu_engine.io.exporters.incident import FileIncidentExporter, HttpIncidentExporter
from kyvvu_engine.rules import PolicyRule
from kyvvu_engine.serve.deps import set_runner
from kyvvu_engine.serve.routes import router
from tests._lifecycle import start_task

AGENT = "agent-r3"
TASK = "task-r3"

GATE_BEFORE_EXEC = {
    "id": 1,
    "name": "exec needs a gate",
    "rule_type": "step_requires_gate",
    "params": {"target_kinds": ["step.exec"]},
    "severity": "critical",
    "enforcement_point": "step_execution",
}
GATE_BEFORE_GATE = {**GATE_BEFORE_EXEC, "id": 2, "name": "gate needs a gate",
                    "params": {"target_kinds": ["step.gate"]}}


def _runner(*policies: dict[str, Any], **overrides: Any) -> KyvvuRunner:
    settings: dict[str, Any] = {
        "policies": list(policies),
        "log_location": "none",
        "incident_location": "none",
        "sweep_enabled": False,
        **overrides,
    }
    return KyvvuRunner(settings=KyvvuSettings(**settings))


def _ctx() -> EvalContext:
    return EvalContext(agent_id=AGENT, task_id=TASK)


def _step(kind: ActionKind = ActionKind.step_exec, **fields: Any) -> Behavior:
    return Behavior(agent_id=AGENT, task_id=TASK, kind=kind, step_name=fields.pop("step_name", "run"),
                    **fields)


def _boundary(kind: ActionKind) -> Behavior:
    return Behavior(agent_id=AGENT, task_id=TASK, kind=kind, step_name=kind.value)


# ---------------------------------------------------------------------------
# D1: the engine records blocked steps
# ---------------------------------------------------------------------------


class TestBlockedStepsAreRecordedByTheEngine:
    def test_runner_records_the_block_with_its_decision(self) -> None:
        runner = _runner(GATE_BEFORE_EXEC)
        start_task(runner, TASK, AGENT)
        with pytest.raises(KyvvuBlockedError) as caught:
            runner.evaluate(_step(input={"cmd": "ls"}), _ctx())
        result = caught.value.result
        recorded = runner._engine.get_history(TASK)[-1]
        assert result.recorded_seq == recorded.seq
        assert recorded.action_id == result.action_id
        assert recorded.output == {"status": "blocked", "error": str(caught.value)}
        assert recorded.meta is not None
        assert recorded.meta["kyvvu.eval"]["action"] == "block"

    def test_a_second_record_of_the_blocked_action_id_is_a_duplicate(self) -> None:
        runner = _runner(GATE_BEFORE_EXEC)
        start_task(runner, TASK, AGENT)
        with pytest.raises(KyvvuBlockedError) as caught:
            runner.evaluate(_step(), _ctx())
        again = blocked_step(_step(), caught.value.result)
        with pytest.raises(ValueError, match="already recorded"):
            runner.record(again)

    def test_a_blocked_gate_records_a_deny_decision(self) -> None:
        runner = _runner(GATE_BEFORE_GATE)
        start_task(runner, TASK, AGENT)
        with pytest.raises(KyvvuBlockedError):
            runner.evaluate(_step(ActionKind.step_gate, properties={"kind": "human"}), _ctx())
        assert runner._engine.get_history(TASK)[-1].output["decision"] == "deny"  # type: ignore[index]

    def test_a_fail_closed_block_is_recorded_too(self) -> None:
        runner = _runner(api_url="http://127.0.0.1:9", api_key="KvKey-x", agent_key="k",
                         policies=None, fail_mode="closed", http_timeout_seconds=1)
        start_task(runner, TASK, AGENT)
        with pytest.raises(KyvvuBlockedError) as caught:
            runner.evaluate(_step(), _ctx())
        assert caught.value.result.recorded_seq is not None
        assert runner._engine.get_history(TASK)[-1].output["status"] == "blocked"  # type: ignore[index]

    def test_a_blocked_task_start_is_not_recorded(self) -> None:
        blocks_starts = {**GATE_BEFORE_EXEC, "params": {"target_kinds": ["task.start"]}}
        runner = _runner(blocks_starts)
        with pytest.raises(KyvvuBlockedError) as caught:
            runner.evaluate(_boundary(ActionKind.task_start), _ctx())
        assert caught.value.result.recorded_seq is None
        assert caught.value.result.action_id is None
        assert runner._engine.get_history(TASK) == []

    def test_the_builder_refuses_a_boundary(self) -> None:
        with pytest.raises(ValueError, match="boundary"):
            blocked_step(_boundary(ActionKind.task_end), EvalResult(action=Action.block))

    def test_policy_engine_evaluate_and_record_records_a_block(self) -> None:
        engine = PolicyEngine()
        engine.load_policies([GATE_BEFORE_EXEC])
        result = engine.evaluate_and_record(_step(action_id="a1"), _ctx(), output={"ok": True})
        assert result.action is Action.block
        recorded = engine.get_history(TASK)[-1]
        assert result.recorded_seq == recorded.seq
        assert recorded.output["status"] == "blocked"  # type: ignore[index]
        assert recorded.meta["kyvvu.eval"]["action"] == "block"  # type: ignore[index]

    def test_pure_evaluate_and_explain_record_nothing(self) -> None:
        engine = PolicyEngine()
        engine.load_policies([GATE_BEFORE_EXEC])
        engine.evaluate(_step(), _ctx())
        engine.explain(_step(), _ctx())
        assert engine.get_history(TASK) == []
        assert engine.get_open_intents(TASK) == []

    def test_the_sidecar_returns_the_recorded_seq(self) -> None:
        runner = _runner(GATE_BEFORE_EXEC)
        set_runner(runner)
        app = FastAPI()
        app.include_router(router)
        client = TestClient(app)
        start = _boundary(ActionKind.task_start).model_dump(mode="json")
        assert client.post("/record", json={"step": start}).status_code == 200
        body = client.post("/evaluate", json={
            "intended": _step().model_dump(mode="json", exclude_none=True),
            "context": {"agent_id": AGENT, "task_id": TASK},
        }).json()
        assert body["blocked"] is True
        assert isinstance(body["recorded_seq"], int)
        again = {**_step().model_dump(mode="json"), "action_id": body["action_id"],
                 "output": {"status": "blocked"}}
        assert client.post("/record", json={"step": again}).status_code == 422


# ---------------------------------------------------------------------------
# Task lifecycle
# ---------------------------------------------------------------------------


class TestRunnerLifecycle:
    def test_no_write_before_task_start(self) -> None:
        runner = _runner()
        with pytest.raises(TaskStateError, match="not open"):
            runner.evaluate(_step(), _ctx())
        with pytest.raises(TaskStateError, match="not open"):
            runner.record(_step(action_id="a", output={}))
        with pytest.raises(TaskStateError, match="not open"):
            runner.restore_intent(_step(action_id="a"))

    def test_a_refused_write_does_not_poison_the_task_id(self) -> None:
        runner = _runner(task_max_age_seconds=0)
        with pytest.raises(TaskStateError):
            runner.evaluate(_step(), _ctx())
        assert runner.sweep_stale_tasks(max_age_seconds=0) == 0
        start_task(runner, TASK, AGENT)

    def test_a_second_task_start_is_refused(self) -> None:
        runner = _runner()
        start_task(runner, TASK, AGENT)
        with pytest.raises(TaskStateError, match="already started"):
            start_task(runner, TASK, AGENT)
        with pytest.raises(TaskStateError, match="already started"):
            runner.evaluate(_boundary(ActionKind.task_start), _ctx())

    @pytest.mark.parametrize("closing", [ActionKind.task_end, ActionKind.task_error])
    def test_a_recorded_closing_boundary_refuses_every_write_but_end_task(
        self, closing: ActionKind
    ) -> None:
        runner = _runner()
        start_task(runner, TASK, AGENT)
        runner.record(_boundary(closing))
        assert runner.is_task_closed(TASK)
        assert runner.is_task_open(TASK)
        with pytest.raises(TaskClosedError, match="closing"):
            runner.record(_step(action_id="late", output={}))
        with pytest.raises(TaskClosedError, match="closing"):
            runner.evaluate(_step(), _ctx())
        with pytest.raises(TaskClosedError, match="closing"):
            runner.restore_intent(_step(action_id="late"))
        runner.end_task(TASK)
        assert not runner.is_task_open(TASK)
        with pytest.raises(TaskClosedError, match="already ended"):
            runner.record(_boundary(ActionKind.task_start))

    def test_restore_task_opens_a_task_for_replay(self) -> None:
        runner = _runner(GATE_BEFORE_EXEC)
        runner.restore_task(TASK, AGENT)
        assert runner.is_task_open(TASK)
        runner.record(_step(ActionKind.step_gate, action_id="g1", output={"decision": "pass"},
                            properties={"kind": "human"}))
        runner.restore_intent(_step(ActionKind.step_resource, verb="GET", action_id="r1"))
        assert runner.evaluate(_step(), _ctx()).action is Action.allow
        with pytest.raises(TaskStateError, match="already started"):
            runner.record(_boundary(ActionKind.task_start))
        with pytest.raises(TaskStateError, match="already started"):
            runner.restore_task(TASK, AGENT)

    def test_restore_task_refuses_a_closed_task(self) -> None:
        runner = _runner()
        start_task(runner, TASK, AGENT)
        runner.end_task(TASK)
        with pytest.raises(TaskClosedError):
            runner.restore_task(TASK, AGENT)


class TestPolicyEngineLifecycle:
    def test_end_task_remembers_the_closed_id(self) -> None:
        engine = PolicyEngine()
        engine.record(_step(action_id="a", output={}))
        engine.end_task(TASK)
        assert engine.is_task_closed(TASK)
        with pytest.raises(TaskClosedError):
            engine.record(_step(action_id="b", output={}))
        with pytest.raises(TaskClosedError):
            engine.register_intent(_step(action_id="c"))

    def test_a_recorded_task_end_closes_the_task(self) -> None:
        engine = PolicyEngine()
        engine.record(_boundary(ActionKind.task_start))
        engine.record(_boundary(ActionKind.task_end))
        with pytest.raises(TaskClosedError, match="closing"):
            engine.record(_step(action_id="late", output={}))
        engine.end_task(TASK)

    def test_a_second_task_start_is_refused(self) -> None:
        engine = PolicyEngine()
        engine.record(_boundary(ActionKind.task_start))
        with pytest.raises(TaskStateError):
            engine.record(_boundary(ActionKind.task_start))


# ---------------------------------------------------------------------------
# I-JSON gaps
# ---------------------------------------------------------------------------


class TestIJsonGaps:
    def test_evaluate_refuses_a_nan_intent_built_with_model_copy(self) -> None:
        runner = _runner()
        start_task(runner, TASK, AGENT)
        bad = _step().model_copy(update={"input": {"x": math.nan}})
        with pytest.raises(ValueError, match="NaN"):
            runner.evaluate(bad, _ctx())
        assert runner._engine.get_open_intents(TASK) == []

    def test_restore_intent_checks_payloads_and_reserved_meta(self) -> None:
        runner = _runner()
        start_task(runner, TASK, AGENT)
        with pytest.raises(ValueError, match="NaN"):
            runner.restore_intent(_step(action_id="a").model_copy(update={"input": {"x": math.nan}}))
        with pytest.raises(ValueError, match="reserved"):
            runner.restore_intent(_step(action_id="b", meta={"kyvvu.eval": {}}))

    @pytest.mark.parametrize("field", ["name", "manifest_name", "severity"])
    def test_policy_strings_must_be_ijson_at_load(self, field: str) -> None:
        policy = {**GATE_BEFORE_EXEC, field: "bad \ud800"}
        with pytest.raises(PolicyLoadError):
            PolicyEngine().load_policies([policy])

    def test_policy_ids_must_be_within_the_ijson_range(self) -> None:
        with pytest.raises(PolicyLoadError):
            PolicyEngine().load_policies([{**GATE_BEFORE_EXEC, "id": 2**53}])

    def test_risk_score_must_be_finite(self) -> None:
        with pytest.raises(ValueError):
            EvalResult(risk_score=math.nan)

    def test_policy_result_details_must_be_ijson(self) -> None:
        with pytest.raises(ValueError):
            PolicyResult(policy_id=1, name="p", severity="low", violated=True,
                         violation_details={"v": (1, 2)})

    def test_a_rule_returning_non_ijson_details_still_violates(self) -> None:
        @PolicyRule.register(
            name="_test_tuple_details_rule",
            description="Reports details that are not I-JSON",
            params_schema={},
            enforcement_points=["step_execution"],
        )
        def _tuple_details(data: Any, params: Any, context: Any) -> bool:
            context.last_violation_details = {"value": (1, 2)}
            return False

        engine = PolicyEngine()
        engine.load_policies([{"id": 7, "name": "tuple", "rule_type": "_test_tuple_details_rule",
                               "params": {}, "severity": "low",
                               "enforcement_point": "step_execution"}])
        details = engine.evaluate(_step(), _ctx()).policies[0].violation_details
        assert details is not None and "not I-JSON" in details["error"]

    def test_a_failed_record_keeps_the_decision_for_a_retry(self) -> None:
        runner = _runner()
        start_task(runner, TASK, AGENT)
        result = runner.evaluate(_step(), _ctx())
        intended = _step(action_id=result.action_id)
        with pytest.raises(ValueError, match="NaN"):
            runner.record(intended.model_copy(update={"output": {"x": math.nan}}))
        recorded = runner.record(intended.model_copy(update={"output": {"x": 1}}))
        assert recorded.meta is not None and "kyvvu.eval" in recorded.meta


class TestExportersCheckIJson:
    def test_http_exporter_drops_a_tuple_without_sending(self) -> None:
        from tests._report_client import report_client
        url = "http://x/api/v1/logs/batch"
        with patch.object(urllib.request, "urlopen") as urlopen:
            ok = HttpExporter(url, client=report_client(url)).export_task(
                AGENT, TASK, [{"kind": "step.exec", "input": (1, 2)}]
            )
        assert ok is False
        urlopen.assert_not_called()

    @pytest.mark.parametrize("bad", [(1, 2), 2**53, "\ud800"])
    def test_file_exporter_writes_nothing_for_a_non_ijson_batch(self, tmp_path: Path, bad: Any) -> None:
        path = tmp_path / "t.jsonl"
        steps = [{"kind": "task.start"}, {"kind": "step.exec", "input": {"v": bad}}]
        assert FileExporter(path).export_task(AGENT, TASK, steps) is False
        assert not path.exists() or path.read_text() == ""

    def test_incident_exporter_drops_a_big_int(self, tmp_path: Path) -> None:
        path = tmp_path / "i.jsonl"
        FileIncidentExporter(path).export_incident({"risk_score": 2**60})
        assert not path.exists() or path.read_text() == ""

    def test_report_incident_drops_a_non_ijson_payload_before_any_sink(self) -> None:
        runner = _runner(incident_location="stdout")
        sink = MagicMock(runs_inline=True)
        runner._incident_exporter = sink
        runner.report_incident({"violations": [("not", "a list")]})
        sink.export_incident.assert_not_called()

    def test_http_incident_exporter_sends_wire_version_and_user_agent(self) -> None:
        from tests._report_client import report_client
        url = "http://x/api/v1/incidents"
        response = MagicMock(status=201)
        response.read.return_value = b"{}"
        response.__enter__.return_value = response
        with patch.object(urllib.request, "urlopen", return_value=response) as urlopen:
            HttpIncidentExporter(url, client=report_client(url)).export_incident({"a": 1})
        request = urlopen.call_args.args[0]
        assert request.get_header("X-kyvvu-wire-version") == "1"
        assert request.get_header("User-agent") == f"kyvvu-engine/{kyvvu_engine.__version__}"


# ---------------------------------------------------------------------------
# Delivery accounting, frozen result types, sweeper, registration incidents
# ---------------------------------------------------------------------------


def test_a_job_returning_false_counts_as_failed() -> None:
    dispatcher = ReportDispatcher(4)
    dispatcher.submit(lambda: False)
    dispatcher.submit(lambda: True)
    dispatcher.submit(lambda: None)
    assert dispatcher.flush(5)
    status = dispatcher.status()
    assert (status.failed, status.delivered) == (1, 2)
    dispatcher.stop()


@pytest.mark.parametrize("cls", [ReportStatus, UnresolvedPath])
def test_result_dataclasses_are_frozen_and_keyword_only(cls: type) -> None:
    fields = {f: 0 for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
    instance = cls(**fields)
    with pytest.raises(TypeError):
        cls(*fields.values())
    with pytest.raises(AttributeError):
        setattr(instance, next(iter(fields)), 1)


def test_sweeper_marks_expiry_with_a_non_terminal_task_idle() -> None:
    captured: list[list[dict[str, Any]]] = []
    runner = _runner(log_location="stdout", task_max_age_seconds=10)
    with patch.object(runner._exporters[0], "export_task",
                      side_effect=lambda _a, _t, steps: captured.append(steps)):
        start_task(runner, TASK, AGENT)
        runner._task_created_at[TASK] = time.monotonic() - 11
        assert runner.sweep_stale_tasks() == 1
    assert captured[0][-1]["kind"] == "task.idle"
    assert captured[0][-1]["properties"] == {"task": {"reason": "expired"}}
    with pytest.raises(TaskClosedError, match="expired"):
        runner.evaluate(_step(), _ctx())


class TestRegistrationIncidentRedaction:
    POLICY = {"id": 3, "name": "purpose required", "rule_type": "field_not_empty",
              "params": {"field": "metadata.owner"}, "severity": "low",
              "enforcement_point": "agent_registration"}

    def _details(self, log_payloads: str, agent_data: dict[str, Any]) -> Any:
        runner = _runner(self.POLICY, log_payloads=log_payloads)
        sink = MagicMock(runs_inline=True)
        runner._incident_exporter = sink
        runner._incident_details = MagicMock(wraps=runner._incident_details)  # type: ignore[method-assign]
        with pytest.warns(UserWarning):
            runner.evaluate_registration(agent_data, _ctx())
        payload = sink.export_incident.call_args.args[0]
        return payload["violations"][0]["details"], runner._incident_details

    def test_metadata_only_redacts_registration_details(self) -> None:
        details, redactor = self._details("metadata_only", {"metadata": {"owner": ""}})
        redactor.assert_called_once()
        assert details == runner_redacted(details)

    def test_store_metadata_false_drops_details(self) -> None:
        details, _ = self._details("full", {"metadata": {"owner": ""}, "store_metadata": False})
        assert details is None


def runner_redacted(details: Any) -> Any:
    """Every non-structural detail value of a redacted record is a marker."""
    if isinstance(details, dict):
        for key, value in details.items():
            if key not in {"field", "kind", "verb", "rule_type", "label", "passed", "reason"} and value is not None:
                assert value == {"redacted": True}, (key, value)
    return details


# ---------------------------------------------------------------------------
# build_step_dicts invents nothing for a persisted step
# ---------------------------------------------------------------------------


class TestBuildStepDictsMappings:
    SAVED = {"kind": "step.exec", "step_name": "run", "action_id": "a1", "seq": 3,
             "timestamp": datetime(2026, 10, 15, tzinfo=timezone.utc).isoformat(),
             "input": {"cmd": "ls"}, "output": {"ok": True}}

    @pytest.mark.parametrize("missing", ["timestamp", "seq", "kind", "step_name"])
    def test_a_mapping_without_a_required_key_is_refused(self, missing: str) -> None:
        saved = {k: v for k, v in self.SAVED.items() if k != missing}
        with pytest.raises(ValueError, match=missing):
            build_step_dicts([saved])

    def test_a_complete_mapping_exports_its_own_values(self) -> None:
        wire = build_step_dicts([self.SAVED])[0]
        assert wire["seq"] == 3
        assert wire["timestamp"] == "2026-10-15T00:00:00.000000Z"
        assert "task_id" not in wire and "agent_id" not in wire

    def test_behavior_inputs_still_work(self) -> None:
        assert build_step_dicts([_step(action_id="a1")])[0]["kind"] == "step.exec"


def test_round3_symbols_are_public() -> None:
    for name in ("TaskClosedError", "TaskStateError", "blocked_step"):
        assert name in kyvvu_engine.__all__
    assert issubclass(TaskClosedError, TaskStateError)
    assert json.loads(EvalResult().model_dump_json())["recorded_seq"] is None
