"""The public step builder emits the same wire actions from live and saved steps."""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from types import FrameType
from typing import Any

import pytest

import kyvvu_engine
from kyvvu_engine import ActionKind, Behavior, KyvvuRunner, KyvvuSettings
from kyvvu_engine.io.exporters.callback import CallbackExporter


def _step(kind: ActionKind, seq: int, *, action_id: str | None = None) -> Behavior:
    return Behavior(
        agent_id="builder-agent",
        task_id="builder-task",
        action_id=action_id,
        seq=seq,
        kind=kind,
        step_name=kind.value,
        timestamp=datetime(2026, 10, 14, 12, 0, tzinfo=timezone.utc),
        input={"command": "echo hello"} if kind == ActionKind.step_exec else None,
        output={"status": "completed"} if kind == ActionKind.step_exec else None,
    )


def test_public_builder_accepts_live_behaviors_and_saved_history() -> None:
    assert "build_step_dicts" in kyvvu_engine.__all__
    build_step_dicts = kyvvu_engine.build_step_dicts
    start = _step(ActionKind.task_start, 1)
    tool = _step(ActionKind.step_exec, 2, action_id="tool-use-2")
    saved_tool: dict[str, Any] = tool.model_dump(mode="json")
    saved_tool["completion_order"] = 3

    start_wire, live_wire = build_step_dicts([start, tool])
    saved_wire = build_step_dicts([saved_tool])[0]

    assert "action_id" not in start_wire
    assert live_wire == saved_wire
    assert live_wire["action_id"] == "tool-use-2"
    assert live_wire["seq"] == 2
    assert live_wire["kind"] == "step.exec"
    assert live_wire["input"] == {"command": "echo hello"}
    assert live_wire["timestamp"] == "2026-10-14T12:00:00.000000Z"
    assert "completion_order" not in saved_wire


def test_sdk_runner_export_matches_the_public_builder() -> None:
    build_step_dicts = kyvvu_engine.build_step_dicts
    steps = [
        _step(ActionKind.task_start, 1),
        _step(ActionKind.step_exec, 2, action_id="tool-use-2"),
        _step(ActionKind.task_end, 3),
    ]
    runner = KyvvuRunner(settings=KyvvuSettings(policies=[], log_location="none"))
    exported: list[dict[str, Any]] = []
    runner._exporters.append(CallbackExporter(
        lambda _agent, _task, wire: exported.extend(wire),
    ))
    recorded = [runner.record(step) for step in steps]
    builder_calls = 0
    previous_profile = sys.getprofile()

    def observe_builder(frame: FrameType, event: str, arg: Any) -> None:
        nonlocal builder_calls
        if event == "call" and frame.f_code is build_step_dicts.__code__:
            builder_calls += 1
        if previous_profile is not None:
            previous_profile(frame, event, arg)

    try:
        sys.setprofile(observe_builder)
        runner.end_task("builder-task")
    finally:
        sys.setprofile(previous_profile)

    assert builder_calls > 0, "SDK export must call the public engine step builder"
    assert exported == build_step_dicts(recorded)


def _sha256_summary(value: Any) -> dict[str, Any]:
    canonical = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    return {
        "redacted": True,
        "bytes": len(canonical),
        "sha256": hashlib.sha256(canonical).hexdigest(),
    }


def test_public_builder_hash_redacts_tool_content_and_preserves_structural_properties() -> None:
    build_step_dicts = kyvvu_engine.build_step_dicts
    arguments = {"command": "echo private", "nested": {"token": "private"}}
    properties = {
        "command": "echo private",
        "tool_input": {"command": "echo private"},
        "data": {"classification": "secret"},
        "kind": "guardrail",
        "kyvvu.subagent": {"id": "child", "depth": 1},
        "target": {"resource_type": "file", "host": "/private/path", "mcp_server": "files"},
        "message": {"channel": "internal", "body": "private"},
    }
    tool = Behavior(
        agent_id="builder-agent", task_id="builder-task", action_id="tool-1", seq=1,
        kind=ActionKind.step_exec, step_name="Bash",
        input=arguments, output={"raw": "private result"}, properties=properties,
    )
    abandoned = tool.model_copy(update={
        "action_id": "tool-2", "seq": 2, "output": {"status": "abandoned"},
    })
    gate = Behavior(
        agent_id="builder-agent", task_id="builder-task", action_id="gate-3", seq=3,
        kind=ActionKind.step_gate, step_name="AskUserQuestion",
        input={"question": "private question"},
        output={"decision": "pass", "raw": "private answer"},
        properties={"kind": "human"},
    )
    model = Behavior(
        agent_id="builder-agent", task_id="builder-task", action_id="model-4", seq=4,
        kind=ActionKind.step_model, step_name="llm_call",
        output={"proposed_tools": ["Read"]}, properties={"model": "claude-sonnet-4-6"},
    )

    tool_wire, abandoned_wire, gate_wire, model_wire = build_step_dicts(
        [tool, abandoned, gate, model], redaction="sha256",
    )

    assert tool_wire["input"] == _sha256_summary(arguments)
    assert tool_wire["output"] == _sha256_summary({"raw": "private result"})
    assert tool_wire["properties"] == {
        "data": {"classification": "secret"},
        "kind": "guardrail",
        "kyvvu.subagent": {"depth": 1},
        "target": {"resource_type": "file"},
        "message": {"channel": "internal"},
    }
    assert abandoned_wire["input"] == _sha256_summary(arguments)
    assert abandoned_wire["output"] == {"status": "abandoned"}
    assert gate_wire["input"] == _sha256_summary({"question": "private question"})
    assert gate_wire["output"]["decision"] == "pass"
    assert gate_wire["output"]["redacted"] is True
    assert model_wire["output"] == {"proposed_tools": ["Read"]}
    assert model_wire["properties"] == {}


def test_public_builder_treats_idle_and_error_as_task_boundaries() -> None:
    build_step_dicts = kyvvu_engine.build_step_dicts
    markers = [
        _step(kind, seq, action_id="not-a-behavioral-action")
        for seq, kind in enumerate((ActionKind.task_idle, ActionKind.task_error), start=1)
    ]

    for wire in build_step_dicts(markers, redaction="sha256"):
        assert wire["kind"] in {"task.idle", "task.error"}
        assert "action_id" not in wire
        assert "input" not in wire
        assert "output" not in wire


@pytest.mark.parametrize("redaction", ["full", "metadata_only", "sha256"])
@pytest.mark.parametrize("saved", [False, True], ids=["live", "saved"])
def test_public_builder_omits_absent_fields_in_every_export_mode(
    redaction: str, saved: bool,
) -> None:
    marker = _step(ActionKind.task_start, 1)
    step = Behavior(
        agent_id="builder-agent", task_id="builder-task", action_id="model-2",
        seq=2, kind=ActionKind.step_model, step_name="model",
        input=None, output={"result": None},
    )
    source: list[Behavior | dict[str, Any]] = [marker, step]
    if saved:
        source = [marker.model_dump(mode="json"), step.model_dump(mode="json")]

    marker_wire, step_wire = kyvvu_engine.build_step_dicts(source, redaction=redaction)

    assert all(value is not None for wire in (marker_wire, step_wire) for value in wire.values())
    assert "input" not in marker_wire
    assert "output" not in marker_wire
    assert "input" not in step_wire
    assert "verb" not in step_wire
    assert "meta" not in step_wire
    assert "output" in step_wire
    if redaction == "full":
        assert step_wire["output"] == {"result": None}


@pytest.mark.parametrize("kind", [
    ActionKind.task_start, ActionKind.task_idle, ActionKind.task_end, ActionKind.task_error,
])
def test_public_builder_never_emits_payloads_on_task_markers(kind: ActionKind) -> None:
    marker = _step(kind, 1).model_copy(update={
        "input": {"unexpected": "input"},
        "output": {"unexpected": "output"},
    })

    wire = kyvvu_engine.build_step_dicts([marker])[0]

    assert "input" not in wire
    assert "output" not in wire


def test_public_builder_omits_unassigned_fields_on_intended_steps() -> None:
    intent = Behavior(
        agent_id="builder-agent", task_id="builder-task", kind=ActionKind.step_model,
        step_name="model", input={"prompt": "hello"},
    )

    wire = kyvvu_engine.build_step_dicts([intent])[0]

    assert "seq" not in wire
    assert "action_id" not in wire
    assert "output" not in wire
    assert "verb" not in wire
    assert "meta" not in wire
    assert all(value is not None for value in wire.values())
