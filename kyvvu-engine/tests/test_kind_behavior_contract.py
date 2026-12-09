# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Behavior classification is named kind from validation through export."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pydantic import ValidationError

from kyvvu_engine import PolicyEngine, PolicyLoadError
from kyvvu_engine.io.exporters.callback import CallbackExporter
from kyvvu_engine.io.exporters.file import FileExporter
from kyvvu_engine.io.exporters.http import HttpExporter
from kyvvu_engine.io.exporters.otlp import OtlpExporter
from kyvvu_engine.io.exporters.stdout import StdoutExporter
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext
from tests._lifecycle import start_task
from tests._report_client import AcceptedResponse, report_client


def _model_behavior(**changes: Any) -> Behavior:
    fields: dict[str, Any] = {
        "agent_id": "kind-agent",
        "task_id": "kind-task",
        "action_id": "kind-action",
        "timestamp": datetime(2026, 1, 1, tzinfo=timezone.utc),
        "kind": ActionKind.step_model,
        "step_name": "generate",
        "output": {"status": "success"},
    }
    fields.update(changes)
    return Behavior.model_validate(fields)


def test_behavior_validates_and_serializes_kind() -> None:
    behavior = _model_behavior()

    assert behavior.kind == ActionKind.step_model
    serialized = behavior.model_dump(mode="json")
    assert serialized["kind"] == "step.model"
    assert "step_type" not in serialized


@pytest.mark.parametrize("include_kind", [False, True], ids=["old-key-only", "both-keys"])
def test_behavior_rejects_step_type_with_kind_hint(include_kind: bool) -> None:
    fields: dict[str, Any] = {
        "agent_id": "kind-agent",
        "task_id": "kind-task",
        "step_name": "generate",
        "step_type": "step.model",
    }
    if include_kind:
        fields["kind"] = "step.model"

    with pytest.raises(ValidationError, match=r"(?s)step_type.*kind"):
        Behavior.model_validate(fields)


def test_policy_rules_receive_kind_without_a_step_type_alias() -> None:
    engine = PolicyEngine()
    kind_policy = {
        "id": 1,
        "name": "model-kind",
        "enforcement_point": "step_execution",
        "rule_type": "field_in_list",
        "params": {"field": "kind", "values": ["step.model"]},
        "severity": "critical",
    }
    engine.load_policies([kind_policy])
    behavior = _model_behavior(input={"kind": "step.exec"})
    context = EvalContext(agent_id=behavior.agent_id, task_id=behavior.task_id)

    result = engine.evaluate(behavior, context)

    assert [(policy.name, policy.violated) for policy in result.policies] == [
        ("model-kind", False)
    ]
    assert result.action == Action.allow

    with pytest.raises(PolicyLoadError, match="input.step_type"):
        engine.load_policies([{
            **kind_policy,
            "name": "old-field-is-refused",
            "rule_type": "field_not_empty",
            "params": {"field": "step_type"},
        }])


def _runner_with_exporter(exporter: Any) -> KyvvuRunner:
    runner = KyvvuRunner(settings=KyvvuSettings(
        api_url="http://127.0.0.1:9",
        api_key="KvKey-test",
        agent_key="kind-agent",
        log_location=None,
        sweep_enabled=False,
    ))
    runner._exporters.append(exporter)
    return runner


def test_runner_exports_completed_task_with_kind_without_step_type() -> None:
    batches: list[tuple[str, str, list[dict[str, Any]]]] = []
    runner = _runner_with_exporter(CallbackExporter(
        lambda agent, task, steps: batches.append((agent, task, steps))
    ))
    start_task(runner, "kind-task", agent_id="kind-agent")
    runner.record(_model_behavior())
    runner.end_task("kind-task", agent_id="kind-agent")

    [(agent_id, task_id, steps)] = batches
    assert (agent_id, task_id) == ("kind-agent", "kind-task")
    start, step = steps
    assert start["kind"] == "task.start"
    assert step["kind"] == "step.model"
    assert "step_type" not in step


def test_http_batch_serializes_kind_without_step_type() -> None:
    url = "http://127.0.0.1:9/api/v1/logs/batch"
    runner = _runner_with_exporter(HttpExporter(
        url, client=report_client(url, "KvKey-test")
    ))

    with patch("urllib.request.urlopen", return_value=AcceptedResponse(b'{"steps_logged": 1}')) as send:
        start_task(runner, "kind-task", agent_id="kind-agent")
        runner.record(_model_behavior())
        runner.end_task("kind-task", agent_id="kind-agent")
        assert runner.flush(timeout=5)

    send.assert_called_once()
    request = send.call_args.args[0]
    payload = json.loads(request.data.decode("utf-8"))
    assert (payload["agent_id"], payload["task_id"]) == ("kind-agent", "kind-task")
    start, step = payload["steps"]
    assert start["kind"] == "task.start"
    assert step["kind"] == "step.model"
    assert "step_type" not in step


def test_file_exporter_serializes_kind_without_step_type(tmp_path: Path) -> None:
    path = tmp_path / "steps.jsonl"
    runner = _runner_with_exporter(FileExporter(path))
    start_task(runner, "kind-task", agent_id="kind-agent")
    runner.record(_model_behavior())
    runner.end_task("kind-task", agent_id="kind-agent")

    start, step = [json.loads(line) for line in path.read_text().splitlines()]
    assert start["kind"] == "task.start"
    assert step["kind"] == "step.model"
    assert "step_type" not in step


def test_stdout_exporter_serializes_kind_without_step_type(
    capsys: pytest.CaptureFixture[str],
) -> None:
    runner = _runner_with_exporter(StdoutExporter())
    start_task(runner, "kind-task", agent_id="kind-agent")
    runner.record(_model_behavior())
    runner.end_task("kind-task", agent_id="kind-agent")

    payload = json.loads(capsys.readouterr().out)
    start, step = payload["steps"]
    assert start["kind"] == "task.start"
    assert step["kind"] == "step.model"
    assert "step_type" not in step


def test_otlp_step_span_uses_kind_for_name_and_attribute() -> None:
    spans = InMemorySpanExporter()
    provider = TracerProvider(resource=Resource.create({"service.name": "kind-test"}))
    provider.add_span_processor(SimpleSpanProcessor(spans))
    exporter = OtlpExporter.__new__(OtlpExporter)
    exporter._provider = provider
    exporter._tracer = provider.get_tracer("kind-test")

    assert exporter.export_task("kind-agent", "kind-task", [{
        "kind": "step.model",
        "step_name": "generate",
        "timestamp": "2026-01-01T00:00:00Z",
        "output": {},
    }])

    [step_span] = [span for span in spans.get_finished_spans() if span.name == "step.model"]
    assert step_span.name == "step.model"
    assert step_span.attributes is not None
    assert step_span.attributes["aag.kind"] == "step.model"
    assert "aag.step_type" not in step_span.attributes
