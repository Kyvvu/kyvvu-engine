# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The OTLP trace is the completed-action projection of the vendored AAG mapping."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from kyvvu_engine import ActionKind, Behavior, Verb, build_step_dicts
from kyvvu_engine.io.exporters.otlp import OtlpExporter

MAPPING = Path(__file__).resolve().parents[2] / "conformance/aag/otlp-mapping.md"


def _mapping_requires(*phrases: str) -> None:
    mapping = MAPPING.read_text()
    for phrase in phrases:
        assert phrase in mapping, f"The vendored AAG mapping must specify {phrase!r}"


def _export_batches(*batches: tuple[str, list[dict[str, Any]]]) -> list[list[Any]]:
    provider = TracerProvider(resource=Resource.create({"service.name": "aag-test"}))
    spans = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(spans))
    exporter = OtlpExporter.__new__(OtlpExporter)
    exporter._provider = provider
    exporter._tracer = provider.get_tracer("aag-test")
    try:
        exported: list[list[Any]] = []
        previous_count = 0
        for task_id, steps in batches:
            assert exporter.export_task("agent-7", task_id, steps)
            provider.force_flush()
            finished = spans.get_finished_spans()
            exported.append(list(finished[previous_count:]))
            previous_count = len(finished)
        return exported
    finally:
        provider.shutdown()


def _export(steps: list[dict[str, Any]], task_id: str = "task-7") -> list[Any]:
    return _export_batches((task_id, steps))[0]


def _action(**changes: Any) -> dict[str, Any]:
    action: dict[str, Any] = {
        "task_id": "task-7",
        "agent_id": "agent-7",
        "action_id": "action-7",
        "seq": 7,
        "kind": "step.resource",
        "verb": "GET",
        "step_name": "fetch_record",
        "timestamp": "2026-07-30T09:14:23Z",
        "properties": {"target": {"host": "crm.example.com"}},
        "output": {},
    }
    action.update(changes)
    return action


def test_completed_action_uses_kind_name_and_reserved_aag_field_attributes() -> None:
    _mapping_requires(
        "`kind` | span **name** + `aag.kind`",
        "`seq` | span order + `aag.seq`",
        "`action_id` | `aag.action_id`",
        "`agent_id` | `aag.agent_id`",
    )
    finished = _export([_action()])

    assert len(finished) == 2
    action = next(span for span in finished if span.name.startswith("step.resource"))
    root = next(span for span in finished if span is not action)
    assert action.attributes is not None
    assert {key: action.attributes[key] for key in (
        "aag.task_id", "aag.agent_id", "aag.action_id", "aag.seq",
        "aag.kind", "aag.verb", "aag.step_name",
    )} == {
        "aag.task_id": "task-7",
        "aag.agent_id": "agent-7",
        "aag.action_id": "action-7",
        "aag.seq": 7,
        "aag.kind": "step.resource",
        "aag.verb": "GET",
        "aag.step_name": "fetch_record",
    }
    assert action.parent is not None
    assert action.parent.span_id == root.context.span_id
    assert action.context.trace_id == root.context.trace_id


def test_property_paths_are_collision_free_and_separate_from_action_and_policy_fields() -> None:
    _mapping_requires(
        "`aag.properties.<group>.<leaf>`",
        "`aag.properties.<leaf>`",
        "no property can produce one of them",
    )
    properties = {
        "verb": "property verb",
        "kind": "property kind",
        "policy": {"decision": "property decision"},
        "target": {"host": "grouped", "a.b": "nested dotted"},
        "target.host": "literal dotted",
    }
    finished = _export([_action(properties=properties)])
    action = next(span for span in finished if span.name.startswith("step.resource"))

    assert action.attributes is not None
    assert action.attributes["aag.verb"] == "GET"
    assert action.attributes["aag.kind"] == "step.resource"
    assert action.attributes["aag.properties.verb"] == "property verb"
    assert action.attributes["aag.properties.kind"] == "property kind"
    assert action.attributes["aag.properties.policy.decision"] == "property decision"
    assert action.attributes["aag.properties.target.host"] == "grouped"
    escaped_values = ("grouped", "nested dotted", "literal dotted")
    keys_by_value = {
        value: [key for key, item in action.attributes.items() if item == value]
        for value in escaped_values
    }
    assert all(len(keys_by_value[value]) == 1 for value in escaped_values)
    assert all(keys_by_value[value][0].startswith("aag.properties.") for value in escaped_values)
    assert len({keys_by_value[value][0] for value in escaped_values}) == 3


def test_verbless_action_omits_verb_attribute() -> None:
    _mapping_requires("`verb` | `aag.verb` | absent for verbless kinds")
    model_action = _action(kind="step.model")
    model_action.pop("verb")
    finished = _export([model_action])
    action = next(span for span in finished if span.name.startswith("step.model"))

    assert action.attributes is not None
    assert action.attributes["aag.kind"] == "step.model"
    assert "aag.verb" not in action.attributes


def test_policy_verdict_is_on_completed_action_in_aag_policy_attributes() -> None:
    _mapping_requires(
        "`aag.policy.decision`",
        "`aag.policy.rules`",
        "`aag.policy.violations`",
        "`aag.policy.severity`",
    )
    evaluation = {
        "action": "block",
        "risk_score": 0.9,
        "policies": [
            {"name": "deny-external", "severity": "high", "violated": True},
            {"name": "audit-access", "severity": "low", "violated": False},
        ],
    }
    finished = _export([_action(meta={"kyvvu.eval": evaluation})])
    action = next(span for span in finished if span.name.startswith("step.resource"))

    assert action.attributes is not None
    assert action.attributes["aag.policy.decision"] == "block"
    assert "deny-external" in str(action.attributes["aag.policy.rules"])
    assert "audit-access" in str(action.attributes["aag.policy.rules"])
    assert "deny-external" in str(action.attributes["aag.policy.violations"])
    assert "audit-access" not in str(action.attributes["aag.policy.violations"])
    assert "high" in str(action.attributes["aag.policy.severity"])
    # The engine may keep its risk score under a Kyvvu key or omit it entirely.
    assert not any(
        key.startswith("aag.") and value in (0.9, "0.9")
        for key, value in action.attributes.items()
    )


def test_task_trace_has_one_root_with_action_timing_and_parent_task_link() -> None:
    _mapping_requires(
        "each **action** becomes a **span** under a single task-root span",
        "`parent_task_id`",
        "span **link** to the parent task's trace",
        "effectively zero-duration markers",
    )
    task_start = {
        "agent_id": "agent-7",
        "task_id": "task-7",
        "parent_task_id": "parent-4",
        "kind": "task.start",
        "step_name": "start",
        "seq": 0,
        "timestamp": "2026-07-30T09:14:23Z",
    }
    parent, finished = _export_batches(("parent-4", [
        _action(task_id="parent-4", action_id="parent-action"),
    ]), ("task-7", [
        task_start,
        _action(action_id="early", seq=1, timestamp="2026-07-30T09:14:23Z"),
        _action(action_id="late", seq=2, timestamp="2026-07-30T09:14:25Z"),
    ]))
    roots = [span for span in finished if span.parent is None]

    assert len(roots) == 1
    root = roots[0]
    assert root.parent is None
    actions = [span for span in finished if span is not root]
    assert len(actions) == 2
    assert all(span.name == "step.resource" for span in actions)
    assert all(span.parent is not None and span.parent.span_id == root.context.span_id for span in actions)
    early = datetime(2026, 7, 30, 9, 14, 23, tzinfo=timezone.utc)
    late = datetime(2026, 7, 30, 9, 14, 25, tzinfo=timezone.utc)
    expected_timestamps = {
        1: int(early.timestamp() * 1_000_000_000),
        2: int(late.timestamp() * 1_000_000_000),
    }
    for action in actions:
        assert action.attributes is not None
        assert action.start_time == action.end_time == expected_timestamps[action.attributes["aag.seq"]]
        assert "aag.parent_task_id" not in action.attributes
    assert root.start_time == int(early.timestamp() * 1_000_000_000)
    assert root.end_time == int(late.timestamp() * 1_000_000_000)
    assert root.attributes is not None
    assert "aag.parent_task_id" not in root.attributes
    assert root.links
    assert len({link.context.trace_id for link in root.links}) == 1
    assert root.links[0].context.trace_id == parent[0].context.trace_id


def test_parent_task_link_survives_step_builder_and_otlp_export() -> None:
    _mapping_requires("`parent_task_id` | span **link** to the parent trace")
    timestamp = datetime(2026, 7, 30, 9, 14, 23, tzinfo=timezone.utc)
    child_steps = build_step_dicts([
        Behavior(
            agent_id="agent-7", task_id="task-7", kind=ActionKind.task_start,
            step_name="start", seq=0, timestamp=timestamp,
            meta={"parent_task_id": "parent-4", "kyvvu.note": "child"},
        ),
        Behavior(
            agent_id="agent-7", task_id="task-7", kind=ActionKind.step_resource,
            verb=Verb.GET, step_name="fetch_record", seq=1, timestamp=timestamp,
            action_id="action-7", output={},
        ),
    ])
    assert child_steps[0]["parent_task_id"] == "parent-4"
    assert child_steps[0]["meta"] == {"kyvvu.note": "child"}
    assert all("parent_task_id" not in step.get("meta", {}) for step in child_steps)

    parent, child = _export_batches(
        ("parent-4", [_action(task_id="parent-4", action_id="parent-action")]),
        ("task-7", child_steps),
    )
    [root] = [span for span in child if span.parent is None]
    [action] = [span for span in child if span is not root]
    assert action.parent is not None and action.parent.span_id == root.context.span_id
    assert len(root.links) == 1
    assert root.links[0].context.trace_id == parent[0].context.trace_id
    assert root.attributes is not None and "aag.parent_task_id" not in root.attributes
    assert action.attributes is not None and "aag.parent_task_id" not in action.attributes


def test_task_trace_id_is_stable_across_separate_exports() -> None:
    _mapping_requires("share one trace across flushes")
    first, second = _export_batches(
        ("task-7", [_action(action_id="first", seq=1)]),
        ("task-7", [_action(action_id="second", seq=2)]),
    )

    assert len(first) == 2
    assert len(second) == 1
    [root] = [span for span in first + second if span.parent is None]
    assert {span.context.trace_id for span in first + second} == {root.context.trace_id}
    assert all(
        span.parent is not None and span.parent.span_id == root.context.span_id
        for span in first + second if span is not root
    )


def test_intended_action_without_output_has_no_span() -> None:
    _mapping_requires(
        "intended action",
        "a step with no `output`",
        "Emit spans for completed actions",
    )
    intended = _action(action_id="same-action")
    intended.pop("seq")
    intended.pop("output")
    finished = _export([intended, _action(action_id="same-action", seq=2)])

    assert len(finished) == 2
    action = next(span for span in finished if span.name.startswith("step.resource"))
    assert action.attributes is not None
    assert action.attributes["aag.action_id"] == "same-action"
    assert action.attributes["aag.seq"] == 2
