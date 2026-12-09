# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Policy names are scoped to their source, and outcomes retain that source."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import pytest

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import ActionKind, Behavior, EvalContext
from tests._lifecycle import start_task


def _policy(
    policy_id: int | None,
    *,
    enforcement_point: str = "step_execution",
    **source: Any,
) -> dict[str, Any]:
    return {
        **({"id": policy_id} if policy_id is not None else {}),
        "name": "required owner",
        "enforcement_point": enforcement_point,
        "rule_type": "field_not_empty",
        "params": {"field": "purpose" if enforcement_point == "agent_registration" else "input.owner"},
        "severity": "medium",
        "enabled": True,
        **source,
    }


def _behavior() -> Behavior:
    return Behavior(
        agent_id="agent-1",
        task_id="task-1",
        action_id="action-1",
        # A live preflight: KyvvuRunner.evaluate() bounds clock skew.
        timestamp=datetime.now(timezone.utc),
        kind=ActionKind.step_exec,
        step_name="assign owner",
        input={},
    )


def _context() -> EvalContext:
    return EvalContext(agent_id="agent-1", environment="development")


def _runner(*, incident_location: str | None = None) -> KyvvuRunner:
    return KyvvuRunner(settings=KyvvuSettings(
        api_url="http://test:8000",
        api_key="KvKey-test",
        agent_key="test-agent",
        log_location=None,
        incident_location=incident_location,
        sweep_enabled=False,
    ))


class TestPolicyNamesWithinSources:
    def test_assignments_with_the_same_policy_name_both_evaluate(self) -> None:
        engine = PolicyEngine()
        policies = [
            _policy(101, manifest_id=10, manifest_name="Minimal"),
            _policy(202, manifest_id=20, manifest_name="High Risk"),
        ]

        engine.load_policies(policies)
        result = engine.evaluate(_behavior(), _context())

        assert engine.policy_count() == 2
        assert [(p.policy_id, p.name, p.violated) for p in result.policies] == [
            (101, "required owner", True),
            (202, "required owner", True),
        ]

        # A second copy within either assignment is still an invalid set,
        # even when the human-readable manifest name differs.
        duplicate = _policy(
            303,
            enforcement_point="agent_registration",
            manifest_id=10,
            manifest_name="Renamed Minimal",
        )
        with pytest.raises(PolicyLoadError, match="duplicate policy name"):
            engine.load_policies([*policies, duplicate])
        assert engine.policy_count() == 2

    def test_offline_manifests_with_the_same_policy_name_both_evaluate(self) -> None:
        engine = PolicyEngine()
        policies = [
            _policy(101, manifest_name="Minimal"),
            _policy(202, manifest_name="High Risk"),
        ]

        engine.load_policies(policies)
        result = engine.evaluate(_behavior(), _context())

        assert [p.policy_id for p in result.policies] == [101, 202]
        assert all(p.violated for p in result.policies)
        with pytest.raises(PolicyLoadError, match="duplicate policy name"):
            engine.load_policies([
                *policies,
                _policy(303, enforcement_point="agent_registration", manifest_name="Minimal"),
            ])
        assert engine.policy_count() == 2

    def test_assignment_id_takes_precedence_over_manifest_name(self) -> None:
        engine = PolicyEngine()
        policies = [
            _policy(101, manifest_id=10, manifest_name="Shared"),
            _policy(202, manifest_id=20, manifest_name="Shared"),
            _policy(303, manifest_name="Shared"),
            _policy(404),
            _policy(606, manifest_id=30),
            _policy(707, manifest_id=40),
        ]

        engine.load_policies(policies)

        assert [p.policy_id for p in engine.evaluate(_behavior(), _context()).policies] == [
            101, 202, 303, 404, 606, 707,
        ]
        with pytest.raises(PolicyLoadError, match="duplicate policy name"):
            engine.load_policies([*policies, _policy(505)])
        with pytest.raises(PolicyLoadError, match="duplicate policy name"):
            engine.load_policies([*policies, _policy(808, manifest_id=30, manifest_name="Renamed")])


def test_overlapping_policies_remain_distinct_in_audit_and_incident(
    capsys: pytest.CaptureFixture[str],
) -> None:
    runner = _runner(incident_location="stdout")
    runner.load_policies([
        _policy(101, manifest_id=10, manifest_name="Minimal"),
        _policy(202, manifest_id=20, manifest_name="High Risk"),
    ])
    behavior = _behavior()
    start_task(runner, "task-1", agent_id="agent-1")

    with pytest.warns(UserWarning):
        runner.evaluate(behavior, _context())
    incident = json.loads(capsys.readouterr().out)
    recorded = runner.record(behavior.model_copy(update={"output": {"ok": True}}))

    assert recorded.meta is not None
    entries = recorded.meta["kyvvu.eval"]["policies"]
    assert [(p["policy_id"], p["manifest_id"], p["manifest_name"]) for p in entries] == [
        (101, 10, "Minimal"),
        (202, 20, "High Risk"),
    ]
    assert all(p["violated"] for p in entries)
    assert [
        (p["policy_id"], p["manifest_id"], p["manifest_name"])
        for p in incident["violations"]
    ] == [(101, 10, "Minimal"), (202, 20, "High Risk")]


@pytest.mark.parametrize(
    ("source", "expected_source"),
    [
        ({"manifest_id": 10, "manifest_name": "Minimal"}, {"manifest_id": 10, "manifest_name": "Minimal"}),
        ({"manifest_name": "Offline Minimal"}, {"manifest_name": "Offline Minimal"}),
        ({}, {}),
    ],
    ids=["assigned-manifest", "offline-manifest", "standalone"],
)
def test_policy_result_and_eval_record_identify_the_policy_source(
    source: dict[str, Any], expected_source: dict[str, Any],
) -> None:
    runner = _runner()
    runner.load_policies([_policy(101, **source)])
    start_task(runner, "task-1", agent_id="agent-1")
    behavior = _behavior().model_copy(update={"input": {"owner": "Ada"}})

    result = runner._engine.evaluate(behavior, _context())
    policy_result = result.policies[0]
    assert policy_result.policy_id == 101
    assert policy_result.violated is False
    assert policy_result.manifest_id == expected_source.get("manifest_id")
    assert policy_result.manifest_name == expected_source.get("manifest_name")

    # Pair the public evaluate/record calls so this exercises the actual
    # kyvvu.eval audit record, including the standalone source shape.
    runner.evaluate(behavior, _context())
    recorded = runner.record(behavior.model_copy(update={"output": {"ok": True}}))
    assert recorded.meta is not None
    entry = recorded.meta["kyvvu.eval"]["policies"][0]
    assert entry["policy_id"] == 101
    for key in ("manifest_id", "manifest_name"):
        if key in expected_source:
            assert entry[key] == expected_source[key]
        else:
            assert entry.get(key) is None


def test_policy_without_id_keeps_offline_source_in_audit_and_incident(
    capsys: pytest.CaptureFixture[str],
) -> None:
    runner = _runner(incident_location="stdout")
    runner.load_policies([_policy(None, manifest_name="Offline Minimal")])
    start_task(runner, "task-1", agent_id="agent-1")
    behavior = _behavior()

    with pytest.warns(UserWarning):
        result = runner.evaluate(behavior, _context())
    incident = json.loads(capsys.readouterr().out)
    recorded = runner.record(behavior.model_copy(update={"output": {"ok": True}}))

    assert result.policies[0].policy_id is None
    assert result.policies[0].manifest_id is None
    assert result.policies[0].manifest_name == "Offline Minimal"
    assert recorded.meta is not None
    entry = recorded.meta["kyvvu.eval"]["policies"][0]
    assert entry.get("policy_id") is None
    assert entry.get("manifest_id") is None
    assert entry["manifest_name"] == "Offline Minimal"
    assert len(incident["violations"]) == 1
    violation = incident["violations"][0]
    assert violation.get("policy_id") is None
    assert violation.get("manifest_id") is None
    assert violation["manifest_name"] == "Offline Minimal"


@pytest.mark.parametrize("enforcement_point", ["step_execution", "agent_registration"])
@pytest.mark.parametrize(
    ("source", "expected_source"),
    [
        ({"manifest_id": 10, "manifest_name": "Minimal"}, {"manifest_id": 10, "manifest_name": "Minimal"}),
        ({"manifest_name": "Offline Minimal"}, {"manifest_name": "Offline Minimal"}),
        ({}, {}),
    ],
    ids=["assigned-manifest", "offline-manifest", "standalone"],
)
def test_incident_violation_identifies_the_policy_source(
    enforcement_point: str,
    source: dict[str, Any],
    expected_source: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    runner = _runner(incident_location="stdout")
    runner.load_policies([_policy(101, enforcement_point=enforcement_point, **source)])

    if enforcement_point == "step_execution":
        result = runner._engine.evaluate(_behavior(), _context())
        runner._maybe_report_incident(_behavior(), result)
    else:
        result = runner._engine.evaluate_registration({}, _context())
        runner._maybe_report_registration_incident("agent-1", result)

    assert len(result.policies) == 1
    assert result.policies[0].violated
    payload = json.loads(capsys.readouterr().out)
    assert payload["enforcement_point"] == enforcement_point
    assert len(payload["violations"]) == 1
    violation = payload["violations"][0]
    assert violation["policy_name"] == "required owner"
    assert violation["policy_id"] == 101
    for key in ("manifest_id", "manifest_name"):
        if key in expected_source:
            assert violation[key] == expected_source[key]
        else:
            assert violation.get(key) is None


def _two_manifest_violations() -> tuple[KyvvuRunner, Any]:
    runner = _runner()
    runner.load_policies([
        _policy(101, manifest_id=10, manifest_name="Minimal"),
        _policy(202, manifest_id=20, manifest_name="High Risk"),
    ])
    return runner, runner._engine.evaluate(_behavior(), _context())


def test_block_message_names_the_manifest_of_each_same_named_violation() -> None:
    from kyvvu_engine._decision import blocked_message

    _, result = _two_manifest_violations()

    message = blocked_message(result, "assign owner")

    assert message.endswith(
        "required owner (manifest Minimal); required owner (manifest High Risk)"
    )


def test_block_message_keeps_the_bare_name_for_a_policy_without_a_manifest() -> None:
    from kyvvu_engine._decision import blocked_message

    engine = PolicyEngine()
    engine.load_policies([_policy(101)])

    message = blocked_message(engine.evaluate(_behavior(), _context()))

    assert message.endswith(": required owner")


def test_explain_names_the_manifest_of_each_same_named_policy() -> None:
    engine = PolicyEngine()
    engine.load_policies([
        _policy(101, manifest_id=10, manifest_name="Minimal"),
        _policy(202, manifest_id=20, manifest_name="High Risk"),
    ])

    text = engine.explain(_behavior(), _context())

    assert "required owner (manifest Minimal)" in text
    assert "required owner (manifest High Risk)" in text


def _in_memory_tracer() -> tuple[Any, Any, list[Any]]:
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExportResult

    spans: list[Any] = []

    class _Collect:
        def export(self, batch: Any) -> SpanExportResult:
            spans.extend(batch)
            return SpanExportResult.SUCCESS

        def shutdown(self) -> None:
            pass

        def force_flush(self, timeout_millis: int = 0) -> bool:
            return True

    provider = TracerProvider(resource=Resource.create({"service.name": "test"}))
    provider.add_span_processor(SimpleSpanProcessor(_Collect()))  # type: ignore[arg-type]
    return provider, provider.get_tracer("test"), spans


def test_otlp_step_span_names_the_manifest_of_each_same_named_violation() -> None:
    from kyvvu_engine._decision import eval_record
    from kyvvu_engine.io.exporters.otlp import OtlpExporter

    _, result = _two_manifest_violations()
    exporter = OtlpExporter.__new__(OtlpExporter)
    provider, tracer, spans = _in_memory_tracer()
    exporter._provider = provider
    exporter._tracer = tracer

    exporter.export_task("agent-1", "task-1", [{
        "kind": "step.exec",
        "step_name": "assign owner",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "output": {"status": "blocked"},
        "meta": {"kyvvu.eval": eval_record(result)},
    }])
    provider.force_flush()

    step = next(span for span in spans if span.attributes.get("aag.step_name"))
    assert step.attributes["aag.policy.violations"] == ("required owner", "required owner")
    assert step.attributes["kyvvu.policy.violation_manifests"] == ("Minimal", "High Risk")
    assert step.attributes["kyvvu.policy.rule_manifests"] == ("Minimal", "High Risk")


def test_otlp_incident_span_names_the_manifest_of_every_violation() -> None:
    from kyvvu_engine.io.exporters import OtlpIncidentExporter

    exporter = OtlpIncidentExporter.__new__(OtlpIncidentExporter)
    provider, tracer, spans = _in_memory_tracer()
    exporter._provider = provider
    exporter._tracer = tracer

    exporter.export_incident({
        "agent_id": "agent-1",
        "enforcement_point": "step_execution",
        "action": "block",
        "risk_score": 1.0,
        "violations": [
            {"policy_name": "required owner", "severity": "medium",
             "manifest_id": 10, "manifest_name": "Minimal"},
            {"policy_name": "required owner", "severity": "medium",
             "manifest_id": 20, "manifest_name": "High Risk"},
        ],
    })
    provider.force_flush()

    (span,) = spans
    assert span.attributes["kyvvu.incident.manifest_name"] == "Minimal"
    assert span.attributes["kyvvu.incident.manifest_id"] == 10
    assert span.attributes["kyvvu.incident.policy_names"] == ("required owner", "required owner")
    assert span.attributes["kyvvu.incident.manifest_names"] == ("Minimal", "High Risk")
