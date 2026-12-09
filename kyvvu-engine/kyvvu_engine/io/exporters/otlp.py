# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""OTLP exporter — maps kyvvu task/step data to OpenTelemetry spans.

Step spans are zero-duration markers at the recorded step timestamp. They do
not measure execution time (steps are recorded after the fact).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import random
import re
from datetime import datetime, timezone
from typing import Any, cast

from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.trace import TraceFlags


def _generate_span_id() -> int:
    """Generate a random 64-bit span ID."""
    return random.getrandbits(64)


def _task_trace_id(task_id: str) -> int:
    return int.from_bytes(hashlib.md5(task_id.encode(), usedforsecurity=False).digest(), "big")


def _timestamp_ns(value: str) -> int:
    """Convert a step's ISO timestamp to Unix nanoseconds without float rounding."""
    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    delta = timestamp.astimezone(timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000


def build_otlp_tracer(endpoint: str | None = None) -> tuple[TracerProvider, trace.Tracer]:
    """Build an OTLP ``TracerProvider`` and tracer for a collector endpoint.

    Resolves *endpoint* (or ``OTEL_EXPORTER_OTLP_ENDPOINT``, default
    ``http://localhost:4318``) to the ``/v1/traces`` path and wires a
    :class:`BatchSpanProcessor` around an :class:`OTLPSpanExporter`. Shared by
    the trace exporter and the incident exporter so OTLP endpoint wiring lives
    in one place.

    Args:
        endpoint: Collector base URL or full ``/v1/traces`` URL. Falls back to
            ``OTEL_EXPORTER_OTLP_ENDPOINT`` then ``http://localhost:4318``.

    Returns:
        A ``(provider, tracer)`` tuple. Call ``provider.shutdown()`` to flush.
    """
    resource = Resource.create({"service.name": "kyvvu-engine"})
    provider = TracerProvider(resource=resource)

    resolved_endpoint = endpoint or os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:4318")
    if not resolved_endpoint.endswith("/v1/traces"):
        resolved_endpoint = resolved_endpoint.rstrip("/") + "/v1/traces"

    otlp_exporter = OTLPSpanExporter(endpoint=resolved_endpoint)
    provider.add_span_processor(BatchSpanProcessor(otlp_exporter))
    return provider, provider.get_tracer("kyvvu-engine")


logger = logging.getLogger(__name__)
_SIMPLE_PROPERTY_KEY = re.compile(r"[A-Za-z_][A-Za-z_0-9]*\Z")
_AttributeValue = str | int | float | bool | list[str] | list[int] | list[float] | list[bool]


def _property_path(prefix: str, key: str) -> str:
    """Append a property key without confusing literal dots with path separators."""
    if _SIMPLE_PROPERTY_KEY.fullmatch(key):
        return f"{prefix}.{key}"
    return f"{prefix}.{json.dumps(key)}"


def _property_attribute(value: Any, path: str) -> _AttributeValue:
    """Return an OTLP attribute value, encoding unsupported shapes as JSON."""
    if type(value) in (str, int, float, bool):
        return cast(_AttributeValue, value)
    if isinstance(value, list) and value and type(value[0]) in (str, int, float, bool):
        if all(type(item) is type(value[0]) for item in value):
            return cast(_AttributeValue, value)
    try:
        return json.dumps(value)
    except (TypeError, ValueError):
        logger.warning("OtlpExporter: property %s is not JSON serializable; exporting repr", path)
        return repr(value)


def _flatten_properties(value: Any, path: str, attrs: dict[str, Any]) -> None:
    """Recursively flatten objects; preserve every leaf as an OTLP attribute."""
    if isinstance(value, dict) and value:
        if all(isinstance(key, str) for key in value):
            for key, child in value.items():
                _flatten_properties(child, _property_path(path, key), attrs)
            return
        logger.warning("OtlpExporter: non-string property key at %s; exporting object as JSON", path)
    if path in attrs:
        logger.warning("OtlpExporter: duplicate property attribute %s", path)
    attrs[path] = _property_attribute(value, path)


class OtlpExporter:
    """Export kyvvu task traces as OpenTelemetry spans via OTLP/HTTP."""

    def __init__(self, endpoint: str | None = None) -> None:
        """Build the OTLP/HTTP tracer provider for this exporter.

        Args:
            endpoint: OTLP/HTTP collector endpoint. When ``None``, the
                OpenTelemetry decorator integration defaults (e.g. ``OTEL_EXPORTER_OTLP_ENDPOINT``)
                apply.
        """
        self._provider, self._tracer = build_otlp_tracer(endpoint)
        self._root_contexts: dict[str, trace.SpanContext] = {}

    def export_task(self, agent_id: str, task_id: str, steps: list[dict[str, Any]]) -> bool:
        """Emit the task as a root span with one child span per completed action.

        The trace_id is derived deterministically from ``task_id`` so a task's
        spans share a stable trace across flushes.

        Args:
            agent_id: Agent identifier (set as a span attribute).
            task_id: Task identifier (drives the deterministic trace_id).
            steps: List of action dicts; intended actions are omitted.

        Returns:
            ``True`` when the spans were handed to the tracer, ``False`` if
            building them failed.

            This is a weaker guarantee than the other exporters give. Spans go
            to a batching processor that ships them later, on another thread,
            so delivery has not happened yet and cannot be reported here. A
            caller that needs to know an audit trail is safely stored before
            discarding its own copy should not rely on this exporter alone.
        """
        try:
            return self._emit(agent_id, task_id, steps)
        except Exception as exc:  # noqa: BLE001 — a sink must not break its caller
            logger.warning("OtlpExporter: could not emit task %s: %s", task_id, exc)
            return False

    def _emit(self, agent_id: str, task_id: str, steps: list[dict[str, Any]]) -> bool:
        """Build and emit the spans for one task. See :meth:`export_task`."""
        actions = [step for step in steps if step.get("output") is not None]
        # Retain the first root's span ID so later batches remain its children.
        # getattr also supports callers that supply a tracer without __init__.
        root_contexts: dict[str, trace.SpanContext] = getattr(self, "_root_contexts", {})
        root_context = root_contexts.get(task_id)
        if root_context is not None:
            context = trace.set_span_in_context(trace.NonRecordingSpan(root_context))
            self._emit_actions(actions, agent_id, task_id, context)
            return True

        timestamps = [_timestamp_ns(step["timestamp"]) for step in actions]
        parent_task_id = next((step["parent_task_id"] for step in steps if step.get("parent_task_id")), None)
        links = [trace.Link(trace.SpanContext(
            trace_id=_task_trace_id(parent_task_id),
            span_id=_generate_span_id(),
            is_remote=True,
            trace_flags=TraceFlags(TraceFlags.SAMPLED),
        ))] if parent_task_id else []

        # Build task root span context with deterministic trace_id.
        # is_remote=True + SAMPLED ensures the decorator integration records child spans.
        ctx = trace.set_span_in_context(
            trace.NonRecordingSpan(
                trace.SpanContext(
                    trace_id=_task_trace_id(task_id),
                    span_id=_generate_span_id(),
                    is_remote=True,
                    trace_flags=TraceFlags(TraceFlags.SAMPLED),
                )
            )
        )

        with self._tracer.start_as_current_span(
            f"kyvvu.task {task_id[:12]}",
            context=ctx,
            kind=trace.SpanKind.INTERNAL,
            attributes={
                "aag.agent_id": agent_id,
                "aag.task_id": task_id,
            },
            links=links,
            start_time=min(timestamps) if timestamps else None,
            end_on_exit=False,
        ) as root:
            # The remote context supplies the stable trace ID, but it is not
            # an exported parent: this is the task's root span.
            if root.is_recording():
                root._parent = None  # type: ignore[attr-defined]
            self._emit_actions(actions, agent_id, task_id)
            root.end(end_time=max(timestamps) if timestamps else None)
        root_contexts[task_id] = root.get_span_context()
        self._root_contexts = root_contexts
        return True

    def _emit_actions(
        self,
        actions: list[dict[str, Any]],
        agent_id: str,
        task_id: str,
        context: Context | None = None,
    ) -> None:
        for step in actions:
            attrs = self._step_attributes(step)
            attrs.setdefault("aag.task_id", task_id)
            attrs.setdefault("aag.agent_id", agent_id)
            timestamp_ns = _timestamp_ns(step["timestamp"])
            with self._tracer.start_as_current_span(
                step.get("kind", "unknown"),
                context=context,
                kind=trace.SpanKind.INTERNAL,
                attributes=attrs,
                start_time=timestamp_ns,
                end_on_exit=False,
            ) as span:
                span.end(end_time=timestamp_ns)

    @staticmethod
    def _step_attributes(step: dict[str, Any]) -> dict[str, Any]:
        attrs: dict[str, Any] = {}
        for field in ("task_id", "agent_id", "action_id", "seq", "kind", "verb", "step_name"):
            if step.get(field) is not None:
                attrs[f"aag.{field}"] = step[field]

        # Flatten properties into unambiguous dot-path attributes.
        props = step.get("properties") or {}
        _flatten_properties(props, "aag.properties", attrs)

        # Eval results from meta
        meta = step.get("meta") or {}
        eval_data = meta.get("kyvvu.eval")
        if eval_data:
            attrs["aag.policy.decision"] = eval_data.get("action", "")
            attrs["kyvvu.eval.risk_score"] = eval_data.get("risk_score", 0.0)
            policies = eval_data.get("policies", [])
            attrs["aag.policy.rules"] = [p["name"] for p in policies]
            violations = [p for p in policies if p.get("violated")]
            attrs["aag.policy.violations"] = [p["name"] for p in violations]
            attrs["aag.policy.severity"] = [p["severity"] for p in violations]
            # Parallel to the two name lists above, entry for entry: a policy
            # is identified by its source manifest and its name, so two
            # same-named rules are told apart here. "" marks a policy with no
            # manifest; OTLP list attributes cannot hold a null.
            attrs["kyvvu.policy.rule_manifests"] = [
                p.get("manifest_name") or "" for p in policies
            ]
            attrs["kyvvu.policy.violation_manifests"] = [
                p.get("manifest_name") or "" for p in violations
            ]

        return attrs

    def shutdown(self) -> None:
        """Flush and shut down the OpenTelemetry tracer provider."""
        self._provider.shutdown()
