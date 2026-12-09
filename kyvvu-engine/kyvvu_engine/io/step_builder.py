# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Build the common AAG wire representation of recorded behaviors."""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any, Literal

from kyvvu_engine._ijson import canonical_json_bytes
from kyvvu_engine.schemas import TASK_BOUNDARY_KINDS, ActionKind, Behavior

StepRedaction = Literal["full", "metadata_only", "sha256"]


# A key is sent under metadata_only only when it looks like a field name, and
# at most this many: keys can hold user data (an address, a title, a huge
# string), which is counted in ``keys_omitted`` instead of being copied.
_FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")
_MAX_SENT_KEYS = 32


def _redact_metadata(value: Any) -> Any:
    """Summarize an decorator integration payload without its values or any key that is not a field name."""
    if value is None:
        return None
    if not isinstance(value, dict):
        return {"redacted": True, "keys": [], "length": len(value)}
    keys = [key for key in value if isinstance(key, str) and _FIELD_NAME.fullmatch(key)][:_MAX_SENT_KEYS]
    summary: dict[str, Any] = {"redacted": True, "keys": keys, "length": len(value)}
    if len(keys) < len(value):
        summary["keys_omitted"] = len(value) - len(keys)
    return summary


def _redact_sha256(value: Any) -> Any:
    """Summarize a payload without its values or field names.

    The digest is SHA-256 over the RFC 8785 (JCS) canonical JSON encoding of
    *value*, so anyone holding the original payload can reproduce it with any
    conforming JCS implementation.
    """
    if value is None:
        return None
    canonical = canonical_json_bytes(value)
    return {
        "redacted": True,
        "bytes": len(canonical),
        "sha256": hashlib.sha256(canonical).hexdigest(),
    }


# Keys of a rule's ``violation_details`` that say WHICH rule or field failed.
# Their values come from the policy or the step's kind/verb, never from the
# payload, so redaction keeps them. Every other key (``value``, ``host``,
# ``error``, and any key a future rule adds) is treated as payload-derived.
_STRUCTURAL_DETAIL_KEYS = frozenset({"field", "kind", "verb", "rule_type", "label", "passed", "reason"})


def _redact_details(details: Any, redaction: StepRedaction) -> Any:
    """Redact the payload-derived values in a rule's ``violation_details``."""
    if isinstance(details, list):
        return [_redact_details(item, redaction) for item in details]
    if not isinstance(details, dict):
        return _redact_detail_value(details, redaction)
    redacted: dict[str, Any] = {}
    for key, value in details.items():
        if key == "sub_results":
            redacted[key] = _redact_details(value, redaction)
        elif key in _STRUCTURAL_DETAIL_KEYS:
            redacted[key] = value
        else:
            redacted[key] = _redact_detail_value(value, redaction)
    return redacted


def _redact_detail_value(value: Any, redaction: StepRedaction) -> Any:
    if value is None:  # an absent value reveals nothing
        return None
    if redaction == "sha256":
        return _redact_sha256(value)
    return {"redacted": True}


def _redact_eval(meta: dict[str, Any], redaction: StepRedaction) -> dict[str, Any]:
    """Apply *redaction* to the ``kyvvu.eval`` record in *meta*, if present.

    The record's ``violation_details`` can copy payload values (the value a
    ``field_*`` rule refused, a refused host, an error message quoting input),
    so they are subject to the same ``log_payloads`` redaction as the payload.
    Which policy failed, on which field, stays visible.
    """
    record = meta.get("kyvvu.eval")
    if redaction == "full" or not isinstance(record, dict):
        return meta
    policies = record.get("policies")
    if not isinstance(policies, list):
        return meta
    redacted_policies = [
        {**policy, "violation_details": _redact_details(policy["violation_details"], redaction)}
        if isinstance(policy, dict) and policy.get("violation_details") is not None else policy
        for policy in policies
    ]
    return {**meta, "kyvvu.eval": {**record, "policies": redacted_policies}}


# Each retained leaf has an explicit form; unknown fields fail private.
_CATEGORIES = {
    "provider": {"anthropic", "openai", "google", "azure", "bedrock", "ollama"},
    "kind": {"human", "guardrail"},
    "resource_type": {"file", "directory", "url", "database", "mcp", "tool"},
    "channel": {"internal", "email", "slack", "sms", "http", "stdout"},
    "classification": {"public", "internal", "confidential", "restricted", "secret"},
}
_COUNT_FIELDS = {
    "usage": {"input_tokens", "output_tokens", "total_tokens", "prompt_tokens", "completion_tokens",
              "cache_read_tokens", "cache_creation_tokens"},
    "task": {"duration_ms", "step_count"},
    "kyvvu.subagent": {"depth"},
}
_GROUP_FIELDS = {
    "target": {"resource_type", "mcp_server", "mcp_tool"},
    "message": {"channel"},
    "data": {"classification"},
    **_COUNT_FIELDS,
}
_IDENTITY_FIELDS = {"tool_name", "model", "mcp_server", "mcp_tool"}


def _private_leaf(group: str, key: str, value: Any, trusted_names: frozenset[str]) -> bool:
    if key in _COUNT_FIELDS.get(group, ()):
        return (
            type(value) in (int, float) and math.isfinite(value)
            and 0 <= value <= 2**53 - 1
            and (key == "duration_ms" or type(value) is int)
        )
    if not isinstance(value, str):
        return False
    if key in _IDENTITY_FIELDS:
        # A registry is independent of observed input. URLs are never identities.
        return value in trusted_names and "://" not in value
    return value in _CATEGORIES.get(key, ())


def _private_properties(
    properties: dict[str, Any], kind: ActionKind, trusted_names: frozenset[str],
) -> dict[str, Any]:
    """Export only schema-validated leaves and independently registered names."""
    allowed = ("tool_name", "model", "provider") if kind is ActionKind.step_model else ("kind", "tool_name")
    exported = {
        key: properties[key] for key in allowed
        if key in properties and _private_leaf("", key, properties[key], trusted_names)
    }
    for group, keys in _GROUP_FIELDS.items():
        value = properties.get(group)
        if isinstance(value, dict):
            validated = {
                key: item for key, item in value.items()
                if key in keys and _private_leaf(group, key, item, trusted_names)
            }
            if validated:
                exported[group] = validated
    return exported


def utc_timestamp(value: datetime) -> str:
    """Format an aware datetime as UTC, fixed microseconds, ``Z`` suffix.

    Raises:
        ValueError: If *value* is naive. ``astimezone`` would read it as the
            host's local time, so the same step would export differently on
            two machines.
    """
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must be timezone-aware")
    utc = value.astimezone(timezone.utc).replace(tzinfo=None)
    return utc.isoformat(timespec="microseconds") + "Z"


#: Keys a persisted step (a mapping) must carry: the builder exports them and
#: will not invent them.
_REQUIRED_MAPPING_KEYS = ("kind", "step_name", "seq", "timestamp")


def _behavior(step: Behavior | Mapping[str, Any]) -> Behavior:
    if isinstance(step, Behavior):
        # A Behavior built with model_copy(update=...) skipped validation.
        return step.with_checked_payloads()
    # A mapping is a persisted recorded step: everything the wire action
    # carries must be in it. Inventing a timestamp, a seq of 0, a kind or a
    # name would export a step that never happened that way.
    missing = [key for key in _REQUIRED_MAPPING_KEYS if step.get(key) is None]
    if missing:
        raise ValueError(
            f"persisted step is missing {', '.join(missing)}; a step mapping must carry "
            "the recorded kind, step_name, seq and timestamp (nothing is defaulted)"
        )
    # Saved sessions add bookkeeping fields such as completion_order. Behavior
    # forbids extras, so retain only its declared inputs before validation.
    fields = {key: value for key, value in step.items() if key in Behavior.model_fields}
    # agent_id and task_id are not part of a wire action (the batch names
    # them once), so a saved step need not carry them; placeholders inside
    # the identifier grammar satisfy validation and are never exported.
    fields.setdefault("agent_id", "")
    if not fields.get("task_id"):
        fields["task_id"] = "unknown"
    return Behavior.model_validate(fields)


def build_step_dicts(
    steps: Iterable[Behavior | Mapping[str, Any]],
    *,
    redaction: StepRedaction = "full",
    trusted_names: Iterable[str] = (),
) -> list[dict[str, Any]]:
    """Build wire actions from live behaviors or persisted session history.

    ``metadata_only`` keeps the decorator integration's key/count summaries. ``sha256`` keeps
    Claude's byte-count/hash summaries (SHA-256 over RFC 8785 canonical JSON)
    and only structural properties. In both, the payload-derived values in
    ``meta["kyvvu.eval"]`` ``violation_details`` are redacted the same way:
    dropped (``{"redacted": true}``) or replaced by their digest, keeping the
    keys that say which rule and field failed.

    ``trusted_names`` must come from an integration registry or configuration,
    independently of observed input. Names absent from that registry are omitted
    from private properties. A step name marked by ``Behavior.with_trusted_step_name``
    is retained too; an untrusted step name becomes its action kind.

    ``timestamp`` is always UTC with microsecond precision and a ``Z``
    suffix, for example ``2026-10-14T10:00:01.000000Z``.

    A mapping (a persisted step) must carry ``kind``, ``step_name``, ``seq``
    and ``timestamp``; a missing one raises ``ValueError`` instead of being
    defaulted. Its ``agent_id`` and ``task_id`` are optional, because the
    wire action does not carry them.

    Raises:
        ValueError: If a step is not I-JSON, a mapping lacks a required key,
            or *redaction* is unknown.
    """
    if redaction not in ("full", "metadata_only", "sha256"):
        raise ValueError(f"Unknown step redaction mode: {redaction}")
    identities = frozenset(trusted_names)
    result: list[dict[str, Any]] = []
    for raw_step in steps:
        step = _behavior(raw_step)
        boundary = step.kind in TASK_BOUNDARY_KINDS
        meta = dict(step.meta) if step.meta is not None else None
        parent_task_id = (
            meta.pop("parent_task_id", None)
            if step.kind is ActionKind.task_start and meta is not None else None
        )
        if parent_task_id is not None and not meta:
            meta = None
        if meta is not None:
            meta = _redact_eval(meta, redaction)
            if redaction == "metadata_only":
                meta = {
                    key: value if key in {"kyvvu.eval", "kyvvu.manifests"} else _redact_detail_value(value, redaction)
                    for key, value in meta.items()
                }
        properties = {
            key: value for key, value in step.properties.items()
            if key not in ("tool_input", "proposed_tools")
        }
        input_data: Any = step.input
        output_data: Any = step.output
        if redaction == "metadata_only":
            properties = _private_properties(properties, step.kind, identities)
            input_data = _redact_metadata(input_data)
            output_data = _redact_metadata(output_data)
            if output_data is not None and step.output is not None:
                for key, values in (
                    ("status", ("success", "error", "blocked", "abandoned")),
                    ("stop_reason", ("end_turn", "max_tokens", "stop_sequence", "tool_use", "refusal", "pause_turn")),
                ):
                    if step.output.get(key) in values:
                        output_data[key] = step.output[key]
            if step.kind is ActionKind.step_gate and output_data is not None:
                if step.output is not None and step.output.get("decision") in ("pass", "deny"):
                    output_data["decision"] = step.output["decision"]
        elif not boundary and redaction == "sha256":
            properties = _private_properties(properties, step.kind, identities)
            input_data = _redact_sha256(input_data)
            if output_data is not None and output_data != {"status": "abandoned"}:
                if step.kind is ActionKind.step_model:
                    output_data = {
                        key: value for key, value in output_data.items()
                        if key in ("stop_reason", "proposed_tools")
                    }
                else:
                    output_data = _redact_sha256(output_data)
                    if (
                        step.kind is ActionKind.step_gate
                        and step.output is not None
                        and step.output.get("decision") in ("pass", "deny")
                    ):
                        output_data["decision"] = step.output["decision"]
        step_name = step.step_name
        if redaction == "metadata_only" and (
            step_name != step._trusted_step_name and (step_name not in identities or "://" in step_name)
        ):
            step_name = step.kind.value
        wire = {
            **({"action_id": step.action_id} if not boundary else {}),
            **({"aag_version": step.aag_version} if step.aag_version is not None else {}),
            **({"parent_task_id": parent_task_id} if parent_task_id is not None else {}),
            "seq": step.seq,
            "kind": step.kind.value,
            "verb": step.verb.value if step.verb else None,
            "step_name": step_name,
            "properties": properties,
            "meta": meta,
            "input": input_data,
            "output": output_data,
            "timestamp": utc_timestamp(step.timestamp),
        }
        if boundary:
            wire.pop("input")
            wire.pop("output")
        result.append({key: value for key, value in wire.items() if value is not None})
    return result
