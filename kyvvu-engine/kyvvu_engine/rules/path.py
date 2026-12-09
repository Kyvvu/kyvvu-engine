# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Path / sequence policy rules (step_execution enforcement point)."""
from __future__ import annotations

import os
from typing import Any

from kyvvu_engine.rules._context import RuleContext
from kyvvu_engine.rules._helpers import (
    _gate_decision,
    _gate_passed,
    _get_nested,
    _happened,
    _matches_attribute_filter,
    _pending,
    _resolve_field,
    _step_matches_filter,
)
from kyvvu_engine.rules._registry import PolicyRule
from kyvvu_engine.schemas import _KIND_ENUM, _VERB_ENUM
from kyvvu_engine.views import RuleView

# ``step_requires_gate``'s gate decision when the policy names none.
_DEFAULT_GATE_DECISION = "pass"
# ``path_within_root``'s target field when the policy names none: file-oriented
# templates place the path in the ``target.host`` slot.
_DEFAULT_ROOT_FIELD = "properties.target.host"


@PolicyRule.register(
    name="step_directly_preceded_by",
    description=(
        "Target kinds must be immediately preceded by the required kind. "
        "Optionally scoped by target verb and property filters."
    ),
    params_schema={
        "required_kind": {"type": "string", "enum": _KIND_ENUM, "required": True, "description": "Required immediate predecessor kind"},
        "target_kinds": {
            "type": "array", "items": {"type": "string", "enum": _KIND_ENUM}, "required": False,
            "description": "Kinds to enforce on (default: all)",
        },
        "target_verb": {"type": "string", "enum": _VERB_ENUM, "required": False, "description": "Only enforce when current verb matches"},
        "target_property_filter": {"type": "object", "required": False, "path": "property", "description": "Dot-path property filter on current step"},
    },
    example_params={"required_kind": "step.gate", "target_kinds": ["step.resource"], "target_verb": "DELETE"},
    enforcement_points=["step_execution"],
)
def check_step_directly_preceded_by(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False if the required predecessor is not the immediate prior step."""
    target_types = params.get("target_kinds")
    if target_types and data.kind not in target_types:
        return True
    target_verb = params.get("target_verb")
    if target_verb and data.verb != target_verb:
        return True
    if not _matches_attribute_filter(data.properties, params.get("target_property_filter")):
        return True
    # Walk back from the end of history to the immediate predecessor. A
    # blocked, failed or abandoned attempt cannot satisfy or interrupt the
    # requirement: look past it (gate, blocked target, gate-less retry must
    # still see the gate), and past an open intent that is not a gate.
    #
    # Where a gate is required, a gate is never looked past: a gate
    # still awaiting its decision is the immediate predecessor and has not
    # passed, and a gate that happened counts only with decision ``pass``, so
    # a deny or a pending re-review after an earlier approval withdraws it.
    required = params["required_kind"]
    gate_required = required == "step.gate"
    for step in reversed(context.get_all_steps_in_task()):
        if gate_required and step.kind.value == "step.gate" and _pending(step):
            return False
        if not _happened(step):
            continue
        if gate_required:
            return _gate_passed(step)
        return bool(step.kind.value == required)
    return False


@PolicyRule.register(
    name="step_requires_predecessor",
    description=(
        "Target kinds must have the required kind somewhere in task history "
        "(not necessarily immediately before)."
    ),
    params_schema={
        "required_kind": {"type": "string", "enum": _KIND_ENUM, "required": True, "description": "Required predecessor kind"},
        "target_kinds": {"type": "array", "items": {"type": "string", "enum": _KIND_ENUM}, "required": True, "description": "Kinds requiring the predecessor"},
        "target_verb": {"type": "string", "enum": _VERB_ENUM, "required": False, "description": "Only enforce when current verb matches"},
        "target_property_filter": {"type": "object", "required": False, "path": "property", "description": "Property filter on current step"},
    },
    example_params={"required_kind": "step.gate", "target_kinds": ["step.model"]},
    enforcement_points=["step_execution"],
)
def check_step_requires_predecessor(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False if the target step lacks the required predecessor anywhere in history."""
    target_types = params.get("target_kinds")
    if not target_types or data.kind not in target_types:
        return True
    target_verb = params.get("target_verb")
    if target_verb and data.verb != target_verb:
        return True
    if not _matches_attribute_filter(data.properties, params.get("target_property_filter")):
        return True
    required = params["required_kind"]
    return any(
        s.kind.value == required and _happened(s)
        for s in context.get_all_steps_in_task()
    )


@PolicyRule.register(
    name="step_preceded_by_without_intervening",
    description=(
        "Target step must be preceded by the required kind with no forbidden "
        "kinds appearing between them."
    ),
    params_schema={
        "required_kind": {"type": "string", "enum": _KIND_ENUM, "required": True, "description": "Required predecessor"},
        "forbidden_intervening": {
            "type": "array", "items": {"type": "string", "enum": _KIND_ENUM}, "required": True,
            "description": "Kinds not allowed between predecessor and target",
        },
        "target_kinds": {"type": "array", "items": {"type": "string", "enum": _KIND_ENUM}, "required": True, "description": "Target kinds"},
        "target_verb": {"type": "string", "enum": _VERB_ENUM, "required": False, "description": "Only enforce when current verb matches"},
        "target_property_filter": {"type": "object", "required": False, "path": "property", "description": "Property filter on current step"},
    },
    example_params={
        "required_kind": "step.gate",
        "forbidden_intervening": ["step.model"],
        "target_kinds": ["step.resource"],
        "target_verb": "DELETE",
    },
    enforcement_points=["step_execution"],
)
def check_step_preceded_by_without_intervening(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False if forbidden kinds appear between the predecessor and target."""
    if data.kind not in params["target_kinds"]:
        return True
    target_verb = params.get("target_verb")
    if target_verb and data.verb != target_verb:
        return True
    if not _matches_attribute_filter(data.properties, params.get("target_property_filter")):
        return True
    required = params["required_kind"]
    forbidden = set(params["forbidden_intervening"])
    for step in reversed(context.get_all_steps_in_task()):
        st = step.kind.value
        if st in forbidden:
            return False
        if st == required and _happened(step):
            return True
    return False


@PolicyRule.register(
    name="step_requires_dedicated_predecessor",
    description=(
        "Each target attempt must have its own unconsumed predecessor — "
        "one predecessor cannot authorise two target attempts."
    ),
    params_schema={
        "required_kind": {"type": "string", "enum": _KIND_ENUM, "required": True, "description": "Predecessor kind"},
        "target_kinds": {"type": "array", "items": {"type": "string", "enum": _KIND_ENUM}, "required": True, "description": "Target kinds"},
        "target_verb": {"type": "string", "enum": _VERB_ENUM, "required": False, "description": "Only enforce when verb matches"},
        "target_property_filter": {"type": "object", "required": False, "path": "property", "description": "Property filter on target"},
    },
    example_params={"required_kind": "step.gate", "target_kinds": ["step.resource"], "target_verb": "DELETE"},
    enforcement_points=["step_execution"],
)
def check_step_requires_dedicated_predecessor(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False if the last satisfying predecessor was consumed by any target attempt."""
    target_types = params["target_kinds"]
    if data.kind not in target_types:
        return True
    target_verb = params.get("target_verb")
    if target_verb and data.verb != target_verb:
        return True
    if not _matches_attribute_filter(data.properties, params.get("target_property_filter")):
        return True
    required = params["required_kind"]
    steps = context.get_all_steps_in_task()
    last_predecessor_idx = None
    for i, step in enumerate(steps):
        st = step.kind.value
        if st == required and _happened(step):
            last_predecessor_idx = i
    if last_predecessor_idx is None:
        return False
    for step in steps[last_predecessor_idx + 1:]:
        st = step.kind.value
        if st in target_types:
            return False
    return True


@PolicyRule.register(
    name="step_requires_gate",
    description=(
        "Target kinds must be preceded by a step.gate with the specified "
        "kind and decision in the task history. Optionally require the "
        "gate within the last N history entries or bind its approval to "
        "the current action's properties.call_id."
    ),
    params_schema={
        "target_kinds": {"type": "array", "items": {"type": "string", "enum": _KIND_ENUM}, "required": True, "description": "Kinds requiring a gate"},
        "target_verb": {"type": "string", "enum": _VERB_ENUM, "required": False, "description": "Only enforce when verb matches"},
        "gate_kind": {"type": "string", "enum": ["human", "guardrail"], "required": False, "description": "Required properties.kind value"},
        "gate_decision": {
            "type": "string", "enum": ["pass", "deny"], "default": _DEFAULT_GATE_DECISION,
            "required": False,
            "description": f"Required output.decision value (default: {_DEFAULT_GATE_DECISION!r})",
        },
        "max_steps_since_gate": {
            "type": "integer", "required": False, "minimum": 1,
            "description": "Require a matching gate among the last N history entries",
        },
        "bind": {
            "type": "string", "enum": ["action"], "required": False,
            "description": "Require a passed gate whose properties.approves equals the current properties.call_id (a nonempty string)",
        },
    },
    example_params={
        "target_kinds": ["step.message"],
        "target_verb": "POST",
        "gate_kind": "guardrail",
        "gate_decision": "pass",
        "bind": "action",
        "max_steps_since_gate": 3,
    },
    enforcement_points=["step_execution"],
)
def check_step_requires_gate(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Require a matching gate, optionally approving this action's call identifier."""
    if data.kind not in params["target_kinds"]:
        return True
    target_verb = params.get("target_verb")
    if target_verb and data.verb != target_verb:
        return True
    bind_action = params.get("bind") == "action"
    call_id = data.properties.get("call_id")
    if bind_action and (not isinstance(call_id, str) or not call_id):
        # No gate can name an action without a call identifier: approval
        # cannot resolve this, so integrations must deny rather than ask.
        context.last_violation_details = {"unresolvable": "action has no call_id to bind an approval to"}
        return False
    required_kind = params.get("gate_kind")
    required_decision = params.get("gate_decision", _DEFAULT_GATE_DECISION)
    history = context.get_all_steps_in_task()
    max_steps = params.get("max_steps_since_gate")
    if max_steps is not None:
        history = history[-max_steps:]
    for step in reversed(history):
        # ``_gate_decision`` is ``None`` for a step that is not a gate, a gate
        # that did not happen, and a gate with no decision: none of them is a
        # match, whichever decision the policy asks for.
        decision = _gate_decision(step)
        if decision is None or decision != required_decision:
            continue
        props = step.properties if isinstance(step.properties, dict) else {}
        if required_kind and props.get("kind") != required_kind:
            continue
        if bind_action and (decision != "pass" or props.get("approves") != call_id):
            continue
        return True  # matching gate found
    return False


@PolicyRule.register(
    name="sequence_forbidden",
    description=(
        "The task path must not contain the specified ordered sequence of kinds. "
        "Sequence is checked against history + current step."
    ),
    params_schema={
        "forbidden_sequence": {
            "type": "array", "items": {"type": "string", "enum": _KIND_ENUM}, "required": True,
            "description": "Ordered list of kind values to forbid",
        },
    },
    example_params={"forbidden_sequence": ["step.credential", "step.exec"]},
    enforcement_points=["step_execution"],
)
def check_sequence_forbidden(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False if the forbidden sequence appears in history + current step."""
    forbidden = params["forbidden_sequence"]
    if not forbidden:
        return True
    sequence = [
        s.kind.value
        for s in context.get_all_steps_in_task()
    ]
    sequence.append(data.kind)
    # Subsequence search
    idx = 0
    for st in sequence:
        if st == forbidden[idx]:
            idx += 1
            if idx == len(forbidden):
                return False  # complete forbidden sequence found
    return True


@PolicyRule.register(
    name="step_not_after",
    description=(
        "The target kind must not appear after any of the specified kinds "
        "in the task history. The block is permanent for the remainder of the task "
        "(tainted-path semantics): once a forbidden predecessor is recorded, "
        "the target kind is blocked regardless of what follows."
    ),
    params_schema={
        "target_kinds": {
            "type": "array", "items": {"type": "string", "enum": _KIND_ENUM}, "required": True,
            "description": "Kinds that must not follow the forbidden predecessors",
        },
        "forbidden_predecessor_kinds": {
            "type": "array", "items": {"type": "string", "enum": _KIND_ENUM}, "required": True,
            "description": "Kinds that forbid the target from following",
        },
        "target_verb": {"type": "string", "enum": _VERB_ENUM, "required": False, "description": "Only enforce when verb matches"},
    },
    example_params={
        "target_kinds": ["step.resource"],
        "forbidden_predecessor_kinds": ["step.unknown"],
        "target_verb": "POST",
    },
    enforcement_points=["step_execution"],
)
def check_step_not_after(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False if the target step follows a forbidden predecessor anywhere in history."""
    if data.kind not in params["target_kinds"]:
        return True
    target_verb = params.get("target_verb")
    if target_verb and data.verb != target_verb:
        return True
    forbidden = set(params["forbidden_predecessor_kinds"])
    for step in context.get_all_steps_in_task():
        st = step.kind.value
        if st in forbidden:
            return False
    return True


# ---------------------------------------------------------------------------
# Pre-flight context inspection rules
# ---------------------------------------------------------------------------


@PolicyRule.register(
    name="history_contains",
    description=(
        "Pre-flight check: task history must contain at least one step matching "
        "the given kind, optional verb, optional property_filter and optional "
        "output_filter."
    ),
    params_schema={
        "kind": {"type": "string", "enum": _KIND_ENUM, "required": True, "description": "Required kind in history"},
        "count_attempts": {"type": "boolean", "required": True, "description": "Whether blocked attempts count as matches"},
        "verb": {"type": "string", "enum": _VERB_ENUM, "required": False, "description": "Also require this verb on the matched step"},
        "property_filter": {"type": "object", "required": False, "path": "property", "description": "Property filter on the matched step"},
        "output_filter": {"type": "object", "required": False, "path": "output", "description": "Filter on the matched step's output (relative to output)"},
    },
    example_params={"kind": "step.gate", "count_attempts": False},
    enforcement_points=["step_execution"],
)
def check_history_contains(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return True if history contains a step matching the filter; False otherwise."""
    kind = params["kind"]
    verb = params.get("verb")
    prop_filter = params.get("property_filter")
    output_filter = params.get("output_filter")
    for step in context.get_all_steps_in_task():
        if not params["count_attempts"] and not _happened(step):
            continue
        if _step_matches_filter(step, kind, verb, prop_filter, output_filter):
            return True
    return False


@PolicyRule.register(
    name="current_is",
    description=(
        "Pre-flight check: the intended behavior matches the given kind, "
        "optional verb, and optional property_filter. Useful as a condition "
        "inside ``all_of`` / ``any_of`` compound rules."
    ),
    params_schema={
        "kind": {"type": "string", "enum": _KIND_ENUM, "required": True, "description": "Required kind"},
        "verb": {"type": "string", "enum": _VERB_ENUM, "required": False, "description": "Required verb (if any)"},
        "property_filter": {"type": "object", "required": False, "path": "property", "description": "Property filter on current step"},
    },
    example_params={"kind": "step.resource", "verb": "DELETE"},
    enforcement_points=["step_execution"],
)
def check_current_is(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return True if the current intended behavior matches the filter."""
    kind = params["kind"]
    if data.kind != kind:
        context.last_violation_details = {"kind": data.kind}
        return False
    verb = params.get("verb")
    if verb is not None and data.verb != verb:
        context.last_violation_details = {"kind": data.kind, "verb": data.verb}
        return False
    prop_filter = params.get("property_filter")
    if prop_filter:
        if not _matches_attribute_filter(data.properties, prop_filter):
            context.last_violation_details = {"kind": data.kind}
            return False
    return True


@PolicyRule.register(
    name="property_unique",
    description=(
        "Refuses a step of the given kind whose value at property_path already "
        "occurs on an earlier step of the same kind in the task, so one operation "
        "id is let through once. Earlier steps count when they happened or are "
        "still in flight; blocked, failed and abandoned attempts do not, so an "
        "operation that never took effect can be retried. A step of another kind, "
        "or one with no value at property_path, always passes."
    ),
    params_schema={
        "kind": {"type": "string", "enum": _KIND_ENUM, "required": True,
                 "description": "The kind this rule applies to and compares within"},
        "property_path": {"type": "string", "required": True, "path": "property",
                          "description": "Dot-separated path to the value that must be unique, inside properties"},
    },
    example_params={"kind": "step.resource", "property_path": "operation_id"},
    enforcement_points=["step_execution"],
)
def check_property_unique(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False if an earlier step of the same kind carries the current value."""
    kind = params["kind"]
    if data.kind != kind:
        return True
    path_parts = params["property_path"].split(".")
    value = _get_nested(data.properties or {}, path_parts)
    if value is None or value == "":
        return True
    for step in context.get_all_steps_in_task():
        if step.kind.value != kind or not (_happened(step) or _pending(step)):
            continue
        if _get_nested(step.properties or {}, path_parts) == value:
            context.last_violation_details = {"property_path": params["property_path"], "value": value}
            return False
    return True


# ---------------------------------------------------------------------------
# Allowlist containment (path containment Layer C)
# ---------------------------------------------------------------------------


def _normalize_path(path: str) -> str:
    """Lexically normalize *path* without touching the filesystem.

    Expands a leading ``~``/``~user`` and collapses ``.``/``..`` segments. No
    I/O occurs (the engine never reads the filesystem), so symlinks are not
    resolved — this is intentional and noted as a known limit on the rule.

    Args:
        path: A filesystem path string.

    Returns:
        The normalized absolute-or-relative path.
    """
    return os.path.normpath(os.path.expanduser(path))


def _is_within(child: str, root: str) -> bool:
    """Return True if *child* resolves at or under *root* (lexically).

    Args:
        child: Candidate path (already normalized).
        root: Containment root (already normalized).

    Returns:
        True when *child* equals *root* or is nested beneath it.
    """
    if child == root:
        return True
    # Compare with a trailing separator so "/a/bc" is not considered under "/a/b".
    return child.startswith(root.rstrip(os.sep) + os.sep)


@PolicyRule.register(
    name="path_within_root",
    description=(
        "Allowlist containment: the target path must resolve at or under the "
        "session project_root. Returns True (allowed) when the path is contained, "
        "False (violation) when it escapes the root. Use directly (not wrapped in "
        "'not') — it is already an allowlist. Relative paths are resolved from "
        "project_root before containment is checked. "
        "When project_root is unknown (None) the rule fails open (allows), since "
        "containment is impossible without a root. Paths are normalized "
        "lexically (no filesystem I/O), so '..' is collapsed but symlinks are "
        "not resolved — an evadable edge documented, not pretended."
    ),
    params_schema={
        "field": {
            "type": "string",
            "default": _DEFAULT_ROOT_FIELD,
            "required": False,
            "path": "full",
            "description": f"Step field path of the target (default: {_DEFAULT_ROOT_FIELD!r})",
        },
        "target_kinds": {
            "type": "array",
            "items": {"type": "string", "enum": _KIND_ENUM},
            "required": False,
            "description": "Only enforce when current kind is in this list (default: all)",
        },
        "target_verb": {
            "type": "string",
            "enum": _VERB_ENUM,
            "required": False,
            "description": "Only enforce when current verb matches this single verb",
        },
        "target_verbs": {
            "type": "array",
            "items": {"type": "string", "enum": _VERB_ENUM},
            "required": False,
            "description": (
                "Only enforce when current verb is in this list. Use to scope to "
                "write verbs (e.g. ['POST', 'PATCH', 'DELETE']) so reads outside "
                "the root are not blocked. kinds with no verb (e.g. "
                "step.exec) are always in scope."
            ),
        },
    },
    example_params={
        "field": "properties.target.host",
        "target_kinds": ["step.resource", "step.exec"],
        "target_verbs": ["POST", "PATCH"],
    },
    enforcement_points=["step_execution"],
)
def check_path_within_root(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False when the target path escapes ``project_root`` (allowlist).

    Args:
        data: Structured step view (with ``properties``).
        params: ``field`` (default ``properties.target.host``), optional
            ``target_kinds`` / ``target_verb`` / ``target_verbs`` scoping.
        context: Rule context exposing ``project_root``.

    Returns:
        True when contained (or not applicable / root unknown); False when the
        path resolves outside the project root.
    """
    target_types = params.get("target_kinds")
    if target_types and data.kind not in target_types:
        return True
    target_verb = params.get("target_verb")
    if target_verb and data.verb != target_verb:
        return True
    target_verbs = params.get("target_verbs")
    if target_verbs:
        verb = data.verb
        # kinds that carry no verb (step.exec) are always in scope; only a
        # present-but-unlisted verb is excluded.
        if verb is not None and verb not in target_verbs:
            return True

    root = context.project_root
    if not root:
        return True  # No root known — containment impossible; fail open.

    field = params.get("field", _DEFAULT_ROOT_FIELD)
    raw = _resolve_field(data, field)
    if not raw:
        return True  # No target path on this step — nothing to contain.

    norm_root = _normalize_path(str(root))
    candidate = str(raw)
    norm_candidate = _normalize_path(candidate)
    if not os.path.isabs(norm_candidate):
        # Relative paths are interpreted against the project root.
        norm_candidate = _normalize_path(os.path.join(norm_root, candidate))

    return _is_within(norm_candidate, norm_root)
