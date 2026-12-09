# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Internal helper functions for policy rule evaluation.

These are pure functions with no I/O.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from kyvvu_engine.views import RegistrationView, RuleView


def _get_prop(properties: Mapping[str, Any], dotpath: str) -> Any:
    """Read a dot-path value from step properties.

    ``_get_prop(properties, "target.zone")`` returns the nested value, or
    ``None`` if any key in the chain is missing.

    Args:
        properties: The structured step properties.
        dotpath: Dot-separated path into the ``properties`` group.

    Returns:
        The value at the path, or ``None`` if not found.
    """
    return _get_nested(properties, dotpath.split("."))


def _resolve_field(data: RuleView | RegistrationView, field: str) -> Any:
    """Resolve a field against the step view or the registration profile."""
    if isinstance(data, RegistrationView):
        root, _, path = field.partition(".")
        value = getattr(data, root, None)
        return _get_nested(value, path.split(".")) if path else value
    if field == "kind":
        return data.kind
    if field == "verb":
        return data.verb
    if field == "step_name":
        return data.step_name
    root, _, path = field.partition(".")
    if root == "input" and path:
        return _get_nested(data.input, path.split("."))
    if root == "properties" and path:
        return _get_nested(data.properties, path.split("."))
    return None


def _matches_attribute_filter(
    properties: Mapping[str, Any], filter_dict: dict[str, Any] | None,
) -> bool:
    """Return True if every key/value pair matches a property (AND).

    Keys are paths relative to step properties.
    None or empty filter_dict matches everything.
    """
    if not filter_dict:
        return True
    for k, v in filter_dict.items():
        actual = _get_prop(properties, k)
        if actual != v:
            return False
    return True


def _evaluate_condition(value: Any, op: str, threshold: Any) -> bool:
    """Evaluate ``value <op> threshold``.

    Supported ops: ``below``, ``above``, ``equals``, ``contains``.
    Returns False on type errors or unknown operator.
    """
    try:
        if op == "below":
            return float(value) < float(threshold)
        if op == "above":
            return float(value) > float(threshold)
        if op == "equals":
            return bool(value == threshold)
        if op == "contains":
            return bool(threshold in value)
    except (TypeError, ValueError):
        pass
    return False


def _get_nested(obj: Any, parts: list[str]) -> Any:
    """Traverse *obj* by the sequence of *parts* keys, returning ``None`` on miss.

    Args:
        obj: Starting dict or object.
        parts: Ordered sequence of keys to traverse.

    Returns:
        The value at the leaf, or ``None`` if any key is missing.
    """
    node = obj
    for part in parts:
        if not isinstance(node, Mapping):
            return None
        node = node.get(part)
    return node


def _step_matches_filter(
    step: Any,
    kind: str | None,
    verb: str | None,
    property_filter: dict[str, Any] | None,
    output_filter: dict[str, Any] | None = None,
) -> bool:
    """Return True if a history step matches the given filter criteria."""
    if kind and step.kind.value != kind:
        return False
    if verb is not None:
        step_verb = step.verb.value if step.verb else None
        if step_verb != verb:
            return False
    if property_filter:
        step_props = step.properties if isinstance(step.properties, dict) else {}
        if not _matches_attribute_filter(step_props, property_filter):
            return False
    if output_filter:
        step_output = step.output if isinstance(step.output, dict) else {}
        if not _matches_attribute_filter(step_output, output_filter):
            return False
    return True


#: Outcome statuses that leave a step in history as an attempt only.
_UNSUCCESSFUL_STATUSES = frozenset({"blocked", "failed", "abandoned"})

#: The kind whose steps count only when their decision is ``pass``.
_GATE_KIND = "step.gate"


def _happened(step: Any) -> bool:
    """Whether a recorded step happened, and so can satisfy a requirement.

    This is the one definition of "happened" shared by the path and flow
    rules. An open intent has no step number: it was proposed and has not
    completed. Blocked, failed and abandoned outcomes remain in history as
    attempts, but none of them happened in the sense a requirement needs.

    Args:
        step: A history entry (a :class:`~kyvvu_engine.schemas.Behavior`).

    Returns:
        ``True`` if the step has a step number and an outcome that is not
        blocked, failed or abandoned.
    """
    output = getattr(step, "output", None)
    return getattr(step, "seq", None) is not None and not (
        isinstance(output, dict)
        and output.get("status") in _UNSUCCESSFUL_STATUSES
    )


def _pending(step: Any) -> bool:
    """Whether *step* is an open intent: proposed, with no outcome yet.

    An open intent has no step number. A recorded attempt (blocked, failed,
    abandoned) always has one, so it is never pending.

    Args:
        step: A history entry.

    Returns:
        ``True`` for an intent still awaiting its outcome.
    """
    return getattr(step, "seq", None) is None


def _gate_decision(step: Any) -> str | None:
    """Return the recorded decision of a gate that happened, or ``None``.

    Args:
        step: A history entry.

    Returns:
        ``output.decision`` when *step* is a ``step.gate`` that happened;
        ``None`` for any other step, for a gate that did not happen, and for a
        gate that recorded no decision.
    """
    if step.kind.value != _GATE_KIND or not _happened(step):
        return None
    output = step.output if isinstance(step.output, dict) else {}
    decision = output.get("decision")
    return decision if isinstance(decision, str) else None


def _gate_passed(step: Any) -> bool:
    """Whether *step* is a gate that happened and recorded ``decision: pass``.

    This is what every gate rule means by "a gate" unless a param asks for
    another decision: a pending gate, a denied one and one with no decision
    do not count.

    Args:
        step: A history entry.

    Returns:
        ``True`` only for a passed ``step.gate``.
    """
    return _gate_decision(step) == "pass"


def _counts_for(step: Any, required_kind: str | None) -> bool:
    """Whether *step* counts as the previous step for a successor obligation.

    Used by ``conditional_successor_required`` through
    :meth:`~kyvvu_engine.rules._context.RuleContext.get_previous_step`. A
    step that did not happen is looked past. Where the required kind is
    ``step.gate``, a gate that did not pass is looked past as well, so the
    trigger stays the previous step until a gate passes: proposing a gate, or
    having one denied, cannot discharge the obligation.

    ``step_directly_preceded_by`` deliberately does not use this: there no
    gate is looked past. A gate still awaiting its decision, or one that
    happened and did not pass, is the immediate predecessor and refuses the
    target.

    Args:
        step: A history entry.
        required_kind: The kind the rule requires, if any.

    Returns:
        ``True`` if the rule should treat *step* as having happened.
    """
    if not _happened(step):
        return False
    if required_kind == _GATE_KIND and step.kind.value == _GATE_KIND:
        return _gate_passed(step)
    return True
