# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Flow / taint / conditional successor / compound policy rules."""

from __future__ import annotations

from typing import Any

from kyvvu_engine.rules._context import RuleContext
from kyvvu_engine.rules._helpers import (
    _evaluate_condition,
    _resolve_field,
    _step_matches_filter,
)
from kyvvu_engine.rules._registry import PolicyRule
from kyvvu_engine.schemas import _KIND_ENUM, _VERB_ENUM
from kyvvu_engine.views import RegistrationView, RuleView


def _condition_spec() -> dict[str, Any]:
    """The shape of one sub-condition of ``all_of`` / ``any_of`` / ``not``.

    Exactly the two keys the compound rules read: ``rule_type`` (``sub["rule_type"]``)
    and ``params`` (``sub.get("params", {})``). Anything else would be ignored
    at evaluation, so it is refused at load, as ``trigger_condition`` refuses
    an unknown key. What ``rule_type`` names, and the condition's own
    params, are checked against that rule by the registry.
    """
    return {
        "type": "object",
        "properties": {
            "rule_type": {
                "type": "string",
                "required": True,
                "description": "A registered rule name",
            },
            "params": {
                "type": "object",
                "required": False,
                "description": "That rule's params, checked against its own schema (default: none)",
            },
        },
    }


@PolicyRule.register(
    name="conditional_successor_required",
    description=("If the previous step matches a trigger condition, the current step must satisfy successor constraints."),
    params_schema={
        "trigger_kinds": {
            "type": "array",
            "items": {"type": "string", "enum": _KIND_ENUM},
            "required": True,
            "description": "Trigger previous kinds",
        },
        "trigger_condition": {
            "type": "object",
            "required": True,
            "path": "full",
            "description": "Condition on a previous step field",
            "properties": {
                "field": {
                    "type": "string",
                    "required": True,
                    "description": "Full step field path on the previous step, e.g. 'properties.target.trust'",
                },
                "op": {
                    "type": "string",
                    "required": True,
                    "enum": ["below", "above", "equals", "contains"],
                    "description": "Comparison; 'below' and 'above' need a numeric value",
                },
                "value": {
                    "required": True,
                    "description": "Value compared against the field; any type, a number for 'below' and 'above'",
                },
            },
        },
        "required_kind": {
            "type": "string",
            "enum": _KIND_ENUM,
            "required": False,
            "description": "Current step must be this type",
        },
        "forbidden_kinds": {
            "type": "array",
            "items": {"type": "string", "enum": _KIND_ENUM},
            "required": False,
            "description": "Current step must not be these types",
        },
    },
    example_params={
        "trigger_kinds": ["step.resource"],
        "trigger_condition": {"field": "properties.target.trust", "op": "equals", "value": "external"},
        "required_kind": "step.gate",
    },
    enforcement_points=["step_execution"],
)
def check_conditional_successor_required(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Enforce successor constraints when the previous step matches a trigger condition.

    "Previous" is the most recent step that happened: an open intent or a
    blocked, failed or abandoned attempt is looked past, so a trigger counts
    only once it has completed, and a successor only once it has. Where
    ``required_kind`` is ``step.gate``, a gate that did not pass (pending,
    denied, or with no decision) is looked past too: the trigger before it
    stays the previous step, and the current step must itself be a gate
    until one passes.
    """
    required = params.get("required_kind")
    prev = context.get_previous_step(required)
    if not prev:
        return True
    prev_type = prev.kind.value
    if prev_type not in params["trigger_kinds"]:
        return True
    cond = params["trigger_condition"]
    field_value = _resolve_field(RuleView.from_behavior(prev), cond.get("field", ""))
    if not _evaluate_condition(field_value, cond.get("op", ""), cond.get("value")):
        return True
    current_type = data.kind
    forbidden = params.get("forbidden_kinds") or []
    if required and current_type != required:
        return False
    if forbidden and current_type in forbidden:
        return False
    return True


@PolicyRule.register(
    name="tainted_path_block",
    description=(
        "Block the target step if any prior step in the task matches the taint pattern. Models 'credential read → exec block' and similar tainted paths."
    ),
    params_schema={
        "taint_kind": {"type": "string", "enum": _KIND_ENUM, "required": True, "description": "Kind that taints the path"},
        "taint_verb": {
            "type": "string",
            "enum": _VERB_ENUM,
            "required": False,
            "description": "Also require this verb on the taint step",
        },
        "taint_property_filter": {"type": "object", "required": False, "path": "property", "description": "Property filter on the taint step"},
        "taint_output_filter": {"type": "object", "required": False, "path": "output", "description": "Filter on the taint step's output (relative to output)"},
        "target_kinds": {
            "type": "array",
            "items": {"type": "string", "enum": _KIND_ENUM},
            "required": True,
            "description": "Kinds blocked by taint",
        },
        "target_verb": {
            "type": "string",
            "enum": _VERB_ENUM,
            "required": False,
            "description": "Only block when current verb matches",
        },
    },
    example_params={
        "taint_kind": "step.credential",
        "target_kinds": ["step.exec"],
    },
    enforcement_points=["step_execution"],
)
def check_tainted_path_block(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False (block) if the path is tainted and the current step is a target."""
    if data.kind not in params["target_kinds"]:
        return True
    target_verb = params.get("target_verb")
    if target_verb and data.verb != target_verb:
        return True
    taint_type = params["taint_kind"]
    taint_verb = params.get("taint_verb")
    taint_filter = params.get("taint_property_filter")
    taint_output = params.get("taint_output_filter")
    return not context.history_contains(
        ("taint", taint_type, taint_verb, repr(taint_filter), repr(taint_output)),
        lambda step: _step_matches_filter(step, taint_type, taint_verb, taint_filter, taint_output),
    )


# ---------------------------------------------------------------------------
# Compound / logical rules
# ---------------------------------------------------------------------------


def _sub_label(sub: dict[str, Any]) -> str:
    """Build a concise label for a sub-condition used in explain() output."""
    rule_type = sub["rule_type"]
    p = sub.get("params", {})
    # Summarise key params for common rules
    if rule_type == "current_is":
        parts = [p.get("kind", "")]
        if p.get("verb"):
            parts.append(p["verb"])
        return f"current_is({' '.join(parts)})"
    if rule_type == "history_contains":
        parts = [p.get("kind", "")]
        if p.get("verb"):
            parts.append(p["verb"])
        return f"history_contains({' '.join(parts)})"
    if rule_type == "step_requires_gate":
        return f"step_requires_gate({p.get('gate_kind', '')})"
    if rule_type in ("field_not_empty", "field_in_list", "field_matches_regex"):
        return f"{rule_type}({p.get('field', '')})"
    if rule_type == "not":
        inner = p.get("condition", {})
        return f"not({_sub_label(inner)})"
    return str(rule_type)


@PolicyRule.register(
    name="all_of",
    description=("Compound rule: passes if and only if all sub-conditions pass. Supports arbitrary nesting."),
    params_schema={
        "conditions": {
            "type": "array",
            "items": _condition_spec(),
            "required": True,
            "description": "List of sub-condition objects, each with ``rule_type`` and ``params``",
        },
    },
    example_params={
        "conditions": [
            {"rule_type": "field_not_empty", "params": {"field": "step_name"}},
            {"rule_type": "working_hours_only", "params": {"start_hour": 9, "end_hour": 17}},
        ]
    },
    enforcement_points=["step_execution", "agent_registration"],
)
def check_all_of(data: RuleView | RegistrationView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return True only if every sub-condition passes.

    Intentionally does **not** short-circuit — all conditions are evaluated
    even after the first failure so that ``violation_details`` contains the
    full set of sub-results for explain / debug output.
    """
    sub_results = []
    all_passed = True
    for sub in params["conditions"]:
        fn = PolicyRule.get_rule_function(sub["rule_type"])
        context.last_violation_details = None
        passed = fn(data, sub.get("params", {}), context)
        entry: dict[str, Any] = {
            "rule_type": sub["rule_type"],
            "label": _sub_label(sub),
            "passed": passed,
        }
        # Capture nested sub_results from compound children
        if context.last_violation_details and "sub_results" in context.last_violation_details:
            entry["sub_results"] = context.last_violation_details["sub_results"]
        if not passed:
            all_passed = False
        sub_results.append(entry)
    if not all_passed:
        context.last_violation_details = {"sub_results": sub_results}
    return all_passed


@PolicyRule.register(
    name="any_of",
    description=("Compound rule: passes if at least one sub-condition passes. Supports arbitrary nesting."),
    params_schema={
        "conditions": {
            "type": "array",
            "items": _condition_spec(),
            "required": True,
            "description": "List of sub-condition objects, each with ``rule_type`` and ``params``",
        },
    },
    example_params={
        "conditions": [
            {"rule_type": "field_not_empty", "params": {"field": "step_name"}},
            {"rule_type": "field_in_list", "params": {"field": "kind", "values": ["step.model"]}},
        ]
    },
    enforcement_points=["step_execution", "agent_registration"],
)
def check_any_of(data: RuleView | RegistrationView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return True if at least one sub-condition passes.

    Intentionally does **not** short-circuit — all conditions are evaluated
    so that ``violation_details`` contains full sub-results for explain output.
    """
    sub_results = []
    any_passed = False
    for sub in params["conditions"]:
        fn = PolicyRule.get_rule_function(sub["rule_type"])
        context.last_violation_details = None
        passed = fn(data, sub.get("params", {}), context)
        entry: dict[str, Any] = {
            "rule_type": sub["rule_type"],
            "label": _sub_label(sub),
            "passed": passed,
        }
        if context.last_violation_details and "sub_results" in context.last_violation_details:
            entry["sub_results"] = context.last_violation_details["sub_results"]
        if passed:
            any_passed = True
        sub_results.append(entry)
    if not any_passed:
        context.last_violation_details = {"sub_results": sub_results}
    return any_passed


@PolicyRule.register(
    name="not",
    description=("Compound rule: negates a single sub-condition. Supports arbitrary nesting."),
    params_schema={
        "condition": {
            **_condition_spec(),
            "required": True,
            "description": "Single sub-condition object with ``rule_type`` and ``params``",
        },
    },
    example_params={
        "condition": {
            "rule_type": "field_in_list",
            "params": {"field": "kind", "values": ["step.unknown"]},
        }
    },
    enforcement_points=["step_execution", "agent_registration"],
)
def check_not(data: RuleView | RegistrationView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return the negation of the sub-condition."""
    sub = params["condition"]
    fn = PolicyRule.get_rule_function(sub["rule_type"])
    context.last_violation_details = None
    passed = fn(data, sub.get("params", {}), context)
    result = not passed
    if not result:
        context.last_violation_details = {
            "sub_results": [
                {
                    "rule_type": sub["rule_type"],
                    "label": _sub_label(sub),
                    "passed": passed,
                    "reason": "negation failed — inner condition passed",
                }
            ],
        }
    return result
