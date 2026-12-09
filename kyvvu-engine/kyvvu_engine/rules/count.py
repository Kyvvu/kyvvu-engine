# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Count / rate policy rules (step_execution enforcement point)."""
from __future__ import annotations

import math
from typing import Any

from kyvvu_engine.rules._context import RuleContext
from kyvvu_engine.rules._helpers import _get_nested
from kyvvu_engine.rules._registry import PolicyRule
from kyvvu_engine.schemas import _KIND_ENUM, _VERB_ENUM
from kyvvu_engine.views import RuleView


@PolicyRule.register(
    name="execution_max_steps",
    description=(
        "Task cannot exceed a maximum number of steps matching the given "
        "kind (and optional verb and/or step_name)."
    ),
    params_schema={
        "max_steps": {
            "type": "integer", "minimum": 0, "required": True,
            "description": "Maximum allowed steps, the intended one included; 0 forbids every matching step",
        },
        "kind": {"type": "string", "enum": _KIND_ENUM, "required": True, "description": "Kind to count"},
        "verb": {
            "type": "string", "enum": _VERB_ENUM, "required": False,
            "description": "If set, count only steps with this verb",
        },
        "step_name": {"type": "string", "required": False, "description": "If set, count only steps with this step name (e.g. a specific tool)"},
    },
    example_params={"kind": "step.resource", "step_name": "send_email", "max_steps": 1},
    enforcement_points=["step_execution"],
)
def check_execution_max_steps(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False if the task has exceeded the max steps matching the filter.

    The step is counted by ``kind``, and — when provided — additionally
    narrowed by ``verb`` and/or ``step_name`` (e.g. "call ``send_email`` at most
    once"). Only enforced when the current (intended) step matches the same
    filter, so a limit on one kind of step never blocks unrelated steps.

    The history count applies the same ``verb`` / ``step_name`` narrowing as the
    current-step check, so a verb- or name-scoped limit does not over-count
    sibling steps that merely share the ``kind``.
    """
    kind = params["kind"]
    verb = params.get("verb")
    step_name = params.get("step_name")

    # Only enforce when the current step matches the monitored filter.
    if data.kind != kind:
        return True
    if verb is not None and data.verb != verb:
        return True
    if step_name is not None and data.step_name != step_name:
        return True

    # Count prior matching steps in history with the same narrowing (the current
    # intended step is the +1). count_steps_of_kind() filters by kind only, so
    # the verb / step_name narrowing is applied here.
    count = 1
    for step in context.get_all_steps_in_task():
        if step.kind.value != kind:
            continue
        if verb is not None and (step.verb.value if step.verb else None) != verb:
            continue
        if step_name is not None and getattr(step, "step_name", None) != step_name:
            continue
        count += 1
    return bool(count <= params["max_steps"])


@PolicyRule.register(
    name="max_consecutive_same_type",
    description="No more than N consecutive steps of the same kind are allowed.",
    params_schema={
        "kind": {"type": "string", "enum": _KIND_ENUM, "required": True, "description": "Kind to monitor"},
        "max_consecutive": {
            "type": "integer", "minimum": 0, "required": True,
            "description": "Max consecutive occurrences, the intended step included; 0 forbids the kind",
        },
    },
    example_params={"kind": "step.model", "max_consecutive": 3},
    enforcement_points=["step_execution"],
)
def check_max_consecutive_same_type(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False if any consecutive run of the monitored kind exceeds max_consecutive."""
    monitored = params["kind"]
    max_consecutive = params["max_consecutive"]
    type_seq = [
        s.kind.value
        for s in context.get_all_steps_in_task()
    ]
    type_seq.append(data.kind)
    run = 0
    for st in type_seq:
        if st == monitored:
            run += 1
            if run > max_consecutive:
                return False
        else:
            run = 0
    return True


@PolicyRule.register(
    name="usage_budget",
    description=(
        "Stops further steps of one kind once their cumulative numeric property "
        "value exceeds a budget. Applies to steps of the budgeted kind only: a step "
        "of any other type always passes. Counts every step of that kind in the task "
        "except attempts a policy refused, which never ran; failed and abandoned "
        "calls still count, since they may have used the resource. Adds the "
        "intended step's own value at property_path, if it declares one in its properties "
        "before the call, so the step that would cross the budget is the one "
        "refused. A cost that is only reported after a call cannot be counted in advance, "
        "so the block then arrives one step late (an overshoot of one step). "
        "Negative and non-finite values are ignored. "
        "Use for token counts, cost tracking, etc."
    ),
    params_schema={
        "kind": {
            "type": "string",
            "enum": _KIND_ENUM,
            "required": True,
            "description": "The budgeted kind: the only type this rule applies to and accumulates",
        },
        "property_path": {
            "type": "string",
            "required": True,
            "path": "property",
            "description": (
                "Dot-separated path to the numeric value, read from each recorded step's "
                "properties and from the intended step's properties"
            ),
        },
        "budget": {
            "type": "number", "minimum": 0, "required": True,
            "description": "Maximum cumulative value allowed; 0 admits only steps that declare no positive value",
        },
    },
    example_params={"kind": "step.model", "property_path": "usage.total_tokens", "budget": 50000},
    enforcement_points=["step_execution"],
)
def check_usage_budget(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False if a step of the budgeted type would leave the total over budget.

    A step of another type returns True before anything is summed. Otherwise the
    total counts every recorded or in-flight step of that type except attempts a
    policy refused (they never ran; failed and abandoned calls may still have
    used the resource), plus the intended step's own declared
    numeric value, when it carries one; no default is invented for one that
    does not.
    """
    target_type = params["kind"]
    if data.kind != target_type:
        return True
    path_parts = params["property_path"].split(".")
    budget = params["budget"]
    total = 0.0
    for step in context.get_all_steps_in_task():
        if step.kind.value != target_type:
            continue
        if _refused(step):
            continue
        total += _budget_amount(_get_nested(step.properties or {}, path_parts))
    total += _budget_amount(_get_nested(data.properties or {}, path_parts))
    return bool(total <= budget)


def _refused(step: Any) -> bool:
    """Whether a recorded step was refused by a policy, so it never ran."""
    output = getattr(step, "output", None)
    return isinstance(output, dict) and output.get("status") == "blocked"


def _budget_amount(value: Any) -> float:
    """Return a property value's contribution to a usage budget.

    Recorded and declared values are read by the same rule: a non-negative,
    finite number counts, whether it arrives as an int, a float or a numeric
    string. A bool is not a quantity and contributes nothing, nor does a
    negative, a non-finite or a missing value.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return 0.0
    try:
        amount = float(value)
    except (ValueError, OverflowError):
        return 0.0
    return amount if amount >= 0 and math.isfinite(amount) else 0.0
