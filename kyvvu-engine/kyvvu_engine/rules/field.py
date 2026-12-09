# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Field-level policy rules (agent_registration + step_execution enforcement points)."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import re2

from kyvvu_engine.author_regex import compile_author_regex
from kyvvu_engine.rules._context import RuleContext
from kyvvu_engine.rules._helpers import _resolve_field
from kyvvu_engine.rules._registry import PolicyRule
from kyvvu_engine.views import RegistrationView, RuleView


def _is_empty(value: Any) -> bool:
    """Return True if ``value`` counts as empty for ``field_not_empty``.

    ``None``, a string that is empty or only whitespace, and an empty list,
    tuple, set, frozenset or mapping are empty: ``declared_tools=[]``
    declares no tools, and a purpose of ``"   "`` documents nothing. ``False``
    and ``0`` are values, not absences.
    """
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, (list, tuple, set, frozenset, Mapping)):
        return len(value) == 0
    return False


@PolicyRule.register(
    name="field_not_empty",
    description=(
        "Checks that a field has a non-empty value. Absent, null, an empty or "
        "whitespace-only string, and an empty list, tuple, set or mapping are "
        "empty; false and 0 are values. Step fields use kind, verb, "
        "step_name, input.<path>, or properties.<path>."
    ),
    params_schema={"field": {"type": "string", "required": True, "path": "full", "description": "Step field path or registration field name"}},
    example_params={"field": "step_name"},
    enforcement_points=["agent_registration", "step_execution"],
)
def check_field_not_empty(data: RuleView | RegistrationView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False if the field is absent or empty (see ``_is_empty``)."""
    field = params["field"]
    value = _resolve_field(data, field)
    passed = not _is_empty(value)
    if not passed:
        context.last_violation_details = {"field": field, "value": value}
    return passed


@PolicyRule.register(
    name="field_in_list",
    description=(
        "Checks that a field value is in a list of allowed values. "
        "Step fields use kind, verb, step_name, input.<path>, or properties.<path>."
    ),
    params_schema={
        "field": {"type": "string", "required": True, "path": "full", "description": "Step field path or registration field name"},
        "values": {"type": "array", "required": True, "description": "Allowed values"},
    },
    example_params={"field": "step_name", "values": ["fetch_invoice"]},
    enforcement_points=["agent_registration", "step_execution"],
)
def check_field_in_list(data: RuleView | RegistrationView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return True if the field value is in the allowed list."""
    field = params["field"]
    value = _resolve_field(data, field)
    passed = value in params["values"]
    if not passed:
        context.last_violation_details = {"field": field, "value": value}
    return passed


@PolicyRule.register(
    name="field_matches_regex",
    description=(
        "Checks that a field value matches an RE2 regular expression pattern "
        "(no lookaround or backreferences). "
        "The pattern is searched anywhere in the value; "
        "anchor with ^ and $ for a whole-value match. "
        "Step fields use kind, verb, step_name, input.<path>, or properties.<path>."
    ),
    params_schema={
        "field": {"type": "string", "required": True, "path": "full", "description": "Step field path or registration field name"},
        "pattern": {"type": "string", "required": True, "description": "RE2 regex; no lookaround or backreferences; anchor with ^ and $"},
    },
    example_params={"field": "step_name", "pattern": "^example$"},
    enforcement_points=["agent_registration", "step_execution"],
)
def check_field_matches_regex(data: RuleView | RegistrationView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return True if the field value matches the regex pattern."""
    field = params["field"]
    value = _resolve_field(data, field)
    text = str(value) if value is not None else ""
    # Use pre-compiled pattern from PolicyStore (C.2) when available.
    compiled = context.compiled_params(params.get("_policy_id"))
    if compiled and "pattern" in compiled:
        passed = bool(compiled["pattern"].search(text))
    else:
        try:
            passed = bool(compile_author_regex(params["pattern"]).search(text))
        except re2.error:
            passed = False
    if not passed:
        context.last_violation_details = {"field": field, "value": text}
    return passed
