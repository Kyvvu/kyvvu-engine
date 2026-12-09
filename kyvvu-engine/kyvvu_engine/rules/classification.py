# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Classification / access-control policy rules (step_execution enforcement point)."""
from __future__ import annotations

from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from kyvvu_engine.risk import AGENT_RISK_CLASSIFICATIONS
from kyvvu_engine.rules._context import RuleContext
from kyvvu_engine.rules._helpers import _matches_attribute_filter
from kyvvu_engine.rules._registry import PolicyRule
from kyvvu_engine.schemas import _KIND_ENUM, _VERB_ENUM
from kyvvu_engine.views import RuleView

# ``working_hours_only``'s timezone when the policy names none. Declared as the
# param's ``default`` and read by the rule from here, so the two cannot drift.
_DEFAULT_TIMEZONE = "UTC"


@PolicyRule.register(
    name="step_forbidden_for_classification",
    description="Specific kinds are forbidden for agents with certain risk classifications.",
    params_schema={
        "forbidden_kind": {"type": "string", "enum": _KIND_ENUM, "required": True, "description": "Forbidden kind value"},
        "agent_risk_classifications": {
            "type": "array",
            "items": {"type": "string", "enum": sorted(AGENT_RISK_CLASSIFICATIONS)},
            "required": True,
            "description": "Risk tiers this applies to, compared exactly with the agent's (lower case)",
        },
        "forbidden_verb": {
            "type": "string", "enum": _VERB_ENUM, "required": False,
            "description": "Only forbid when verb matches",
        },
        "target_property_filter": {"type": "object", "required": False, "path": "property", "description": "Additional property conditions"},
    },
    example_params={"forbidden_kind": "step.exec", "agent_risk_classifications": ["high"]},
    enforcement_points=["step_execution"],
)
def check_step_forbidden_for_classification(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False when the agent's classification is restricted and kind is forbidden."""
    agent = context.get_current_agent()
    if not agent:
        return True
    if agent.risk_classification not in params["agent_risk_classifications"]:
        return True
    if data.kind != params["forbidden_kind"]:
        return True
    forbidden_verb = params.get("forbidden_verb")
    if forbidden_verb and data.verb != forbidden_verb:
        return True
    if not _matches_attribute_filter(data.properties, params.get("target_property_filter")):
        return True
    return False


@PolicyRule.register(
    name="working_hours_only",
    description=(
        "Agent can only operate within specified business hours. "
        "Supports IANA timezone names via the optional ``timezone`` param "
        "(defaults to UTC). Supports overnight windows when "
        "``start_hour >= end_hour`` (e.g. 22–06)."
    ),
    params_schema={
        "start_hour": {
            "type": "integer", "minimum": 0, "maximum": 23, "required": True,
            "description": "Inclusive start hour (0-23)",
        },
        "end_hour": {
            "type": "integer", "minimum": 0, "maximum": 24, "required": True,
            "description": "Exclusive end hour (0-24); 24 and 0 both mean until midnight",
        },
        "timezone": {
            "type": "string", "default": _DEFAULT_TIMEZONE, "required": False,
            "description": f"IANA timezone name (default: {_DEFAULT_TIMEZONE})",
        },
    },
    example_params={"start_hour": 9, "end_hour": 17, "timezone": "Europe/Amsterdam"},
    enforcement_points=["step_execution"],
)
def check_working_hours_only(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return True if the local hour is within the configured window.

    The hour is that of the evaluated behavior's ``timestamp``
    (``context.now``), recorded by the client when the intent was formed, in
    the configured timezone. The wall clock is never read, so a
    preflight is judged at the time the intent was formed and a replay of the
    recorded behavior gives the same verdict.

    For same-day windows (start < end): passes when start <= hour < end.
    For overnight windows (start >= end): passes when hour >= start or hour < end.

    Raises:
        ValueError: The context carries no evaluation time. The engine always
            supplies one at ``step_execution``; the raise is counted as a
            violation, so a context built without one fails closed.
    """
    if context.now is None:
        raise ValueError(
            "working_hours_only needs the evaluated behavior's timestamp; "
            "this rule context has no evaluation time"
        )
    tz_name = params.get("timezone", _DEFAULT_TIMEZONE)
    try:
        tz = ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, KeyError):
        tz = ZoneInfo(_DEFAULT_TIMEZONE)
    hour = context.now.astimezone(tz).hour
    start = params["start_hour"]
    end = params["end_hour"]
    if start < end:
        # Same-day window: e.g. 09:00–17:00
        return bool(start <= hour < end)
    else:
        # Overnight window: e.g. 22:00–06:00
        return bool(hour >= start or hour < end)


@PolicyRule.register(
    name="step_name_in_allowlist",
    description="Step name must appear in the agent's declared allowlist field.",
    params_schema={
        "agent_field": {"type": "string", "required": True, "path": "agent", "description": "Agent attribute holding the allowlist"},
        "target_kinds": {
            "type": "array", "items": {"type": "string", "enum": _KIND_ENUM},
            "required": False, "description": "Only enforce for these kinds",
        },
    },
    example_params={"agent_field": "declared_tools", "target_kinds": ["step.resource", "step.exec"]},
    enforcement_points=["step_execution"],
)
def check_step_name_in_allowlist(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False if the step name is not in the agent's declared allowlist.

    Returns False (violation) when declared_tools is None, empty, or missing —
    agents must explicitly declare their tool surface.
    """
    target_types = params.get("target_kinds")
    if target_types and data.kind not in target_types:
        return True
    agent = context.get_current_agent()
    if not agent:
        return True
    allowlist = getattr(agent, params["agent_field"], None)
    if not allowlist:
        return False
    return data.step_name in allowlist
