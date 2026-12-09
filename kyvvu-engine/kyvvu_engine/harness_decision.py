# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The decision contract shared by harness integrations."""

from collections.abc import Sequence
from typing import Literal

from kyvvu_engine.schemas import Action, PolicyResult


def harness_decision(
    action: Action,
    policies: Sequence[PolicyResult],
    *,
    can_show_warning: bool,
) -> Literal["allow", "warn", "ask", "deny"]:
    """Classify a verdict; ``warn`` means allow with a visible warning.

    Agents unable to show a warning while continuing must ask instead. Only
    a nonempty set of violated requirements all satisfied by a human passing
    gate may ask on a block; evaluation errors and violations no approval
    can resolve cannot qualify. Capability
    failures are handled by the integration protocol.
    """
    if action is Action.allow:
        return "allow"
    if action is Action.warn:
        return "warn" if can_show_warning else "ask"
    violated = [policy for policy in policies if policy.violated]
    if violated and all(
        policy.rule_type == "step_requires_gate"
        and not {"error", "unresolvable"} & set(policy.violation_details or {})
        and policy.rule_params.get("gate_kind") in (None, "", "human")
        and policy.rule_params.get("gate_decision", "pass") == "pass"
        for policy in violated
    ):
        return "ask"
    return "deny"
