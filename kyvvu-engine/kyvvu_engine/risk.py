# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The one definition of what ``risk_classification`` on a policy means.

A policy's ``risk_classification`` means **this class or above**, ordered
``minimal < limited < high`` (``unacceptable`` sits above ``high``): ``limited``
covers limited and high agents, ``minimal`` covers every classified agent, and
``None`` covers every agent, classified or not. So does a class name the order
does not know (a typo, ``unclassified``): assignment has always treated it as no
filter, and the engine now agrees rather than silently never running it.

Both halves of the platform ask this question. The API's assignment filter
uses the same ordering, and its risk-agreement test checks that assigned
policies are also evaluated by the engine.
"""
from __future__ import annotations

# Lowest to highest. The position is the level.
RISK_ORDER: tuple[str, ...] = ("minimal", "limited", "high", "unacceptable")

# Every value an agent's ``risk_classification`` can hold: the ordered classes
# plus ``unclassified``, the registration default. The values the
# ``step_forbidden_for_classification`` rule accepts in
# ``agent_risk_classifications``, which it compares exactly.
AGENT_RISK_CLASSIFICATIONS: tuple[str, ...] = (*RISK_ORDER, "unclassified")

_LEVELS: dict[str, int] = {name: level for level, name in enumerate(RISK_ORDER)}


def risk_level(value: str | None) -> int:
    """Return the numeric level of a risk class; ``-1`` for none or unknown.

    Args:
        value: A class name in any case, or ``None``.

    Returns:
        ``0`` for ``minimal`` up to ``3`` for ``unacceptable``; ``-1`` for
        ``None`` and for a name outside :data:`RISK_ORDER`.
    """
    if value is None:
        return -1
    return _LEVELS.get(str(value).lower(), -1)


def classes_covered_by(policy_class: str | None) -> tuple[str, ...]:
    """Return every known agent class a policy of *policy_class* applies to.

    Args:
        policy_class: The policy's ``risk_classification``.

    Returns:
        The classes at or above it, lowest first; empty for ``None`` and for an
        unknown name, both of which mean "all agents" and are not expressed as
        classes.
    """
    level = risk_level(policy_class)
    if level < 0:
        return ()
    return RISK_ORDER[level:]
