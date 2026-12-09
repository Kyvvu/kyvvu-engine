# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Named data passed to policy rules at each enforcement point."""

from __future__ import annotations

from dataclasses import dataclass, fields
from typing import Any

from kyvvu_engine.schemas import Behavior


@dataclass(frozen=True, slots=True, kw_only=True)
class RuleView:
    """The intended step fields visible to step-execution rules."""

    kind: str
    verb: str | None
    step_name: str
    input: dict[str, Any] | None
    properties: dict[str, Any]

    @classmethod
    def from_behavior(cls, behavior: Behavior) -> RuleView:
        """Select the intended step fields visible to rules."""
        return cls(
            kind=behavior.kind.value,
            verb=behavior.verb.value if behavior.verb else None,
            step_name=behavior.step_name,
            input=behavior.input,
            properties=behavior.properties,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class RegistrationView:
    """The known agent fields visible to registration rules."""

    agent_id: str | None = None
    agent_key: str | None = None
    name: str | None = None
    purpose: str | None = None
    description: str | None = None
    owner_id: str | None = None
    maintainer_id: str | None = None
    risk_classification: str | None = None
    environment: str | None = None
    declared_tools: list[str] | None = None
    metadata: dict[str, Any] | None = None

    @classmethod
    def from_agent_data(cls, agent_data: dict[str, Any]) -> RegistrationView:
        """Select known fields from an agent response, ignoring extras."""
        return cls(**{
            field.name: agent_data[field.name]
            for field in fields(cls)
            if field.name in agent_data
        })
