# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Recorded behavior ordinals use seq throughout the engine."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext


def _behavior(kind: ActionKind, **fields: object) -> Behavior:
    return Behavior(
        agent_id="sequence-agent",
        task_id="sequence-task",
        kind=kind,
        step_name=kind.value,
        **fields,
    )


def test_behavior_serializes_an_ordinal_as_seq_only() -> None:
    behavior = _behavior(ActionKind.step_exec, seq=7)

    wire = behavior.model_dump(mode="json", exclude_none=True)
    assert behavior.seq == 7
    assert wire["seq"] == 7
    assert "step" not in wire

    with pytest.raises(ValidationError):
        _behavior(ActionKind.step_exec, step=7)


def test_recorded_seq_satisfies_a_predecessor_rule() -> None:
    engine = PolicyEngine()
    engine.load_policies([{
        "name": "Require an approval gate",
        "enforcement_point": "step_execution",
        "rule_type": "step_directly_preceded_by",
        "params": {"required_kind": "step.gate", "target_kinds": ["step.exec"]},
        "severity": "critical",
    }])

    recorded = engine.record(_behavior(ActionKind.step_gate, output={"decision": "pass"}))
    result = engine.evaluate(
        _behavior(ActionKind.step_exec),
        EvalContext(
            agent_id="sequence-agent",
            task_id="sequence-task",
            environment="development",
        ),
    )

    assert recorded.seq == 1
    assert "step" not in recorded.model_dump(mode="json")
    assert result.action == Action.allow
