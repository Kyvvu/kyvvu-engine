# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""A policy's ``risk_classification`` means "this class or above".

The order is ``minimal < limited < high``. ``None`` means every agent. Before
this, the store matched the exact class only while assignment read the field as
"at or above", so a policy could be assigned to an agent and never evaluated.
"""
from __future__ import annotations

import itertools
from datetime import datetime, timezone

import pytest

from kyvvu_engine import PolicyEngine
from kyvvu_engine.risk import RISK_ORDER, classes_covered_by, risk_level
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext

_CLASSES = ["minimal", "limited", "high"]


def _policy(name: str, risk: str | None, **kw) -> dict:
    base = {
        "id": abs(hash(name)) % 10_000,
        "name": name,
        "enforcement_point": "step_execution",
        "rule_type": "field_in_list",
        "params": {"field": "kind", "values": ["step.resource"]},
        "severity": "critical",
        "enabled": True,
        "agent_id": None,
        "risk_classification": risk,
    }
    base.update(kw)
    return base


def _policies() -> list[dict]:
    return [
        _policy("p-minimal", "minimal"),
        _policy("p-limited", "limited"),
        _policy("p-high", "high"),
        _policy("p-none", None),
    ]


def _names(engine: PolicyEngine, agent_class: str | None, agent_id: str = "a1") -> set[str]:
    return {
        p.name
        for p in engine._store.get_applicable("step_execution", agent_id, agent_class)
    }


class TestTheSharedOrdering:
    def test_the_order(self) -> None:
        assert RISK_ORDER[:3] == ("minimal", "limited", "high")
        assert [risk_level(c) for c in _CLASSES] == [0, 1, 2]

    def test_unknown_and_none_have_no_level(self) -> None:
        assert risk_level(None) == -1
        assert risk_level("nonsense") == -1
        assert classes_covered_by(None) == ()
        assert classes_covered_by("nonsense") == ()

    def test_case_is_ignored(self) -> None:
        assert risk_level("HIGH") == 2

    def test_a_class_covers_itself_and_above(self) -> None:
        assert classes_covered_by("minimal")[:3] == ("minimal", "limited", "high")
        assert classes_covered_by("high")[0] == "high"


class TestTheStoreMatrix:
    @pytest.mark.parametrize(
        ("agent_class", "expected"),
        [
            ("minimal", {"p-minimal", "p-none"}),
            ("limited", {"p-minimal", "p-limited", "p-none"}),
            ("high", {"p-minimal", "p-limited", "p-high", "p-none"}),
        ],
    )
    def test_an_agent_sees_its_class_and_below_plus_unclassified(
        self, agent_class: str, expected: set[str]
    ) -> None:
        engine = PolicyEngine()
        engine.load_policies(_policies())
        assert _names(engine, agent_class) == expected

    def test_an_agent_with_no_class_at_all_is_evaluated_against_everything(self) -> None:
        """Unchanged: no class given means no class filter (it over-enforces)."""
        engine = PolicyEngine()
        engine.load_policies(_policies())
        assert _names(engine, None) == {"p-minimal", "p-limited", "p-high", "p-none"}

    @pytest.mark.parametrize("agent_class", ["unclassified", "bogus"])
    def test_an_agent_with_an_unknown_class_sees_only_the_unclassified(
        self, agent_class: str
    ) -> None:
        engine = PolicyEngine()
        engine.load_policies(_policies())
        assert _names(engine, agent_class) == {"p-none"}

    def test_a_policy_is_never_returned_twice(self) -> None:
        engine = PolicyEngine()
        engine.load_policies(_policies())
        got = engine._store.get_applicable("step_execution", "a1", "high")
        assert len(got) == len({p.name for p in got})

    def test_a_policy_with_an_unknown_class_applies_to_all_agents(self) -> None:
        """Assignment treats it as no filter; the engine agrees, not never-runs."""
        engine = PolicyEngine()
        engine.load_policies([_policy("p-odd", "unclassified")])
        assert _names(engine, "minimal") == {"p-odd"}
        assert _names(engine, None) == {"p-odd"}

    def test_a_policy_for_another_agent_is_still_filtered(self) -> None:
        engine = PolicyEngine()
        engine.load_policies([_policy("p-mine", "limited", agent_id="a1")])
        assert _names(engine, "high", "a1") == {"p-mine"}
        assert _names(engine, "high", "a2") == set()

    def test_the_assignment_rule_and_the_store_agree_for_every_pair(self) -> None:
        """Assignment skips only when agent < policy; the store must run the rest."""
        for agent_class, policy_class in itertools.product(_CLASSES, _CLASSES):
            engine = PolicyEngine()
            engine.load_policies([_policy("p", policy_class)])
            assignment_accepts = risk_level(agent_class) >= risk_level(policy_class)
            assert (_names(engine, agent_class) == {"p"}) is assignment_accepts


class TestEvaluation:
    @pytest.mark.parametrize(
        ("agent_class", "expected"),
        [("minimal", Action.allow), ("limited", Action.block), ("high", Action.block)],
    )
    def test_a_limited_policy_blocks_limited_and_high_agents(
        self, agent_class: str, expected: Action
    ) -> None:
        engine = PolicyEngine()
        engine.load_policies([_policy("p-limited", "limited")])
        step = Behavior(
            agent_id="a1",
            task_id="t1",
            timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
            kind=ActionKind.step_exec,
            step_name="run",
        )
        ctx = EvalContext(
            agent_id="a1",
            task_id="t1",
            environment="development",
            risk_classification=agent_class,
        )
        assert engine.evaluate(step, ctx).action == expected
