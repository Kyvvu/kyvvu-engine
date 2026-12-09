"""Output filters are their own params; property filters read properties only."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from kyvvu_engine import PolicyEngine
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext, Verb


def _behavior(kind: ActionKind, *, verb: Verb | None = None, output: dict[str, Any] | None = None,
              properties: dict[str, Any] | None = None, name: str = "step") -> Behavior:
    return Behavior(
        agent_id="agent-1", task_id="task-1", timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=kind, verb=verb, step_name=name, properties=properties or {}, output=output,
    )


def _engine(params: dict[str, Any]) -> PolicyEngine:
    engine = PolicyEngine()
    engine.load_policies([{
        "name": "Approved before send", "enforcement_point": "step_execution",
        "rule_type": "history_contains", "params": params, "severity": "critical",
    }])
    return engine


def _context() -> EvalContext:
    return EvalContext(agent_id="agent-1", task_id="task-1")


def _verdict(engine: PolicyEngine, gate_output: dict[str, Any]) -> Action:
    engine.record(_behavior(ActionKind.step_gate, output=gate_output,
                            properties={"kind": "human"}, name="approve"))
    return engine.evaluate(_behavior(ActionKind.step_resource, verb=Verb.POST, name="send"),
                           _context()).action


def test_output_filter_matches_the_gate_decision_in_output() -> None:
    params = {"kind": "step.gate", "count_attempts": False,
              "property_filter": {"kind": "human"}, "output_filter": {"decision": "pass"}}
    assert _verdict(_engine(params), {"decision": "pass"}) == Action.allow
    assert _verdict(_engine(params), {"decision": "deny"}) == Action.block


def test_a_property_filter_key_named_output_reads_properties_not_output() -> None:
    """The old hidden form: `output.decision` in property_filter no longer reaches output."""
    params = {"kind": "step.gate", "count_attempts": False,
              "property_filter": {"output.decision": "pass"}}
    assert _verdict(_engine(params), {"decision": "pass"}) == Action.block


def test_unresolved_paths_resolves_output_filters_against_output() -> None:
    engine = _engine({"kind": "step.gate", "count_attempts": False,
                      "output_filter": {"decision": "pass", "reviewer": "x"}})
    gate = _behavior(ActionKind.step_gate, output={"decision": "pass"}, properties={"kind": "human"})

    missing = engine.unresolved_paths([gate])

    assert [(m.param, m.path) for m in missing] == [("output_filter", "reviewer")]
