# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Step rules see action fields, input, and properties in separate namespaces."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from kyvvu_engine import RuleView
from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.manifests import load_manifest_policies
from kyvvu_engine.rules import PolicyRule
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext, Verb


def _step(
    *,
    kind: ActionKind = ActionKind.step_resource,
    verb: Verb | None = Verb.POST,
    input_data: dict[str, Any] | None = None,
    properties: dict[str, Any] | None = None,
) -> Behavior:
    return Behavior(
        agent_id="agent-1",
        task_id="task-1",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=kind,
        verb=verb,
        step_name="perform_action",
        input=input_data,
        properties=properties or {},
    )


def _context(*, project_root: str | None = None) -> EvalContext:
    return EvalContext(
        agent_id="agent-1",
        task_id="task-1",
        environment="development",
        risk_classification="minimal",
        project_root=project_root,
    )


def _engine(rule_type: str, params: dict[str, Any]) -> PolicyEngine:
    engine = PolicyEngine()
    engine.load_policies([{
        "name": "Check intended action",
        "enforcement_point": "step_execution",
        "rule_type": rule_type,
        "params": params,
        "severity": "critical",
    }])
    return engine


def test_step_rule_view_keeps_input_in_its_own_attribute() -> None:
    step = _step(
        input_data={
            "kind": "step.model",
            "verb": "invoice",
            "step_name": "forged_name",
            "properties": {"command": "forged_command"},
            "target.host": "forged_host",
        },
        properties={"command": "git push origin main --force"},
    )

    view = RuleView.from_behavior(step)

    assert view.kind == "step.resource"
    assert view.verb == "POST"
    assert view.step_name == "perform_action"
    assert view.input == step.input
    assert view.properties == step.properties


@pytest.mark.parametrize("input_data", [None, {"target.host": "forged_host"}], ids=[
    "no-input-key", "literal-dotted-input-key",
])
def test_shipped_force_push_policy_reads_the_property_even_with_a_dotted_input_key(
    input_data: dict[str, Any] | None,
) -> None:
    manifest = (
        Path(__file__).resolve().parents[2]
        / "kyvvu-engine/tests/fixtures/manifests/claude-code-safety.yaml"
    )
    [policy] = [
        policy for policy in load_manifest_policies(manifest)
        if policy["name"] == "No force push to main or master"
    ]
    engine = PolicyEngine()
    engine.load_policies([policy])

    result = engine.evaluate(
        _step(
            kind=ActionKind.step_exec,
            verb=None,
            input_data=input_data,
            properties={"command": "git push origin main --force"},
        ),
        _context(),
    )

    assert result.action == Action.block
    assert result.policies[0].name == "No force push to main or master"
    assert result.policies[0].violated


@pytest.mark.parametrize(("field", "expected"), [
    ("input.verb", Action.allow),
    ("verb", Action.block),
])
def test_input_verb_and_action_verb_are_independent_fields(
    field: str, expected: Action,
) -> None:
    engine = _engine("field_in_list", {"field": field, "values": ["invoice"]})

    result = engine.evaluate(_step(input_data={"verb": "invoice"}), _context())

    assert result.action == expected


@pytest.mark.parametrize("input_data", [None, {"properties.command": "rm"}], ids=[
    "no-input-key", "literal-dotted-input-key",
])
def test_field_path_reaches_an_ungrouped_property(
    input_data: dict[str, Any] | None,
) -> None:
    engine = _engine(
        "field_in_list", {"field": "properties.command", "values": ["ls"]}
    )

    result = engine.evaluate(
        _step(input_data=input_data, properties={"command": "ls"}), _context()
    )

    assert result.action == Action.allow


def test_field_not_empty_reads_a_nested_input_path() -> None:
    engine = _engine("field_not_empty", {"field": "input.invoice.id"})

    result = engine.evaluate(
        _step(input_data={"invoice": {"id": "inv-1"}}), _context()
    )

    assert result.action == Action.allow


def test_field_matches_regex_checks_a_nested_input_path() -> None:
    engine = _engine("field_matches_regex", {
        "field": "input.invoice.code",
        "pattern": r"^INV-[0-9]+$",
    })

    matching_input = engine.evaluate(
        _step(input_data={"invoice": {"code": "INV-42"}}), _context()
    )
    nonmatching_input = engine.evaluate(
        _step(input_data={"invoice": {"code": "draft"}}), _context()
    )

    assert matching_input.action == Action.allow
    assert nonmatching_input.action == Action.block


def test_target_property_filter_uses_a_bare_property_name() -> None:
    engine = _engine("step_requires_predecessor", {
        "required_kind": "step.gate",
        "target_kinds": ["step.resource"],
        "target_property_filter": {"command": "rm"},
    })

    result = engine.evaluate(
        _step(input_data={"command": "ls"}, properties={"command": "rm"}),
        _context(),
    )

    assert result.action == Action.block


def test_property_filter_reads_properties_without_input_shadowing() -> None:
    engine = _engine("current_is", {
        "kind": "step.resource",
        "property_filter": {"command": "ls"},
    })

    matching_property = engine.evaluate(
        _step(input_data={"command": "rm"}, properties={"command": "ls"}),
        _context(),
    )
    nonmatching_property = engine.evaluate(
        _step(input_data={"command": "ls"}, properties={"command": "rm"}),
        _context(),
    )

    assert matching_property.action == Action.allow
    assert nonmatching_property.action == Action.block


def test_usage_budget_property_path_counts_properties_and_ignores_input() -> None:
    engine = _engine("usage_budget", {
        "kind": "step.resource",
        "property_path": "amount",
        "budget": 5,
    })

    property_cost = engine.evaluate(_step(properties={"amount": 9}), _context())
    input_cost = engine.evaluate(_step(input_data={"amount": 9}), _context())

    assert property_cost.action == Action.block
    assert input_cost.action == Action.allow


@pytest.mark.parametrize(
    ("amount", "counted"),
    [(4, True), (4.0, True), ("4", True), (True, False), ("four", False), (-4, False)],
)
@pytest.mark.parametrize("position", ["recorded", "declared"])
def test_usage_budget_reads_recorded_and_declared_amounts_alike(
    amount: Any, counted: bool, position: str,
) -> None:
    """A value counts toward the budget the same way wherever it appears."""
    engine = _engine("usage_budget", {
        "kind": "step.resource",
        "property_path": "amount",
        "budget": 3,
    })
    if position == "recorded":
        engine.record(_step(properties={"amount": amount}))
        intended = _step(properties={"amount": 3})
    else:
        engine.record(_step(properties={"amount": 3}))
        intended = _step(properties={"amount": amount})

    result = engine.evaluate(intended, _context())

    assert result.action == (Action.block if counted else Action.allow)


def test_conditional_successor_full_field_path_reads_properties_not_input() -> None:
    params = {
        "trigger_kinds": ["step.model"],
        "trigger_condition": {"field": "properties.approved", "op": "equals", "value": True},
        "required_kind": "step.gate",
    }
    triggered_engine = _engine("conditional_successor_required", params)
    triggered_engine.record(_step(
        kind=ActionKind.step_model,
        verb=None,
        input_data={"approved": False},
        properties={"approved": True},
    ))
    input_only_engine = _engine("conditional_successor_required", params)
    input_only_engine.record(_step(
        kind=ActionKind.step_model,
        verb=None,
        input_data={"approved": True},
        properties={"approved": False},
    ))

    triggered = triggered_engine.evaluate(_step(), _context())
    input_only = input_only_engine.evaluate(_step(), _context())

    assert triggered.action == Action.block
    assert input_only.action == Action.allow


def test_path_within_root_accepts_a_full_property_path() -> None:
    engine = _engine("path_within_root", {"field": "properties.target.host"})

    result = engine.evaluate(
        _step(properties={"target": {"host": "/outside/file.txt"}}),
        _context(project_root="/workspace"),
    )

    assert result.action == Action.block


def test_path_within_root_defaults_to_the_target_host_property() -> None:
    engine = _engine("path_within_root", {})

    result = engine.evaluate(
        _step(properties={"target": {"host": "/outside/file.txt"}}),
        _context(project_root="/workspace"),
    )
    rule = PolicyRule.get_all_rules()["path_within_root"]

    assert result.action == Action.block
    assert rule["example_params"]["field"] == "properties.target.host"
