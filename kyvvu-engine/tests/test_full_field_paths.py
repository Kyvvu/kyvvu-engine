"""A field is rooted in its enforcement view, including nested conditions."""

from __future__ import annotations

import inspect
from datetime import datetime, timezone
from typing import Any

import pytest
from pydantic import ValidationError

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.rules import PolicyRule
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext, PolicyDefinition, Verb


def _policy(rule_type: str, params: dict[str, Any], enforcement_point: str) -> dict[str, Any]:
    return {
        "name": "Rooted field path",
        "rule_type": rule_type,
        "params": params,
        "enforcement_point": enforcement_point,
        "severity": "critical",
    }


def _context() -> EvalContext:
    return EvalContext(agent_id="agent-1", task_id="task-1", environment="development")


def _step(kind: ActionKind, properties: dict[str, Any] | None = None) -> Behavior:
    return Behavior(
        agent_id="agent-1",
        task_id="task-1",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=kind,
        verb=Verb.GET if kind is ActionKind.step_resource else None,
        step_name="resource_step" if kind is ActionKind.step_resource else "gate_step",
        properties=properties or {},
    )


def test_registration_metadata_field_reads_its_nested_value() -> None:
    engine = PolicyEngine()
    engine.load_policies([_policy(
        "field_in_list", {"field": "metadata.team", "values": ["finance"]},
        "agent_registration",
    )])

    assert engine.evaluate_registration({"metadata": {"team": "finance"}}, _context()).action is Action.allow
    assert engine.evaluate_registration({"metadata": {"team": "sales"}}, _context()).action is Action.block


@pytest.mark.parametrize("field", ["nonexistent.x", "properties.team", "metadata."])
def test_registration_field_with_invalid_root_or_empty_leaf_is_refused_at_load(field: str) -> None:
    with pytest.raises(PolicyLoadError) as caught:
        PolicyEngine().load_policies([_policy(
            "field_not_empty", {"field": field}, "agent_registration",
        )])

    message = str(caught.value)
    assert field in message
    assert "metadata" in message
    assert "purpose" in message


@pytest.mark.parametrize("compound", ["all_of", "any_of", "not"])
def test_nested_registration_field_with_unknown_root_is_refused_at_load(compound: str) -> None:
    leaf = {"rule_type": "field_not_empty", "params": {"field": "nonexistent.x"}}
    params = {"condition": leaf} if compound == "not" else {"conditions": [leaf]}

    with pytest.raises(PolicyLoadError) as caught:
        PolicyEngine().load_policies([_policy(compound, params, "agent_registration")])

    assert "nonexistent.x" in str(caught.value)
    assert "metadata" in str(caught.value)


def test_policy_definition_refuses_nested_registration_field_with_unknown_root() -> None:
    params = {"conditions": [{
        "rule_type": "not",
        "params": {"condition": {
            "rule_type": "field_not_empty", "params": {"field": "nonexistent.x"},
        }},
    }]}

    with pytest.raises(ValidationError, match="nonexistent.x"):
        PolicyDefinition(**_policy("all_of", params, "agent_registration"))


def test_rule_param_checker_refuses_nested_registration_field_with_unknown_root() -> None:
    params = {"condition": {
        "rule_type": "field_not_empty", "params": {"field": "nonexistent.x"},
    }}

    problems = PolicyRule.check_params("not", params, "agent_registration")

    assert any("nonexistent.x" in problem and "metadata" in problem for problem in problems)


def test_engine_param_validation_uses_the_enforcement_point_for_field_paths() -> None:
    validator = getattr(PolicyEngine, "validate_rule_params", None)
    if validator is None:
        return  # Removing this utility is also an allowed hard cut.
    assert "enforcement_point" in inspect.signature(validator).parameters
    valid, problem = validator(
        "field_not_empty", {"field": "nonexistent.x"},
        enforcement_point="agent_registration",
    )

    assert valid is False
    assert problem is not None
    assert "nonexistent.x" in problem
    assert "metadata" in problem


@pytest.mark.parametrize(("properties", "expected"), [
    ({"target": {"trust": "external"}}, Action.block),
    ({"target": {"trust": "internal"}}, Action.allow),
    ({}, Action.allow),
], ids=["external-triggers", "internal-does-not-trigger", "missing-target-does-not-trigger"])
def test_conditional_successor_reads_a_full_path_in_the_previous_step(
    properties: dict[str, Any], expected: Action,
) -> None:
    engine = PolicyEngine()
    engine.load_policies([_policy("conditional_successor_required", {
        "trigger_kinds": ["step.resource"],
        "trigger_condition": {
            "field": "properties.target.trust", "op": "equals", "value": "external",
        },
        "required_kind": "step.gate",
    }, "step_execution")])
    engine.record(_step(ActionKind.step_resource, properties))

    assert engine.evaluate(_step(ActionKind.step_exec), _context()).action is expected


@pytest.mark.parametrize("field", ["target.trust", "properties."])
def test_conditional_successor_refuses_a_trigger_field_without_a_full_path(field: str) -> None:
    with pytest.raises(PolicyLoadError) as caught:
        PolicyEngine().load_policies([_policy("conditional_successor_required", {
            "trigger_kinds": ["step.resource"],
            "trigger_condition": {"field": field, "op": "equals", "value": "external"},
            "required_kind": "step.gate",
        }, "step_execution")])

    assert field in str(caught.value)
    assert "properties" in str(caught.value)


@pytest.mark.parametrize("field", ["target.trust", "properties."])
def test_policy_definition_refuses_a_relative_successor_trigger_field(field: str) -> None:
    params = {
        "trigger_kinds": ["step.resource"],
        "trigger_condition": {"field": field, "op": "equals", "value": "external"},
        "required_kind": "step.gate",
    }

    with pytest.raises(ValidationError, match="field") as caught:
        PolicyDefinition(**_policy("conditional_successor_required", params, "step_execution"))

    assert field in str(caught.value)


@pytest.mark.parametrize("field", ["target.trust", "properties."])
def test_rule_param_checker_refuses_a_relative_successor_trigger_field(field: str) -> None:
    params = {
        "trigger_kinds": ["step.resource"],
        "trigger_condition": {"field": field, "op": "equals", "value": "external"},
        "required_kind": "step.gate",
    }

    problems = PolicyRule.check_params("conditional_successor_required", params, "step_execution")

    assert any(field in problem for problem in problems)


def test_registry_marks_full_fields_and_relative_property_params() -> None:
    for rule_name, metadata in PolicyRule.get_all_rules().items():
        for name, spec in metadata["params_schema"].items():
            if name in {"field", "trigger_condition"}:
                assert spec.get("path") == "full", f"{rule_name}.{name} must be a full path"
            elif name.startswith("property_") or name.endswith(("_property_filter", "_property_path")):
                assert spec.get("path") == "property", f"{rule_name}.{name} must be relative"
            elif name == "output_filter" or name.endswith("_output_filter"):
                assert spec.get("path") == "output", f"{rule_name}.{name} must be output-relative"
