# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The engine owns path discovery and resolves paths using rule metadata."""

from __future__ import annotations

import ast
import inspect
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

import kyvvu_engine
from kyvvu_engine import PolicyEngine, RuleView
from kyvvu_engine import engine as engine_module
from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.rules import PolicyRule
from kyvvu_engine.schemas import ActionKind, AgentRecord, Behavior, Verb


def _step(
    *, input_data: dict[str, Any] | None = None,
    properties: dict[str, Any] | None = None,
) -> Behavior:
    return Behavior(
        agent_id="agent-1",
        task_id="task-1",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=ActionKind.step_resource,
        verb=Verb.GET,
        step_name="fetch_invoice",
        input=input_data,
        properties=properties or {},
    )


def _policy(
    name: str, rule_type: str, params: dict[str, Any],
    *, enforcement_point: str = "step_execution",
) -> dict[str, Any]:
    return {
        "name": name,
        "enforcement_point": enforcement_point,
        "rule_type": rule_type,
        "params": params,
    }


def test_rule_view_public_constructor_replaces_the_engine_free_function() -> None:
    step = _step(input_data={"invoice": {"id": "INV-42"}}, properties={"target": {"host": "example.com"}})

    view = RuleView.from_behavior(step)

    assert view == RuleView(
        kind="step.resource", verb="GET", step_name="fetch_invoice",
        input={"invoice": {"id": "INV-42"}},
        properties={"target": {"host": "example.com"}},
    )
    assert "RuleView" in kyvvu_engine.__all__
    assert not hasattr(engine_module, "build_rule_view")


def test_full_and_property_paths_resolve_in_their_own_namespaces() -> None:
    engine = PolicyEngine()
    engine.load_policies([
        _policy("Invoice ID", "field_not_empty", {"field": "input.invoice.id"}),
        _policy("Budget", "usage_budget", {
            "kind": "step.model", "property_path": "usage.cost_usd", "budget": 5,
        }),
    ])

    missing = engine.unresolved_paths([
        _step(input_data={"invoice": {"id": "INV-42"}}, properties={"usage": {"cost_usd": 1}}),
    ])

    assert missing == []
    misplaced = engine.unresolved_paths([
        _step(input_data={"usage": {"cost_usd": 1}}, properties={"invoice": {"id": "INV-42"}}),
    ])
    assert {(item.policy_name, item.path) for item in misplaced} == {
        ("Invoice ID", "input.invoice.id"),
        ("Budget", "usage.cost_usd"),
    }


def test_missing_path_reports_policy_param_and_path_once_across_trial_steps() -> None:
    engine = PolicyEngine()
    engine.load_policies([
        _policy("Invoice ID", "field_not_empty", {"field": "input.invoice.id"}),
        _policy("Model spend", "usage_budget", {
            "kind": "step.model", "property_path": "usage.cost_usd", "budget": 5,
        }),
    ])

    missing = engine.unresolved_paths([_step(), _step(properties={"usage": {"other": 1}})])

    assert {(item.policy_name, item.param, item.path) for item in missing} == {
        ("Invoice ID", "field", "input.invoice.id"),
        ("Model spend", "property_path", "usage.cost_usd"),
    }
    assert len(missing) == 2


def test_nested_conditions_and_property_filters_report_their_own_paths() -> None:
    engine = PolicyEngine()
    engine.load_policies([
        _policy("Nested checks", "all_of", {"conditions": [
            {"rule_type": "field_not_empty", "params": {"field": "properties.target.host"}},
            {"rule_type": "not", "params": {"condition": {
                "rule_type": "field_not_empty", "params": {"field": "input.secret"},
            }}},
        ]}),
        _policy("Filtered predecessor", "step_directly_preceded_by", {
            "required_kind": "step.gate",
            "target_property_filter": {"target.region": "eu"},
        }),
        _policy("Tainted source", "tainted_path_block", {
            "taint_kind": "step.credential", "target_kinds": ["step.exec"],
            "taint_property_filter": {"credential.scope": "admin"},
        }),
        _policy("Recorded gate", "history_contains", {
            "kind": "step.gate", "count_attempts": False,
            "property_filter": {"gate.approved": True},
        }),
        _policy("Current filter", "current_is", {
            "kind": "step.resource", "property_filter": {"request.purpose": "audit"},
        }),
        _policy("Conditional successor", "conditional_successor_required", {
            "trigger_kinds": ["step.resource"],
            "trigger_condition": {"field": "properties.target.trust", "op": "equals", "value": "external"},
        }),
    ])

    missing = engine.unresolved_paths([_step()])

    assert {(item.policy_name, item.path) for item in missing} == {
        ("Nested checks", "properties.target.host"),
        ("Nested checks", "input.secret"),
        ("Filtered predecessor", "target.region"),
        ("Tainted source", "credential.scope"),
        ("Recorded gate", "gate.approved"),
        ("Current filter", "request.purpose"),
        ("Conditional successor", "properties.target.trust"),
    }
    assert all(item.param for item in missing)

    present = _step(
        input_data={"secret": "token"},
        properties={
            "target": {"host": "api.example.com", "region": "eu", "trust": "external"},
            "credential": {"scope": "admin"},
            "gate": {"approved": True},
            "request": {"purpose": "audit"},
        },
    )
    assert engine.unresolved_paths([present]) == []

    misplaced = _step(
        input_data={
            "secret": "token", "target": {"region": "eu", "trust": "external"},
            "credential": {"scope": "admin"},
            "gate": {"approved": True},
            "request": {"purpose": "audit"},
        },
        properties={"target": {"host": "api.example.com"}},
    )
    assert {(item.policy_name, item.path) for item in engine.unresolved_paths([misplaced])} == {
        ("Filtered predecessor", "target.region"),
        ("Tainted source", "credential.scope"),
        ("Recorded gate", "gate.approved"),
        ("Current filter", "request.purpose"),
        ("Conditional successor", "properties.target.trust"),
    }


def test_registration_policies_do_not_generate_trial_step_path_warnings() -> None:
    engine = PolicyEngine()
    engine.load_policies([
        _policy("Registration name", "field_not_empty", {"field": "name"},
                enforcement_point="agent_registration"),
    ])

    assert engine.unresolved_paths([_step()]) == []


def _example_paths(rule_name: str, params: dict[str, Any]) -> set[str]:
    """Paths marked in published example params, including nested rules."""
    paths: set[str] = set()
    schema = PolicyRule.get_all_rules()[rule_name]["params_schema"]
    for name, spec in schema.items():
        value = params.get(name)
        marker = spec.get("path")
        if marker in {"full", "property"}:
            if isinstance(value, str):
                paths.add(value)
            elif isinstance(value, dict):
                if isinstance(value.get("field"), str):
                    paths.add(value["field"])
                else:
                    paths.update(key for key in value if isinstance(key, str))

    def nested_conditions(value: Any) -> None:
        if isinstance(value, dict):
            if isinstance(value.get("rule_type"), str) and isinstance(value.get("params"), dict):
                paths.update(_example_paths(value["rule_type"], value["params"]))
            else:
                for child in value.values():
                    nested_conditions(child)
        elif isinstance(value, list):
            for child in value:
                nested_conditions(child)

    nested_conditions(params)
    return paths


@pytest.mark.parametrize("rule_name", sorted(PolicyRule.get_all_rules()))
def test_every_registered_rule_example_can_be_inspected_for_unresolved_paths(rule_name: str) -> None:
    metadata = PolicyRule.get_all_rules()[rule_name]
    enforcement_point = (
        "step_execution" if "step_execution" in metadata["enforcement_points"]
        else "agent_registration"
    )
    engine = PolicyEngine()
    engine.load_policies([_policy(
        rule_name, rule_name, deepcopy(metadata["example_params"]),
        enforcement_point=enforcement_point,
    )])

    missing = engine.unresolved_paths([])

    if enforcement_point == "agent_registration":
        assert missing == []
    else:
        assert all(item.policy_name == rule_name for item in missing)
        assert {item.path for item in missing} == _example_paths(
            rule_name, metadata["example_params"],
        )


@pytest.mark.parametrize(
    "rule_name",
    sorted(
        name for name, metadata in PolicyRule.get_all_rules().items()
        if "field" in metadata["params_schema"]
    ),
)
def test_field_rule_examples_name_a_valid_view_root(rule_name: str) -> None:
    metadata = PolicyRule.get_all_rules()[rule_name]
    field = metadata["example_params"]["field"]
    rule_function = inspect.unwrap(PolicyRule.get_rule_function(rule_name))
    source_file = inspect.getsourcefile(rule_function)
    assert source_file is not None
    source = ast.parse(Path(source_file).read_text(encoding="utf-8"))
    registrations = [
        decorator for node in ast.walk(source)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        for decorator in node.decorator_list
        if isinstance(decorator, ast.Call)
        and isinstance(decorator.func, ast.Attribute)
        and decorator.func.attr == "register"
        and isinstance(decorator.func.value, ast.Name)
        and decorator.func.value.id == "PolicyRule"
        and any(
            keyword.arg == "name"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value == rule_name
            for keyword in decorator.keywords
        )
    ]

    assert len(registrations) == 1, rule_name
    assert any(
        keyword.arg == "example_params"
        and not (isinstance(keyword.value, ast.Constant) and keyword.value.value is None)
        for keyword in registrations[0].keywords
    ), f"{rule_name} must declare example_params explicitly"

    if "step_execution" in metadata["enforcement_points"]:
        assert field in {"kind", "verb", "step_name"} or (
            field.startswith(("input.", "properties.")) and bool(field.partition(".")[2])
        )
    else:
        assert field in AgentRecord.model_fields
    assert field != "example_value"


def _path_marker_expected(name: str) -> str | None:
    """Registry naming contract: classify every path param here, including new *_path/*_field names."""
    if name in {"field", "trigger_condition"}:
        return "full"
    if name == "agent_field":
        return "agent"
    if (
        name == "property_filter"
        or name.startswith("property_")
        or name.endswith(("_property_filter", "_property_path"))
    ):
        return "property"
    if name == "output_filter" or name.endswith("_output_filter"):
        return "output"
    return None


def _audit_registered_path_markers() -> None:
    for rule_name, metadata in PolicyRule.get_all_rules().items():
        for name, spec in metadata["params_schema"].items():
            expected = _path_marker_expected(name)
            if expected is None and name.endswith(("_path", "_field")):
                raise AssertionError(
                    f"{rule_name}.{name} needs an explicit path namespace in the registry audit"
                )
            if expected is not None:
                assert spec.get("path") == expected, f"{rule_name}.{name} needs path={expected}"


def test_every_registered_path_param_declares_its_resolution_namespace() -> None:
    _audit_registered_path_markers()


@pytest.mark.parametrize("new_param", ["accounting_property_path", "target_path", "header_field"])
def test_a_new_unmarked_path_param_fails_the_registry_audit(
    new_param: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rule = PolicyRule._registry["usage_budget"].copy()
    schema = deepcopy(rule["params_schema"])
    schema["property_path"]["path"] = "property"
    schema[new_param] = {"type": "string", "required": False}
    rule["params_schema"] = schema
    monkeypatch.setattr(
        PolicyRule, "_registry", {"accounting_budget": rule, **PolicyRule._registry},
    )

    with pytest.raises(AssertionError, match=rf"accounting_budget\.{new_param}"):
        _audit_registered_path_markers()


def test_agent_paths_are_marked_and_name_registration_profile_attributes() -> None:
    schema = PolicyRule.get_all_rules()["step_name_in_allowlist"]["params_schema"]
    example = PolicyRule.get_all_rules()["step_name_in_allowlist"]["example_params"]

    assert schema["agent_field"]["path"] == "agent"
    assert example["agent_field"] in AgentRecord.model_fields


def test_agent_path_rejects_an_attribute_outside_the_registration_profile() -> None:
    engine = PolicyEngine()

    with pytest.raises(PolicyLoadError, match="agent_field"):
        engine.load_policies([_policy("Tool allowlist", "step_name_in_allowlist", {
            "agent_field": "nonexistent_agent_attribute",
            "target_kinds": ["step.resource"],
        })])
