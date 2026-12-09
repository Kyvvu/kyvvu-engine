# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Rule functions receive named, frozen views at both enforcement points."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import FrozenInstanceError, fields, is_dataclass
from datetime import datetime, timezone
from typing import Any
from unittest.mock import patch

import pytest

from kyvvu_engine import RuleView
from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.rules import PolicyRule, RuleContext
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext, Verb

_REGISTRATION_FIELDS = {
    "agent_id",
    "agent_key",
    "name",
    "purpose",
    "description",
    "owner_id",
    "maintainer_id",
    "risk_classification",
    "environment",
    "declared_tools",
    "metadata",
}
_BUILTIN_STEP_RULES = PolicyRule.get_all_rules("step_execution")


def _step() -> Behavior:
    return Behavior(
        agent_id="agent-1",
        task_id="task-1",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=ActionKind.step_resource,
        verb=Verb.POST,
        step_name="send_invoice",
        input={"invoice": {"id": "INV-42"}},
        properties={"target": {"host": "api.example.com"}},
        output={"receipt": "not part of an intended step"},
    )


def _context() -> EvalContext:
    return EvalContext(
        agent_id="agent-1",
        task_id="task-1",
        environment="development",
        risk_classification="minimal",
    )


def _agent_data_with_extras() -> dict[str, Any]:
    return {
        "agent_id": "agent-1",
        "agent_key": "invoice-agent",
        "name": "Invoice Processor",
        "purpose": "Process invoices",
        "description": "Checks invoice totals",
        "owner_id": "owner@example.com",
        "maintainer_id": "maintainer@example.com",
        "risk_classification": "minimal",
        "environment": "development",
        "declared_tools": ["send_invoice"],
        "metadata": {"team": "finance"},
        "id": 17,
        "api_key_id": 23,
        "store_metadata": True,
    }


def _registration_rule_data(agent_data: dict[str, Any]) -> Any:
    seen: list[Any] = []

    def capture_view(data: Any, _params: dict[str, Any], _context: RuleContext) -> bool:
        seen.append(data)
        return True

    engine = PolicyEngine()
    engine.load_policies([{
        "name": "Read agent name",
        "enforcement_point": "agent_registration",
        "rule_type": "field_not_empty",
        "params": {"field": "name"},
        "severity": "low",
    }])
    with patch.dict(PolicyRule._registry["field_not_empty"], {"function": capture_view}):
        result = engine.evaluate_registration(agent_data, _context())

    assert result.action is Action.allow
    assert len(seen) == 1
    return seen[0]


def test_step_rules_receive_only_named_intended_step_fields() -> None:
    view = RuleView.from_behavior(_step())

    assert type(view).__name__ == "RuleView"
    assert {field.name for field in fields(view)} == {
        "kind", "verb", "step_name", "input", "properties",
    }
    assert view.kind == "step.resource"
    assert view.verb == "POST"
    assert view.step_name == "send_invoice"
    assert view.input == {"invoice": {"id": "INV-42"}}
    assert view.properties == {"target": {"host": "api.example.com"}}
    assert not hasattr(view, "output")


def test_registration_view_selects_known_agent_fields_and_defaults_missing_fields() -> None:
    payload = _agent_data_with_extras()

    view_type = type(_registration_rule_data({}))
    assert view_type.__name__ == "RegistrationView"
    view = view_type.from_agent_data(payload)

    assert {field.name for field in fields(view)} == _REGISTRATION_FIELDS
    assert {name: getattr(view, name) for name in _REGISTRATION_FIELDS} == {
        name: payload[name] for name in _REGISTRATION_FIELDS
    }
    assert not hasattr(view, "id")
    assert not hasattr(view, "api_key_id")
    assert not hasattr(view, "store_metadata")

    missing = view_type.from_agent_data({})
    assert all(getattr(missing, name) is None for name in _REGISTRATION_FIELDS)


@pytest.mark.parametrize("view_name", ["RuleView", "RegistrationView"])
def test_rule_data_views_are_frozen_slotted_and_keyword_only(view_name: str) -> None:
    view = (
        RuleView.from_behavior(_step())
        if view_name == "RuleView"
        else _registration_rule_data({})
    )
    view_type = type(view)

    assert view_type.__name__ == view_name
    assert is_dataclass(view_type)
    assert view_type.__dataclass_params__.frozen is True
    assert "__slots__" in view_type.__dict__
    assert not hasattr(view, "__dict__")
    assert all(field.kw_only for field in fields(view_type))
    with pytest.raises(FrozenInstanceError):
        setattr(view, fields(view_type)[0].name, "changed")
    with pytest.raises(TypeError):
        view_type(*(getattr(view, field.name) for field in fields(view_type)))


@pytest.mark.parametrize("rule_name", sorted(PolicyRule.get_all_rules()))
def test_every_registered_rule_rejects_dictionary_data(rule_name: str) -> None:
    rule = PolicyRule.get_all_rules()[rule_name]
    context = RuleContext(enforcement_point=rule["enforcement_points"][0])

    with pytest.raises(TypeError):
        PolicyRule.get_rule_function(rule_name)(
            {"kind": "step.resource", "step_name": "send_invoice", "properties": {}},
            rule["example_params"],
            context,
        )


def test_registration_evaluation_passes_a_view_from_agent_data_with_extras() -> None:
    payload = _agent_data_with_extras()
    view = _registration_rule_data(payload)

    assert type(view).__name__ == "RegistrationView"
    assert {name: getattr(view, name) for name in _REGISTRATION_FIELDS} == {
        name: payload[name] for name in _REGISTRATION_FIELDS
    }


@pytest.mark.parametrize(
    ("rule_name", "step_params", "registration_params"),
    [
        ("field_not_empty", {"field": "step_name"}, {"field": "name"}),
        (
            "field_in_list",
            {"field": "step_name", "values": ["send_invoice"]},
            {"field": "name", "values": ["Invoice Processor"]},
        ),
        (
            "field_matches_regex",
            {"field": "step_name", "pattern": "^send_"},
            {"field": "name", "pattern": "^Invoice"},
        ),
        (
            "all_of",
            {"conditions": [{"rule_type": "field_not_empty", "params": {"field": "step_name"}}]},
            {"conditions": [{"rule_type": "field_not_empty", "params": {"field": "name"}}]},
        ),
        (
            "any_of",
            {"conditions": [{"rule_type": "field_not_empty", "params": {"field": "step_name"}}]},
            {"conditions": [{"rule_type": "field_not_empty", "params": {"field": "name"}}]},
        ),
        (
            "not",
            {"condition": {
                "rule_type": "field_in_list",
                "params": {"field": "step_name", "values": ["other_step"]},
            }},
            {"condition": {
                "rule_type": "field_in_list",
                "params": {"field": "name", "values": ["Other Agent"]},
            }},
        ),
    ],
)
def test_rules_shared_by_both_enforcement_points_read_each_view(
    rule_name: str,
    step_params: dict[str, Any],
    registration_params: dict[str, Any],
) -> None:
    fn = PolicyRule.get_rule_function(rule_name)
    step_view = RuleView.from_behavior(_step())
    registration_view = _registration_rule_data({"name": "Invoice Processor"})

    assert type(step_view).__name__ == "RuleView"
    assert type(registration_view).__name__ == "RegistrationView"
    assert fn(step_view, step_params, RuleContext(enforcement_point="step_execution")) is True
    assert fn(
        registration_view,
        registration_params,
        RuleContext(enforcement_point="agent_registration"),
    ) is True


@pytest.mark.parametrize(
    ("severity", "expected_action"),
    [("low", Action.warn), ("critical", Action.block)],
)
def test_misspelled_rule_view_attribute_violates_at_its_policy_severity(
    severity: str, expected_action: Action,
) -> None:
    seen: list[Any] = []

    def read_misspelled_attribute(
        data: Any, _params: dict[str, Any], _context: RuleContext,
    ) -> bool:
        seen.append(data)
        return data.propertes is None

    engine = PolicyEngine()
    engine.load_policies([{
        "name": "Check intended properties",
        "enforcement_point": "step_execution",
        "rule_type": "field_not_empty",
        "params": {"field": "step_name"},
        "severity": severity,
    }])
    with patch.dict(
        PolicyRule._registry["field_not_empty"],
        {"function": read_misspelled_attribute},
    ):
        result = engine.evaluate(_step(), _context())

    assert len(seen) == 1
    assert type(seen[0]).__name__ == "RuleView"
    assert result.action is expected_action
    assert len(result.policies) == 1
    policy = result.policies[0]
    assert policy.violated is True
    assert policy.severity == severity
    assert policy.violation_details is not None
    assert "propertes" in str(policy.violation_details["error"])


def test_builtin_step_rules_leave_intended_input_and_properties_unchanged() -> None:
    for rule_name, metadata in _BUILTIN_STEP_RULES.items():
        step = _step()
        original_input = deepcopy(step.input)
        original_properties = deepcopy(step.properties)
        view = RuleView.from_behavior(step)
        assert type(view).__name__ == "RuleView"

        PolicyRule.get_rule_function(rule_name)(
            view,
            deepcopy(metadata["example_params"]),
            # The engine passes the evaluated behavior's timestamp.
            RuleContext(
                context=_context(), enforcement_point="step_execution", now=step.timestamp,
            ),
        )

        assert view.input == original_input, rule_name
        assert view.properties == original_properties, rule_name
        assert step.input == original_input, rule_name
        assert step.properties == original_properties, rule_name
