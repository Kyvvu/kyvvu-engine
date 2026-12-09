# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Step policy fields must name their action, input, or property namespace."""

from __future__ import annotations

from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.manifests import parse_manifest
from kyvvu_engine.schemas import PolicyDefinition


def _policy(
    field: str,
    *,
    enforcement_point: str = "step_execution",
    rule_type: str = "field_not_empty",
    params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "name": "Require a named field",
        "enforcement_point": enforcement_point,
        "rule_type": rule_type,
        "params": params if params is not None else {"field": field},
        "severity": "critical",
    }


@pytest.mark.parametrize(("field", "replacement"), [
    ("target.host", "properties.target.host"),
    ("amount", "input.amount"),
])
@pytest.mark.parametrize(("rule_type", "extra_params"), [
    ("field_not_empty", {}),
    ("field_in_list", {"values": ["approved"]}),
    ("field_matches_regex", {"pattern": "^approved$"}),
])
def test_loading_a_step_field_rule_refuses_an_unnamespaced_field_with_a_replacement(
    field: str, replacement: str, rule_type: str, extra_params: dict[str, Any],
) -> None:
    with pytest.raises(PolicyLoadError) as error:
        PolicyEngine().load_policies([_policy(
            field,
            rule_type=rule_type,
            params={"field": field, **extra_params},
        )])

    message = str(error.value)
    assert field in message
    assert replacement in message


@pytest.mark.parametrize(("field", "replacement"), [
    ("target.host", "properties.target.host"),
    ("amount", "input.amount"),
])
def test_policy_definition_rejects_a_direct_unnamespaced_step_field(
    field: str, replacement: str,
) -> None:
    with pytest.raises(ValidationError) as error:
        PolicyDefinition(**_policy(field))

    message = str(error.value)
    assert field in message
    assert replacement in message


@pytest.mark.parametrize("field", ["properties", "input.", "properties.", "verb.extra"])
def test_loading_a_step_policy_refuses_other_non_field_paths(field: str) -> None:
    with pytest.raises(PolicyLoadError, match="field"):
        PolicyEngine().load_policies([_policy(field)])


@pytest.mark.parametrize("compound", ["not", "all_of", "any_of"])
def test_loading_a_compound_policy_refuses_a_nested_unnamespaced_field(
    compound: str,
) -> None:
    condition = {"rule_type": "field_not_empty", "params": {"field": "target.host"}}
    params = (
        {"condition": condition}
        if compound == "not"
        else {"conditions": [condition]}
    )

    with pytest.raises(PolicyLoadError) as error:
        PolicyEngine().load_policies([_policy(
            "target.host", rule_type=compound, params=params,
        )])

    assert "properties.target.host" in str(error.value)


def test_policy_definition_validates_a_field_two_conditions_deep() -> None:
    child = {"rule_type": "field_not_empty", "params": {"field": "amount"}}
    nested = {"rule_type": "not", "params": {"condition": child}}
    params = {"conditions": [nested]}

    with pytest.raises(ValidationError, match="input.amount"):
        PolicyDefinition(**_policy("amount", rule_type="all_of", params=params))


def test_manifest_validation_refuses_a_nested_unnamespaced_field() -> None:
    policy = _policy("target.host", rule_type="not", params={
        "condition": {
            "rule_type": "field_matches_regex",
            "params": {"field": "target.host", "pattern": "^git push"},
        },
    })
    result = parse_manifest(yaml.safe_dump({"name": "Step field paths", "policies": [policy]}))

    assert result.valid is False
    assert any("properties.target.host" in problem for problem in result.load_errors)


def test_registration_field_names_remain_relative_to_the_agent_profile() -> None:
    engine = PolicyEngine()
    engine.load_policies([_policy("purpose", enforcement_point="agent_registration")])
    assert engine.policy_count() == 1

    with pytest.raises(PolicyLoadError, match="input.purpose"):
        engine.load_policies([_policy("purpose")])
