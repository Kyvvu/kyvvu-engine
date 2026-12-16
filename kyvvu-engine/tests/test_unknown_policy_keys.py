# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Unknown policy fields must be diagnosed without rejecting platform fields."""

import ast
from pathlib import Path

import pytest
from pydantic import ValidationError

from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.manifests import load_manifest_policies, parse_manifest
from kyvvu_engine.schemas import PolicyDefinition

_MISSPELLED_PARAMS = """\
name: Typo example
policies:
  - name: Required field
    rule_type: field_not_empty
    parms:
      field: purpose
    severity: high
    enforcement_point: agent_registration
"""


def test_manifest_names_unknown_policy_key_before_parameter_errors() -> None:
    result = parse_manifest(_MISSPELLED_PARAMS)

    assert result.valid is False
    assert result.load_errors
    assert "unknown key 'parms'" in result.load_errors[0]
    assert "did you mean 'params'?" in result.load_errors[0].lower()
    assert not any("missing required param" in error for error in result.errors)


def test_manifest_loader_refuses_unknown_policy_key(tmp_path: Path) -> None:
    path = tmp_path / "unknown-policy-key.yaml"
    path.write_text(_MISSPELLED_PARAMS, encoding="utf-8")

    with pytest.raises(PolicyLoadError) as error:
        load_manifest_policies(path)

    assert "parms" in str(error.value)
    assert "params" in str(error.value)
    assert "missing required param" not in str(error.value)


def test_manifest_refuses_unrelated_unknown_policy_key_with_valid_params() -> None:
    result = parse_manifest(
        "name: Unknown field example\npolicies:\n"
        "  - name: Required field\n"
        "    rule_type: field_not_empty\n"
        "    params: {field: purpose}\n"
        "    unexpected_field: value\n"
        "    severity: high\n"
        "    enforcement_point: agent_registration\n"
    )

    assert result.valid is False
    assert any("unknown key 'unexpected_field'" in error for error in result.load_errors)
    assert not any("missing required param" in error for error in result.errors)


def test_manifest_reports_every_unknown_key_on_a_policy() -> None:
    result = parse_manifest(
        "name: Unknown fields example\npolicies:\n"
        "  - name: Required field\n"
        "    rule_type: field_not_empty\n"
        "    params: {field: purpose}\n"
        "    unexpected_field: value\n"
        "    another_unknown: value\n"
        "    severity: high\n"
        "    enforcement_point: agent_registration\n"
    )

    assert result.valid is False
    assert any("unknown key 'unexpected_field'" in error for error in result.load_errors)
    assert any("unknown key 'another_unknown'" in error for error in result.load_errors)


def test_policy_definition_names_unknown_field() -> None:
    with pytest.raises(ValidationError) as error:
        PolicyDefinition(
            name="Required field",
            rule_type="field_not_empty",
            params={"field": "purpose"},
            severity="high",
            enforcement_point="agent_registration",
            unexpected_field="value",
        )

    assert "unexpected_field" in str(error.value)


def test_policy_definition_suggests_params_for_misspelled_key() -> None:
    with pytest.raises(ValidationError) as error:
        PolicyDefinition(
            name="Required field",
            rule_type="field_not_empty",
            severity="high",
            enforcement_point="agent_registration",
            parms={"field": "purpose"},
        )

    message = str(error.value).lower()
    assert "parms" in message
    assert "params" in message
    assert "did you mean" in message


@pytest.mark.monorepo
def test_policy_definition_accepts_current_platform_policy_fields() -> None:
    schema_path = Path(__file__).resolve().parents[2] / "kyvvu-api/app/policies/schemas.py"
    module = ast.parse(schema_path.read_text(encoding="utf-8"))
    response = next(
        node for node in module.body
        if isinstance(node, ast.ClassDef) and node.name == "PolicyResponse"
    )
    response_fields = {
        node.target.id for node in response.body
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
    }
    api_policy = {
        "id": 12,
        "name": "Required field",
        "description": "Require a purpose",
        "enforcement_point": "agent_registration",
        "agent_id": None,
        "risk_classification": "high",
        "rule_type": "field_not_empty",
        "params": {"field": "purpose"},
        "severity": "high",
        "enabled": True,
        "user_id": 7,
        "environment": None,
        "created_at": "2026-10-01T10:00:00Z",
        "updated_at": "2026-10-01T10:00:00Z",
        "source_template": None,
        "evaluate_at": None,
        "manifest_id": 42,
        "manifest_name": "Default",
        "manifest_repo": "Kyvvu/manifests",
        "manifest_path": "manifests/default.yaml",
        "manifest_sha": "abc123",
        "manifest_assigned_at": "2026-10-01T10:00:00Z",
        "manifest_assigned_by": 7,
    }
    assert set(api_policy) == response_fields | {"user_id"}
    policy = PolicyDefinition.model_validate(api_policy)

    assert policy.name == api_policy["name"]
    assert policy.rule_type == api_policy["rule_type"]
    assert policy.params == api_policy["params"]
    assert policy.severity == api_policy["severity"]
    assert policy.enforcement_point == api_policy["enforcement_point"]
