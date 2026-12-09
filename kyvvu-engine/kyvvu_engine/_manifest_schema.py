# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Shared editor-schema renderer; native parsing/loading remain authoritative."""

from __future__ import annotations

from copy import deepcopy
from typing import Any


def object_schema(specs: dict[str, Any], point: str, agent_fields: set[str], registration_roots: set[str]) -> dict[str, Any]:
    properties: dict[str, Any] = {}
    required = []
    for name, spec in specs.items():
        value = value_schema(spec, point, agent_fields, registration_roots)
        if spec.get("required"):
            required.append(name)
        else:
            value = {"anyOf": [value, {"type": "null"}]}
        properties[name] = value
    return {"type": "object", "properties": properties, "required": sorted(required), "additionalProperties": False}


def value_schema(spec: dict[str, Any], point: str, agent_fields: set[str], registration_roots: set[str]) -> dict[str, Any]:
    if spec.get("type") == "object" and set(spec.get("properties", {})) == {"rule_type", "params"}:
        return {"$ref": f"#/$defs/{point}_condition"}
    value: dict[str, Any] = {key: item for key, item in spec.items() if key in {"type", "enum", "minimum", "maximum", "description"}}
    if "properties" in spec:
        properties = spec["properties"]
        if spec.get("path") == "full" and "field" in properties:
            properties = {**properties, "field": {**properties["field"], "path": "full"}}
            point = "step_execution"
        value.update(object_schema(properties, point, agent_fields, registration_roots))
    if "items" in spec:
        value["items"] = value_schema(spec["items"], point, agent_fields, registration_roots)
    if spec.get("path") == "agent":
        value["enum"] = sorted(agent_fields)
    elif spec.get("path") == "full" and point == "agent_registration":
        value["pattern"] = "^(?:" + "|".join(sorted(registration_roots)) + r")(?:\.[^.]+)*(?![\s\S])"
    elif spec.get("path") == "full" and spec.get("type") == "string":
        value["pattern"] = r"^(?:kind|verb|step_name|(?:input|properties)\.[^.]+(?:\.[^.]+)*)(?![\s\S])"
    return value


def case_insensitive(values: set[str]) -> str:
    alternatives = ["".join(f"[{letter.lower()}{letter.upper()}]" if letter.isalpha() else letter for letter in value) for value in sorted(values)]
    return "^(?:" + "|".join(alternatives) + r")(?![\s\S])"


def rule_alternatives(registry: dict[str, dict[str, Any]], point: str, agent_fields: set[str], registration_roots: set[str]) -> list[dict[str, Any]]:
    alternatives: list[dict[str, Any]] = []
    for name, rule in sorted(registry.items()):
        params = object_schema(rule["params_schema"], point, agent_fields, registration_roots)
        params["patternProperties"] = {"^_": {}}
        required = ["rule_type"]
        if params["required"]:
            required.append("params")
        else:
            params = {"anyOf": [params, {"type": "null"}]}
        alternatives.append({"properties": {"rule_type": {"const": name}, "params": params}, "required": required})
    return alternatives


def build_schema(
    registry: dict[str, dict[str, Any]],
    *,
    allowed_policy_keys: set[str],
    severities: set[str],
    enforcement_points: set[str],
    agent_fields: set[str] | None = None,
    registration_roots: set[str] | None = None,
) -> dict[str, Any]:
    definitions: dict[str, Any] = {}
    choices: list[dict[str, Any]] = []
    for point in sorted(enforcement_points):
        contract_name = f"{point}_rule_contract"
        alternatives = rule_alternatives(registry, point, agent_fields or set(), registration_roots or set())
        definitions[contract_name] = {"oneOf": alternatives}
        definitions[f"{point}_condition"] = {
            "type": "object",
            "required": ["rule_type"],
            "properties": {"rule_type": {"type": "string"}, "params": {}},
            "additionalProperties": False,
            "$ref": f"#/$defs/{contract_name}",
        }
        choices.append({"properties": {"enforcement_point": {"pattern": case_insensitive({point})}}, "$ref": f"#/$defs/{contract_name}"})
    properties: dict[str, Any] = {name: {} for name in sorted(allowed_policy_keys)}
    properties["severity"] = {"type": "string", "pattern": case_insensitive(severities)}
    properties["enforcement_point"] = {"type": "string", "pattern": case_insensitive(enforcement_points)}
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$defs": definitions,
        "title": "Kyvvu manifest editor aid",
        "type": "object",
        "required": ["name", "policies"],
        "properties": {
            "name": {"type": "string"},
            "policies": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["name", "rule_type", "severity", "enforcement_point"],
                    "properties": properties,
                    "additionalProperties": False,
                    "oneOf": choices,
                },
            },
        },
    }


def manifest_schema() -> dict[str, Any]:
    """Return an editor schema for this installed engine's manifest contract.

    Rule names and parameter schemas come from the current rule registry;
    policy fields and categorical values come from the engine declarations.
    No settings, credentials or network access are needed.

    The schema is an editor aid. Use ``parse_manifest`` and
    ``PolicyEngine.load_policies`` for authoritative validation, including
    unique policy names and executable regex constraints.

    Returns:
        A fresh JSON Schema mapping, independent of the rule registry and
        previous results. Mutating it cannot change policy enforcement.
    """
    from dataclasses import fields

    from kyvvu_engine.manifests import VALID_ENFORCEMENT_POINTS, VALID_SEVERITIES
    from kyvvu_engine.rules import PolicyRule
    from kyvvu_engine.schemas import _PLATFORM_POLICY_FIELDS, AgentRecord, PolicyDefinition
    from kyvvu_engine.views import RegistrationView

    return build_schema(
        deepcopy(PolicyRule.get_all_rules()),
        allowed_policy_keys=set(PolicyDefinition.model_fields) | _PLATFORM_POLICY_FIELDS,
        severities=set(VALID_SEVERITIES),
        enforcement_points=set(VALID_ENFORCEMENT_POINTS),
        agent_fields=set(AgentRecord.model_fields),
        registration_roots={item.name for item in fields(RegistrationView)},
    )
