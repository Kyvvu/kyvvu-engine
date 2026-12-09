"""The public editor-schema helper snapshots the installed registry safely."""

from __future__ import annotations

import json

import pytest

import kyvvu_engine


def test_manifest_schema_is_a_public_json_contract() -> None:
    assert "manifest_schema" in kyvvu_engine.__all__
    schema = kyvvu_engine.manifest_schema()
    assert json.loads(json.dumps(schema)) == schema
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert set(schema["properties"]) == {"name", "policies"}


def test_returned_schema_cannot_mutate_the_rule_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    registry = {
        "fixture": {
            "params_schema": {
                "mode": {"type": "string", "required": True, "enum": ["safe"]},
            }
        }
    }
    monkeypatch.setattr(kyvvu_engine.PolicyRule, "get_all_rules", lambda: registry)
    schema = kyvvu_engine.manifest_schema()
    params = schema["$defs"]["step_execution_rule_contract"]["oneOf"][0]["properties"]["params"]
    params["properties"]["mode"]["enum"].append("changed")
    assert registry["fixture"]["params_schema"]["mode"]["enum"] == ["safe"]
    fresh = kyvvu_engine.manifest_schema()
    fresh_params = fresh["$defs"]["step_execution_rule_contract"]["oneOf"][0]["properties"]["params"]
    assert fresh_params["properties"]["mode"]["enum"] == ["safe"]
