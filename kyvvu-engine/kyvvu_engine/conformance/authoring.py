# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.
"""Create editable scaffolds and regression snapshots using the runner's semantics."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

from kyvvu_engine import __version__
from kyvvu_engine.conformance import ActionStep, Case, _evaluate, _validate, _validator
from kyvvu_engine.manifests import parse_manifest
from kyvvu_engine.rules import PolicyRule
from kyvvu_engine.schemas import Action


def _case(policy: dict[str, Any], sequence: list[dict[str, Any]]) -> dict[str, Any]:
    pin = json.loads(Path(__file__).with_name("pin.json").read_text())
    return {
        "description": f"{policy.get('name', 'policy')}: edit this description",
        "aag_version": pin["version"],
        "engine": f"=={__version__}",
        "policy": policy,
        "action_sequence": sequence,
    }


def _write(path: Path, data: dict[str, Any], header: str) -> None:
    content = f"# {header}\n" + yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    with path.open("x", encoding="utf-8") as destination:
        destination.write(content)
    print(f"Wrote {path}")


def scaffold(rule_type: str, path: Path) -> None:
    """Write all registered parameters and an expectation that cannot validate."""
    rules = PolicyRule.get_all_rules()
    if rule_type not in rules:
        raise ValueError(f"unknown rule type {rule_type!r}; choose from: {', '.join(sorted(rules))}")
    rule = rules[rule_type]
    point = "step_execution" if "step_execution" in rule["enforcement_points"] else "agent_registration"
    params = {
        name: rule["example_params"].get(name, spec.get("default", "TODO"))
        for name, spec in rule["params_schema"].items()
    }
    policy = {"name": rule_type, "enforcement_point": point, "rule_type": rule_type, "params": params, "severity": "critical"}
    step = (
        {"action": {"agent_id": "agent", "task_id": "task", "action_id": "action-1", "timestamp": "2026-01-01T10:00:00Z",
                    "step_name": "example", "kind": "step.model", "output": {}}}
        if point == "step_execution" else {"registration": {"purpose": "TODO"}}
    )
    _write(path, _case(policy, [{**step, "expect": "TODO"}]),
           "Scaffold: review parameters and actions; replace every expect: TODO with allow, warn or block.")


def _policy(path: Path, name: str | None) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError("policy file must be a policy mapping or a manifest")
    if "policies" in data:
        manifest = parse_manifest(text)
        if not manifest.valid:
            raise ValueError("invalid manifest: " + "; ".join(manifest.errors))
        policies = manifest.policy_dicts()
    else:
        policies = [data]
    selected = [policy for policy in policies if name is None or policy.get("name") == name]
    if len(selected) != 1:
        raise ValueError("select exactly one policy; use --name with a policy name in the manifest")
    policy = selected[0]
    if policy.get("enforcement_point") != "step_execution":
        raise ValueError("from-trace requires a step_execution policy; traces do not contain registration profiles")
    return policy


def _records(text: str) -> Iterator[dict[str, Any]]:
    """Accept NDJSON and consecutive (possibly pretty-printed) stdout envelopes."""
    decoder = json.JSONDecoder()
    offset = 0
    while offset < len(text):
        if text[offset].isspace():
            offset += 1
            continue
        record, offset = decoder.raw_decode(text, offset)
        if not isinstance(record, dict):
            raise ValueError("trace records must be JSON objects")
        yield record


def _actions(path: Path) -> Iterator[dict[str, Any]]:
    for record in _records(path.read_text(encoding="utf-8")):
        if "steps" in record:
            if not isinstance(record["steps"], list):
                raise ValueError("trace envelope steps must be an array")
            for step in record["steps"]:
                if not isinstance(step, dict):
                    raise ValueError("trace steps must be objects")
                if "kind" in step:
                    yield {**{key: record[key] for key in ("agent_id", "task_id") if key in record}, **step}
        elif "kind" in record:
            yield record


def from_trace(trace: Path, policy_path: Path, name: str | None, out: Path) -> None:
    """Snapshot current decisions, never the evaluation metadata in a trace."""
    policy = _policy(policy_path, name)
    data = _case(policy, [])
    validator = _validator(data["aag_version"])
    for action in _actions(trace):
        validator.validate(action)
        pending = action["kind"].startswith("step.") and "output" not in action
        data["action_sequence"].append({"action": action, "expect": "allow", **({"pending": True} if pending else {})})
    case = Case.model_validate(data)
    engine = _validate(case)
    for step in case.action_sequence:
        if isinstance(step, ActionStep):
            step.expect = Action(_evaluate(engine, case, step)).value
    case.description = f"Regression snapshot of {trace.name} against {policy['name']}"
    _write(out, case.model_dump(exclude_defaults=True),
           f"Regression snapshot: decisions produced by installed kyvvu-engine {__version__}; review before accepting as intended behavior.")
