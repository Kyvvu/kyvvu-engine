# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Policy parameters that select behavior kinds use the kind vocabulary."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml

from kyvvu_engine import PolicyEngine, PolicyLoadError, PolicyRule, RuleView
from kyvvu_engine.manifests import load_manifest_policies
from kyvvu_engine.rules._context import RuleContext
from kyvvu_engine.schemas import (
    _KIND_PARAM_KEYS,
    Action,
    ActionKind,
    Behavior,
    EvalContext,
    Verb,
)

_RENAMED_KEYS = {
    "step_type": "kind",
    "target_step_types": "target_kinds",
    "trigger_step_types": "trigger_kinds",
    "forbidden_step_type": "forbidden_kind",
    "forbidden_step_types": "forbidden_kinds",
    "required_step_type": "required_kind",
    "taint_step_type": "taint_kind",
    "forbidden_predecessor_step_types": "forbidden_predecessor_kinds",
}
_OLD_KIND_PROSE = re.compile(r"\bstep[\s_-]+types?\b", re.IGNORECASE)

_CASES: list[tuple[str, str, dict[str, Any]]] = [
    ("step_type", "current_is", {"kind": "step.model"}),
    (
        "target_step_types",
        "step_name_in_allowlist",
        {"agent_field": "declared_tools", "target_kinds": ["step.exec"]},
    ),
    (
        "trigger_step_types",
        "conditional_successor_required",
        {"trigger_kinds": ["step.model"],
         "trigger_condition": {"field": "properties.model_params.temperature", "op": "above", "value": 0.9}},
    ),
    (
        "forbidden_step_type",
        "step_forbidden_for_classification",
        {"forbidden_kind": "step.exec", "agent_risk_classifications": ["high"]},
    ),
    (
        "forbidden_step_types",
        "conditional_successor_required",
        {"trigger_kinds": ["step.model"],
         "trigger_condition": {"field": "properties.model_params.temperature", "op": "above", "value": 0.9},
         "forbidden_kinds": ["step.exec"]},
    ),
    (
        "required_step_type",
        "conditional_successor_required",
        {"trigger_kinds": ["step.model"],
         "trigger_condition": {"field": "properties.model_params.temperature", "op": "above", "value": 0.9},
         "required_kind": "step.gate"},
    ),
    (
        "taint_step_type",
        "tainted_path_block",
        {"taint_kind": "step.credential", "target_kinds": ["step.exec"]},
    ),
    (
        "forbidden_predecessor_step_types",
        "step_not_after",
        {"forbidden_predecessor_kinds": ["step.unknown"],
         "target_kinds": ["step.resource"]},
    ),
]


def _policy(rule_type: str, params: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": "Kind selection",
        "rule_type": rule_type,
        "enforcement_point": "step_execution",
        "severity": "high",
        "params": params,
    }


@pytest.mark.parametrize(("old_key", "rule_type", "params"), _CASES,
                         ids=[case[0] for case in _CASES])
@pytest.mark.parametrize("include_current_key", [False, True],
                         ids=["retired-key-only", "both-keys"])
def test_retired_kind_param_is_refused_with_its_replacement(
    old_key: str, rule_type: str, params: dict[str, Any], include_current_key: bool
) -> None:
    new_key = _RENAMED_KEYS[old_key]
    old_params = {**params, old_key: params[new_key]}
    if not include_current_key:
        del old_params[new_key]

    with pytest.raises(PolicyLoadError) as error:
        PolicyEngine().load_policies([_policy(rule_type, old_params)])

    message = str(error.value)
    assert f"unknown param '{old_key}'" in message
    assert "renamed to" in message
    assert new_key in message


@pytest.mark.parametrize(("old_key", "rule_type", "params"), _CASES,
                         ids=[case[0] for case in _CASES])
def test_kind_param_loads_under_its_current_name(
    old_key: str, rule_type: str, params: dict[str, Any]
) -> None:
    engine = PolicyEngine()

    engine.load_policies([_policy(rule_type, params)])

    assert engine.policy_count() == 1, old_key


@pytest.mark.parametrize(("old_key", "rule_type", "params"), _CASES,
                         ids=[case[0] for case in _CASES])
def test_kind_param_rejects_a_value_outside_the_behavior_vocabulary(
    old_key: str, rule_type: str, params: dict[str, Any]
) -> None:
    new_key = _RENAMED_KEYS[old_key]
    invalid = "step.not_a_kind"
    current_value = params[new_key]
    invalid_value = [invalid] if isinstance(current_value, list) else invalid

    with pytest.raises(PolicyLoadError, match="unknown step type"):
        PolicyEngine().load_policies([
            _policy(rule_type, {**params, new_key: invalid_value})
        ])


def test_kind_param_registry_schemas_examples_and_descriptions_use_current_names() -> None:
    rules = PolicyRule.get_all_rules()
    expected_by_rule = {
        "step_forbidden_for_classification": {"forbidden_kind"},
        "step_name_in_allowlist": {"target_kinds"},
        "domain_allowlist": {"target_kinds"},
        "execution_max_steps": {"kind"},
        "max_consecutive_same_type": {"kind"},
        "usage_budget": {"kind"},
        "conditional_successor_required": {
            "trigger_kinds", "required_kind", "forbidden_kinds",
        },
        "tainted_path_block": {"taint_kind", "target_kinds"},
        "step_directly_preceded_by": {"required_kind", "target_kinds"},
        "step_requires_predecessor": {"required_kind", "target_kinds"},
        "step_preceded_by_without_intervening": {"required_kind", "target_kinds"},
        "step_requires_dedicated_predecessor": {"required_kind", "target_kinds"},
        "step_requires_gate": {"target_kinds"},
        "step_not_after": {"forbidden_predecessor_kinds", "target_kinds"},
        "history_contains": {"kind"},
        "current_is": {"kind"},
        "path_within_root": {"target_kinds"},
    }
    for rule_type, expected in expected_by_rule.items():
        assert expected <= rules[rule_type]["params_schema"].keys(), rule_type

    for rule_type, metadata in rules.items():
        schema = metadata["params_schema"]
        examples = metadata["example_params"]
        assert not _RENAMED_KEYS.keys() & schema.keys(), rule_type
        assert not _RENAMED_KEYS.keys() & examples.keys(), rule_type
        descriptions = [metadata["description"]]
        descriptions.extend(spec.get("description", "") for spec in schema.values())
        for description in descriptions:
            assert not any(old_key in description for old_key in _RENAMED_KEYS), rule_type
            assert not _OLD_KIND_PROSE.search(description), rule_type
        for key, spec in schema.items():
            if key in _RENAMED_KEYS.values() and spec.get("required"):
                assert key in examples, rule_type


def test_kind_value_params_are_all_validated_at_policy_load() -> None:
    assert _KIND_PARAM_KEYS == frozenset({
        *_RENAMED_KEYS.values(),
        "forbidden_sequence",
        "forbidden_intervening",
    })


def test_current_kind_param_selects_the_behavior_it_names() -> None:
    engine = PolicyEngine()
    engine.load_policies([_policy("current_is", {"kind": "step.model"})])
    context = EvalContext(agent_id="agent-1", task_id="task-1")

    def evaluate(kind: ActionKind) -> Action:
        behavior = Behavior(
            agent_id="agent-1",
            task_id="task-1",
            timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
            kind=kind,
            step_name="act",
        )
        return engine.evaluate(behavior, context).action

    assert evaluate(ActionKind.step_model) == Action.allow
    assert evaluate(ActionKind.step_exec) == Action.warn


def _step(
    kind: ActionKind, *, properties: dict[str, Any] | None = None,
    output: dict[str, Any] | None = None,
) -> Behavior:
    verb = {
        ActionKind.step_resource: Verb.POST,
        ActionKind.step_credential: Verb.GET,
    }.get(kind)
    return Behavior(
        agent_id="agent-1",
        task_id="task-1",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=kind,
        verb=verb,
        step_name="act",
        seq=1,
        properties=properties or {},
        output=output or {},
    )


def _rule_result(
    rule_type: str,
    params: dict[str, Any],
    kind: ActionKind,
    *,
    history: tuple[Behavior, ...] = (),
    properties: dict[str, Any] | None = None,
    context: EvalContext | None = None,
) -> bool:
    evaluation = context or EvalContext(agent_id="agent-1", task_id="task-1")
    rule_context = RuleContext(
        context=evaluation,
        enforcement_point="step_execution",
        task_history=list(history),
    )
    data = RuleView(
        kind=kind.value,
        verb=Verb.POST.value if kind == ActionKind.step_resource else None,
        step_name="act",
        properties=properties or {},
        input={},
    )
    return bool(PolicyRule.get_rule_function(rule_type)(data, params, rule_context))


@pytest.mark.parametrize(
    ("rule_type", "params", "history", "properties", "context"),
    [
        ("execution_max_steps", {"kind": "step.model", "max_steps": 1},
         (_step(ActionKind.step_model),), None, None),
        ("max_consecutive_same_type", {"kind": "step.model", "max_consecutive": 1},
         (_step(ActionKind.step_model),), None, None),
        ("usage_budget", {"kind": "step.model", "property_path": "usage.total_tokens",
                          "budget": 10},
         (_step(ActionKind.step_model, properties={"usage": {"total_tokens": 7}}),),
         {"usage": {"total_tokens": 4}}, None),
    ],
    ids=["task-count", "consecutive-count", "usage-budget"],
)
def test_count_rules_limit_the_selected_kind_without_limiting_other_kinds(
    rule_type: str,
    params: dict[str, Any],
    history: tuple[Behavior, ...],
    properties: dict[str, Any] | None,
    context: EvalContext | None,
) -> None:
    assert _rule_result(rule_type, params, ActionKind.step_model, history=history,
                        properties=properties, context=context) is False
    assert _rule_result(rule_type, params, ActionKind.step_exec, history=history,
                        properties=properties, context=context) is True


def test_successor_rules_apply_trigger_required_and_forbidden_kinds() -> None:
    trigger = {
        "trigger_kinds": ["step.model"],
        "trigger_condition": {"field": "properties.model_params.temperature", "op": "above", "value": 0.9},
    }
    history = (_step(ActionKind.step_model, properties={"model_params": {"temperature": 1.0}}),)

    assert _rule_result("conditional_successor_required", {**trigger,
                        "required_kind": "step.gate"}, ActionKind.step_exec,
                        history=history) is False
    assert _rule_result("conditional_successor_required", {**trigger,
                        "required_kind": "step.gate"}, ActionKind.step_gate,
                        history=history) is True
    assert _rule_result("conditional_successor_required", {**trigger,
                        "forbidden_kinds": ["step.exec"]}, ActionKind.step_exec,
                        history=history) is False
    assert _rule_result("conditional_successor_required", {**trigger,
                        "forbidden_kinds": ["step.exec"]}, ActionKind.step_gate,
                        history=history) is True


def test_taint_rule_blocks_only_target_kinds_after_a_taint_kind() -> None:
    params = {"taint_kind": "step.credential", "target_kinds": ["step.exec"]}
    history = (_step(ActionKind.step_credential),)

    assert _rule_result("tainted_path_block", params, ActionKind.step_exec,
                        history=history) is False
    assert _rule_result("tainted_path_block", params, ActionKind.step_model,
                        history=history) is True


@pytest.mark.parametrize(
    ("rule_type", "params"),
    [
        ("step_directly_preceded_by", {"required_kind": "step.gate",
                                        "target_kinds": ["step.resource"]}),
        ("step_requires_predecessor", {"required_kind": "step.gate",
                                       "target_kinds": ["step.resource"]}),
        ("step_preceded_by_without_intervening", {"required_kind": "step.gate",
                                                  "target_kinds": ["step.resource"],
                                                  "forbidden_intervening": ["step.model"]}),
        ("step_requires_dedicated_predecessor", {"required_kind": "step.gate",
                                                 "target_kinds": ["step.resource"]}),
        ("step_requires_gate", {"target_kinds": ["step.resource"]}),
    ],
    ids=["immediate", "anywhere", "without-intervening", "dedicated", "gate"],
)
def test_predecessor_rules_require_the_selected_kind_before_a_target_kind(
    rule_type: str, params: dict[str, Any]
) -> None:
    gate = _step(ActionKind.step_gate, properties={"kind": "human"}, output={"decision": "pass"})

    assert _rule_result(rule_type, params, ActionKind.step_resource) is False
    assert _rule_result(rule_type, params, ActionKind.step_resource,
                        history=(gate,)) is True
    assert _rule_result(rule_type, params, ActionKind.step_exec) is True


def test_forbidden_predecessor_kind_blocks_only_its_target_kinds() -> None:
    params = {"forbidden_predecessor_kinds": ["step.unknown"],
              "target_kinds": ["step.resource"]}
    history = (_step(ActionKind.step_unknown),)

    assert _rule_result("step_not_after", params, ActionKind.step_resource,
                        history=history) is False
    assert _rule_result("step_not_after", params, ActionKind.step_exec,
                        history=history) is True


@pytest.mark.parametrize(
    ("rule_type", "params", "selected", "properties", "context"),
    [
        ("step_forbidden_for_classification",
         {"forbidden_kind": "step.exec", "agent_risk_classifications": ["high"]},
         ActionKind.step_exec, {}, EvalContext(agent_id="agent-1", task_id="task-1",
                                            risk_classification="high")),
        ("step_name_in_allowlist",
         {"agent_field": "declared_tools", "target_kinds": ["step.exec"]},
         ActionKind.step_exec, {}, EvalContext(agent_id="agent-1", task_id="task-1",
                                            agent_allowed_tools=[])),
        ("domain_allowlist",
         {"allowed_domains": ["example.com"], "target_kinds": ["step.resource"]},
         ActionKind.step_resource, {"target": {"host": "outside.invalid"}},
         EvalContext(agent_id="agent-1", task_id="task-1")),
        ("path_within_root", {"target_kinds": ["step.resource"]},
         ActionKind.step_resource, {"target": {"host": "/outside/file"}},
         EvalContext(agent_id="agent-1", task_id="task-1", project_root="/safe")),
    ],
    ids=["classification", "tool-allowlist", "domain-allowlist", "path-root"],
)
def test_kind_scopes_in_classification_allowlist_and_path_rules(
    rule_type: str,
    params: dict[str, Any],
    selected: ActionKind,
    properties: dict[str, Any],
    context: EvalContext,
) -> None:
    assert _rule_result(rule_type, params, selected, properties=properties,
                        context=context) is False
    assert _rule_result(rule_type, params, ActionKind.step_model,
                        properties=properties, context=context) is True


def test_history_contains_uses_kind_to_find_a_recorded_step() -> None:
    params = {"kind": "step.model", "count_attempts": False}

    assert _rule_result("history_contains", params, ActionKind.step_exec,
                        history=(_step(ActionKind.step_model),)) is True
    assert _rule_result("history_contains", params, ActionKind.step_exec) is False


def test_shipped_manifest_params_use_kind_names_and_load_from_each_copy() -> None:
    repo = Path(__file__).resolve().parents[2]
    source = repo / "kyvvu-engine" / "tests" / "fixtures" / "manifests"
    originals = sorted(source.rglob("*.yaml"))
    assert originals

    def retired_keys(value: Any) -> set[str]:
        if isinstance(value, dict):
            return (set(value) & _RENAMED_KEYS.keys()) | set().union(
                *(retired_keys(child) for child in value.values())
            )
        if isinstance(value, list):
            return set().union(*(retired_keys(child) for child in value))
        return set()

    for path in originals:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        for policy in data["policies"]:
            assert not retired_keys(policy.get("params", {})), (path, policy["name"])
        PolicyEngine().load_policies(load_manifest_policies(path))
