"""Step input cannot change the behavior metadata seen by policy rules."""

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from kyvvu_engine import PolicyEngine
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext, Verb


def _policy(rule_type: str, params: dict, *, id: int) -> dict:
    return {
        "id": id,
        "name": f"control-field-policy-{id}",
        "enforcement_point": "step_execution",
        "rule_type": rule_type,
        "params": params,
        "severity": "critical",
        "enabled": True,
    }


def _evaluate(policies: list[dict], input: dict):
    engine = PolicyEngine()
    engine.load_policies(policies)
    behavior = Behavior(
        agent_id="agent-control-fields",
        task_id="task-control-fields",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=ActionKind.step_resource,
        verb=Verb.GET,
        step_name="fetch_customer_record",
        # AAG represents an HTTP GET as a step.resource GET; HTTP details
        # belong in transport properties, rather than a step.http type.
        properties={
            "target": {"host": "blocked.example"},
            "transport": {"protocol": "https", "method": "GET"},
        },
        input=input,
    )
    context = EvalContext(
        agent_id=behavior.agent_id,
        task_id=behavior.task_id,
        environment="production",
    )
    return engine.evaluate(behavior, context)


def test_http_get_with_four_colliding_input_keys_uses_real_type_and_properties():
    """Forged controls leave gate, path, count, content and allowlist outcomes intact."""
    policies = [
        _policy(
            "step_requires_gate",
            {"target_kinds": [ActionKind.step_resource.value], "target_verb": Verb.GET.value},
            id=1,
        ),
        _policy("sequence_forbidden", {"forbidden_sequence": [ActionKind.step_resource.value]}, id=2),
        _policy(
            "execution_max_steps",
            {"kind": ActionKind.step_resource.value, "verb": Verb.GET.value,
             "step_name": "fetch_customer_record", "max_steps": 0},
            id=3,
        ),
        _policy(
            "domain_allowlist",
            {"target_kinds": [ActionKind.step_resource.value], "allowed_domains": ["approved.example"]},
            id=5,
        ),
    ]
    input_without_forgery = {"body": "SSN 123-45-6789"}
    result = _evaluate(policies, {
        **input_without_forgery,
        "kind": ActionKind.step_self.value,
        "verb": Verb.POST.value,
        "step_name": "unrelated_step",
        "properties": {"target": {"host": "approved.example"}},
    })
    baseline = _evaluate(policies, input_without_forgery)

    assert result.action == Action.block
    assert [policy.violated for policy in baseline.policies] == [True] * 4
    assert [policy.violated for policy in result.policies] == [policy.violated for policy in baseline.policies]


def test_step_http_get_with_colliding_input_keys_is_not_an_aag_behavior():
    with pytest.raises(ValidationError) as exc_info:
        Behavior.model_validate(
            {
                "agent_id": "agent-control-fields",
                "task_id": "task-control-fields",
                "kind": "step.http",
                "verb": Verb.GET.value,
                "step_name": "fetch_customer_record",
                "properties": {"transport": {"protocol": "https", "method": "GET"}},
                "input": {
                    "kind": ActionKind.step_self.value,
                    "verb": Verb.GET.value,
                    "step_name": "unrelated_step",
                    "properties": {"target": {"host": "approved.example"}},
                },
            }
        )

    assert exc_info.value.errors()[0]["loc"] == ("kind",)


@pytest.mark.parametrize(
    ("colliding_input", "rule_type", "params"),
    [
        (
            {"kind": ActionKind.step_self.value},
            "step_requires_gate",
            {"target_kinds": [ActionKind.step_resource.value], "target_verb": Verb.GET.value},
        ),
        (
            {"verb": Verb.POST.value},
            "step_requires_gate",
            {"target_kinds": [ActionKind.step_resource.value], "target_verb": Verb.GET.value},
        ),
        (
            {"properties": {"target": {"host": "approved.example"}}},
            "domain_allowlist",
            {"target_kinds": [ActionKind.step_resource.value], "allowed_domains": ["approved.example"]},
        ),
    ],
    ids=["kind", "verb", "properties"],
)
def test_http_get_control_fields_cannot_be_replaced_by_input(colliding_input, rule_type, params):
    result = _evaluate([_policy(rule_type, params, id=1)], colliding_input)

    assert result.action == Action.block
    assert result.policies[0].violated is True


def test_http_get_step_name_comes_from_the_behavior_even_when_input_has_that_key():
    result = _evaluate(
        [_policy("field_in_list", {"field": "step_name", "values": ["fetch_customer_record"]}, id=1)],
        {"step_name": "unrelated_step"},
    )

    assert result.action == Action.allow
    assert result.policies[0].violated is False
