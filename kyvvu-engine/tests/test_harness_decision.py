"""The agent decision table is independent of any integration protocol."""

import pytest

from kyvvu_engine import Action, PolicyResult, harness_decision


@pytest.mark.parametrize("can_show_warning", [True, False])
@pytest.mark.parametrize(
    ("action", "rules", "expected"),
    [
        (Action.allow, [], "allow"),
        (Action.warn, ["other"], "warn"),
        (Action.block, ["step_requires_gate"], "ask"),
        (Action.block, ["step_requires_gate", "step_requires_gate"], "ask"),
        (Action.block, ["step_requires_gate", "other"], "deny"),
        (Action.block, [], "deny"),
    ],
)
def test_harness_decision(action, rules, expected, can_show_warning):
    policies = [PolicyResult(policy_id=i, name=rule, rule_type=rule, severity="medium", violated=True) for i, rule in enumerate(rules)]
    policies.append(PolicyResult(policy_id=99, name="passed", rule_type="other", severity="critical", violated=False))
    if expected == "warn" and not can_show_warning:
        expected = "ask"
    assert harness_decision(action, policies, can_show_warning=can_show_warning) == expected


@pytest.mark.parametrize('params', [
    {'gate_kind': 'guardrail'}, {'gate_decision': 'deny'},
    {'gate_kind': 'human', 'gate_decision': 'deny'},
])
def test_incompatible_gate_requires_denial(params):
    policy = PolicyResult(policy_id=1, name='gate', rule_type='step_requires_gate',
                          severity='critical', violated=True, rule_params=params)
    assert harness_decision(Action.block, [policy], can_show_warning=False) == 'deny'


def test_gate_evaluation_error_requires_denial():
    policy = PolicyResult(policy_id=1, name='gate', rule_type='step_requires_gate',
                          severity='critical', violated=True, violation_details={'error': 'failed'})
    assert harness_decision(Action.block, [policy], can_show_warning=False) == 'deny'


@pytest.mark.parametrize(('params', 'expected'), [
    ({'bind': 'action', 'gate_kind': 'human'}, 'ask'),
    ({'bind': 'action', 'gate_kind': 'guardrail'}, 'deny'),
    ({'bind': 'action', 'gate_decision': 'deny'}, 'deny'),
])
def test_bound_gate_decision(params, expected):
    policy = PolicyResult(policy_id=1, name='gate', rule_type='step_requires_gate',
                          severity='critical', violated=True, rule_params=params)
    assert harness_decision(Action.block, [policy], can_show_warning=False) == expected


def test_old_decision_identifier_is_removed():
    import importlib.util

    import kyvvu_engine

    assert "harness_decision" in kyvvu_engine.__all__
    assert "agent_decision" not in kyvvu_engine.__all__
    assert not hasattr(kyvvu_engine, "agent_decision")
    assert importlib.util.find_spec("kyvvu_engine.agent_decision") is None
