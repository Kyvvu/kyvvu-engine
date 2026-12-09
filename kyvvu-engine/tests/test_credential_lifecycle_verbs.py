"""Credential actions carry the verb of the secret lifecycle operation."""

import pytest

from kyvvu_engine.schemas import (
    VALID_COMBINATIONS,
    ActionKind,
    Behavior,
    Verb,
    valid_verbs_hint,
)


@pytest.mark.parametrize("verb", list(Verb))
def test_credential_lifecycle_verb_is_a_valid_behavior(verb: Verb) -> None:
    behavior = Behavior(
        agent_id="agent", task_id="task", step_name="credential_operation",
        kind=ActionKind.step_credential, verb=verb,
    )
    assert behavior.verb is verb
    assert (ActionKind.step_credential, verb) in VALID_COMBINATIONS


def test_credential_verb_hint_lists_every_lifecycle_operation() -> None:
    assert valid_verbs_hint(ActionKind.step_credential) == (
        "step.credential takes: DELETE, GET, PATCH, POST."
    )


def test_other_step_types_keep_their_existing_verb_sets() -> None:
    expected = {
        ActionKind.task_start: {None}, ActionKind.task_end: {None},
        ActionKind.task_error: {None}, ActionKind.task_idle: {None},
        ActionKind.step_resource: set(Verb),
        ActionKind.step_message: {Verb.GET, Verb.POST},
        ActionKind.step_self: set(Verb),
        ActionKind.step_model: {None}, ActionKind.step_exec: {None},
        ActionKind.step_gate: {None}, ActionKind.step_unknown: {None},
    }
    assert {
        step_type: {verb for pair_type, verb in VALID_COMBINATIONS if pair_type is step_type}
        for step_type in expected
    } == expected
