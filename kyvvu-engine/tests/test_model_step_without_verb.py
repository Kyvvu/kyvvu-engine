"""Model inference is represented without an HTTP verb."""

from datetime import datetime, timezone

import pytest

from kyvvu_engine.schemas import ActionKind, Behavior, Verb


def _model_behavior(verb: Verb | None) -> Behavior:
    return Behavior(
        agent_id="agent",
        task_id="task",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=ActionKind.step_model,
        verb=verb,
        step_name="generate",
    )


def test_model_step_without_verb_validates() -> None:
    behavior = _model_behavior(None)
    assert behavior.kind == ActionKind.step_model
    assert behavior.verb is None


@pytest.mark.parametrize("verb", list(Verb))
def test_model_step_with_any_verb_is_rejected(verb: Verb) -> None:
    with pytest.raises(ValueError):
        _model_behavior(verb)
