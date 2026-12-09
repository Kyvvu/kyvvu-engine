"""Identifier grammar on ``Behavior`` and the sidecar (chain v2, the rule-contract freeze).

From 1.1, ``task_id``, ``action_id`` and ``agent_id`` are hashed, signed and
used in lock and storage keys, so 1.0 refuses anything 1.1 would refuse.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from kyvvu_engine import _identifiers as grammar
from kyvvu_engine.schemas import ActionKind, Behavior
from kyvvu_engine.serve.routes import EndTaskRequest, ServeContext


def _behavior(**overrides: Any) -> Behavior:
    fields: dict[str, Any] = {
        "agent_id": "agent-1", "task_id": "task-1", "kind": ActionKind.step_model,
        "step_name": "model",
    }
    fields.update(overrides)
    return Behavior(**fields)


def test_patterns_are_pinned() -> None:
    # The API copies these verbatim; a change here is a wire change.
    assert grammar.TASK_ID_PATTERN == r"^[A-Za-z0-9._:-]{1,100}$"
    assert grammar.ACTION_ID_PATTERN == r"^[A-Za-z0-9._:-]{1,255}$"
    assert grammar.AGENT_ID_PATTERN == r"^[A-Za-z0-9._:-]{0,255}$"
    assert grammar.AAG_VERSION_PATTERN == r"^[A-Za-z0-9.+-]{1,64}$"
    assert grammar.STEP_NAME_FORBIDDEN_PATTERN == r"[\x00-\x1f\x7f-\x9f]"
    assert grammar.STEP_NAME_MAX_LENGTH == 255


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("task_id", "run/42"), ("task_id", ""), ("task_id", "a" * 101), ("task_id", "ok\n"),
        ("task_id", "é"), ("action_id", "a b"), ("action_id", ""), ("action_id", "a" * 256),
        ("agent_id", "agent/1"), ("agent_id", "a" * 256), ("step_name", ""),
        ("step_name", "a" * 256), ("step_name", "a\x00b"), ("step_name", "a\x7fb"),
        ("step_name", "a\x9fb"), ("step_name", "a﷐"),
    ],
)
def test_behavior_refuses_an_identifier_outside_its_grammar(field: str, value: str) -> None:
    with pytest.raises(ValidationError, match=f"{field} "):
        _behavior(**{field: value})


def test_aag_version_grammar() -> None:
    assert _behavior(kind=ActionKind.task_start, aag_version="0.7.0+local-1").aag_version
    with pytest.raises(ValidationError, match="aag_version '0.7 0'"):
        _behavior(kind=ActionKind.task_start, aag_version="0.7 0")
    with pytest.raises(ValidationError, match="aag_version"):
        _behavior(kind=ActionKind.task_start, aag_version="1" * 65)


def test_error_message_names_the_field_and_the_rule() -> None:
    with pytest.raises(ValidationError) as info:
        _behavior(task_id="run/42")
    assert "task_id 'run/42': use letters, digits and . _ : - only (1-100 characters)" in str(info.value)


def test_limits_and_full_charset_are_accepted() -> None:
    b = _behavior(
        agent_id="", task_id="A.z_0:9-" + "x" * 92, action_id="a" * 255,
        step_name="mcp__server__tool/ünïcode " + "s" * 229,
    )
    assert len(b.task_id) == 100 and len(b.step_name) == 255


def test_parent_task_id_on_task_start_follows_the_task_id_rule() -> None:
    _behavior(kind=ActionKind.task_start, meta={"parent_task_id": "parent-1"})
    with pytest.raises(ValidationError, match="parent_task_id 'p/1'"):
        _behavior(kind=ActionKind.task_start, meta={"parent_task_id": "p/1"})
    with pytest.raises(ValidationError, match="parent_task_id"):
        _behavior(kind=ActionKind.task_start, meta={"parent_task_id": 7})


def test_a_copy_made_without_validation_is_rechecked_on_recording() -> None:
    copy = _behavior().model_copy(update={"action_id": "a b"})
    with pytest.raises(ValueError, match="action_id 'a b'"):
        copy.with_checked_payloads()


def test_sidecar_models_check_ids() -> None:
    with pytest.raises(ValidationError, match="task_id 'a/b'"):
        EndTaskRequest(task_id="a/b", agent_id="agent-1")
    with pytest.raises(ValidationError, match="agent_id"):
        EndTaskRequest(task_id="t", agent_id="a b")
    with pytest.raises(ValidationError, match="task_id"):
        ServeContext(agent_id="agent-1", task_id="a/b")
    assert ServeContext(agent_id="agent-1").task_id is None


def test_sidecar_answers_422_for_a_bad_task_id() -> None:
    from kyvvu_engine.serve.app import create_app

    client = TestClient(create_app(
        policies=[], api_url="", api_key="", agent_key="",
        log_location="none", incident_location="none", sweep_enabled=False,
    ))
    response = client.post("/end_task", json={"task_id": "run/42", "agent_id": "agent-1"})
    assert response.status_code == 422
    assert "task_id 'run/42'" in response.text
    step = {"agent_id": "agent-1", "task_id": "run/42", "kind": "task.start", "step_name": "start"}
    response = client.post("/record", json={"step": step})
    assert response.status_code == 422
    assert "task_id 'run/42'" in response.text
