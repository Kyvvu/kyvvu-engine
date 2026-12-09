# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The local recording endpoint returns its assigned ordinal as seq."""

from fastapi.testclient import TestClient

from kyvvu_engine.schemas import Behavior
from kyvvu_engine.serve.app import create_app
from kyvvu_engine.serve.routes import RecordRequest


def test_record_returns_seq_without_a_step_ordinal() -> None:
    client = TestClient(create_app(
        policies=[],
        api_url="",
        api_key="",
        agent_key="",
        log_location="none",
        incident_location="none",
        sweep_enabled=False,
    ))
    behavior = {
        "agent_id": "sequence-agent",
        "task_id": "sequence-task",
        "kind": "step.model",
        "step_name": "generate",
    }
    context = {"agent_id": "sequence-agent", "task_id": "sequence-task"}
    behavior_fields = [
        name for name, field in RecordRequest.model_fields.items()
        if field.annotation is Behavior
    ]
    assert len(behavior_fields) == 1

    opened = client.post("/record", json={"step": {
        "agent_id": "sequence-agent", "task_id": "sequence-task",
        "kind": "task.start", "step_name": "task.start",
    }})
    assert opened.status_code == 200, opened.text
    evaluated = client.post("/evaluate", json={"intended": behavior, "context": context})
    assert evaluated.status_code == 200, evaluated.text
    recorded = client.post("/record", json={
        behavior_fields[0]: {
            **behavior, "action_id": evaluated.json()["action_id"],
            "output": {"status": "success"},
        },
        "context": context,
    })

    assert recorded.status_code == 200, recorded.text
    assert recorded.json()["seq"] > opened.json()["seq"]
    assert "step" not in recorded.json()
