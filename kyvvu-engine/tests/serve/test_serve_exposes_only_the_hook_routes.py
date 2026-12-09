"""A caller reaches the session server only through its behavior routes.

The server exists so short-lived hooks can evaluate, record and end tasks over
its private socket. There is no second API for standing the runner up behind
``/v1/runner/*``: the engine offers no factory that builds such a router, and a
served app answers only the behavior routes.
"""
from __future__ import annotations

import importlib

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.serve.app import create_app


def _runner() -> KyvvuRunner:
    return KyvvuRunner(
        settings=KyvvuSettings(
            policies=[],
            api_url="",
            api_key="",
            agent_key="",
            log_location="none",
            incident_location="none",
            sweep_enabled=False,
        )
    )


def _served_client() -> TestClient:
    """Build the app the command serves, with a local policy source and no network."""
    return TestClient(
        create_app(
            policies=[],
            api_url="",
            api_key="",
            agent_key="",
            log_location="none",
            incident_location="none",
            sweep_enabled=False,
        )
    )


def _step(
    kind: str = "step.exec", task_id: str = "task-1", action_id: str = "a-1"
) -> dict[str, object]:
    return {
        "agent_id": "agent-1",
        "task_id": task_id,
        "action_id": action_id,
        "kind": kind,
        "step_name": "Bash",
        "input": {"command": "ls"},
    }


def test_a_runner_cannot_be_exposed_behind_a_v1_runner_proxy() -> None:
    """No caller can stand a runner up behind ``/v1/runner/*``.

    Building that proxy is the behavior a caller would use to reach a runner
    over a second transport. It must fail with ``ModuleNotFoundError``: the
    engine should offer only the behavior routes. While the module still
    resolves, the test shows the runner it exposes before failing.
    """
    try:
        proxy = importlib.import_module("kyvvu_engine.serve.runner_api")
    except ModuleNotFoundError:
        return  # the proxy factory is gone, as required

    app = FastAPI()
    app.state.kyvvu_runner = _runner()
    app.include_router(proxy.authenticated_router("secret"))
    client = TestClient(app)
    reachable = client.get("/v1/runner/status", headers={"Authorization": "Bearer secret"})
    pytest.fail(
        "a runner is still reachable behind the /v1/runner proxy "
        f"(status -> {reachable.status_code}); the engine must offer only the "
        "behavior routes"
    )


def test_serve_still_answers_the_behavior_routes() -> None:
    """The behavior routes a caller relies on stay served, guarding against an
    over-broad deletion that also removed /record and /evaluate."""
    client = _served_client()
    assert client.get("/health").status_code == 200
    started = client.post("/record", json={"step": _step(kind="task.start", action_id="a-0")})
    assert started.status_code == 200, f"/record must stay served: {started.text}"
    evaluate = client.post(
        "/evaluate",
        json={"intended": _step(), "context": {"agent_id": "agent-1", "task_id": "task-1"}},
    )
    assert evaluate.status_code == 200, (
        f"/evaluate must answer an allow for an open task, got {evaluate.status_code}: {evaluate.text}"
    )
