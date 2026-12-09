# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""``kyvvu serve`` boots and enforces with no credentials.

``create_app`` builds a :class:`~kyvvu_engine.io.runner.KyvvuRunner`, so before
local policy support, the server inherited the runner's unconditional need for ``api_key`` and
``agent_key``: it could not be started for offline or airgapped development,
which is the open checkbox the local server design left behind. These tests boot it from a
manifest on disk and assert it serves a **block** — not merely that the process
came up.
"""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from kyvvu_engine.io import runner as runner_mod
from kyvvu_engine.serve.app import create_app

_MANIFEST = """\
name: Local set
version: "1.0.0"
policies:
  - name: Code execution requires a preceding gate
    rule_type: step_requires_gate
    params:
      target_kinds: ["step.exec"]
    severity: critical
    enforcement_point: step_execution
"""


@pytest.fixture(autouse=True)
def _no_ambient_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("KV_API_URL", "KV_API_KEY", "KV_AGENT_KEY", "KV_POLICY_FILE",
                 "KV_POLICY_CACHE_PATH", "KV_LOG_LOCATION"):
        monkeypatch.delenv(name, raising=False)
    runner_mod._reset_policy_signals()


@pytest.fixture
def offline_client(tmp_path: Path) -> TestClient:
    """A server whose only policy source is a manifest file."""
    manifest = tmp_path / "local.yaml"
    manifest.write_text(_MANIFEST, encoding="utf-8")
    app = create_app(
        policy_file=str(manifest),
        # Empty strings, not None: ``create_app`` drops None as "not supplied",
        # which would let the API source resolve out of the environment.
        api_url="",
        api_key="",
        agent_key="",
        log_location="none",
        incident_location="none",
        sweep_enabled=False,
    )
    return TestClient(app)


def test_health_reports_a_local_enforcing_source(offline_client: TestClient) -> None:
    body = offline_client.get("/health").json()
    assert body["source"] == "local"
    assert body["policy_count"] == 1
    assert body["load_state"] == "enforcing"
    assert body["stale"] is False


def test_evaluate_blocks_an_ungated_exec(offline_client: TestClient) -> None:
    opened = offline_client.post("/record", json={"step": {
        "agent_id": "local-agent", "task_id": "task-1",
        "kind": "task.start", "step_name": "task.start",
    }})
    assert opened.status_code == 200, opened.text
    response = offline_client.post(
        "/evaluate",
        json={
            "intended": {
                "agent_id": "local-agent",
                "task_id": "task-1",
                "kind": "step.exec",
                "step_name": "run_script",
                "input": {"code": "print(1)"},
            },
            "context": {
                "agent_id": "local-agent",
                "task_id": "task-1",
                "agent_allowed_tools": ["run_script"],
            },
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["action"] == "block"
    assert body["blocked"] is True


class TestABadPolicyFileRefusesToStart:
    """A server that boots fail-open on a typo is worse than one that refuses.

    ``python -m kyvvu_engine._cli --policy-file /missing.yaml`` used to start
    Uvicorn and serve ``/health`` 200 with zero policies. The construction
    check in ``KyvvuRunner`` closes it for every caller at once, including the
    engine's own CLI, which does no boundary validation of its own.
    """

    def test_a_missing_manifest_exits_rather_than_serving(self, tmp_path: Path) -> None:
        with pytest.raises(SystemExit) as exc_info:
            create_app(
                policy_file=str(tmp_path / "missing.yaml"),
                api_url="",
                api_key="",
                agent_key="",
                log_location="none",
                sweep_enabled=False,
            )
        assert exc_info.value.code == 1

    def test_an_invalid_manifest_exits_rather_than_serving(self, tmp_path: Path) -> None:
        path = tmp_path / "bad.yaml"
        path.write_text(
            "name: Bad\npolicies:\n  - name: A\n    rule_type: r\n"
            "    severity: extreme\n    enforcement_point: step_execution\n",
            encoding="utf-8",
        )
        with pytest.raises(SystemExit) as exc_info:
            create_app(
                policy_file=str(path),
                api_url="",
                api_key="",
                agent_key="",
                log_location="none",
                sweep_enabled=False,
            )
        assert exc_info.value.code == 1

    def test_an_env_supplied_manifest_is_validated_too(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``KV_POLICY_FILE`` is a first-class setting, not a second-class one."""
        monkeypatch.setenv("KV_POLICY_FILE", str(tmp_path / "missing.yaml"))
        with pytest.raises(SystemExit) as exc_info:
            create_app(log_location="none", sweep_enabled=False)
        assert exc_info.value.code == 1
