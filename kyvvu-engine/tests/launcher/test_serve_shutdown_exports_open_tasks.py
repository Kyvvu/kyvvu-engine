"""Stopping ``kyvvu-serve`` exports the steps of tasks that are still open.

A per-session ``kyvvu-serve`` is stopped by SIGTERM (SessionEnd) or by its own
``--idle-exit`` when the session died without one. Either way the session may
have recorded steps in a task that never reached ``/end_task`` -- the crash
case is exactly that. Those steps are the audit trail: the shutdown must hand
them to the platform before the process exits, not only the batches of tasks
that already ended.

Each test starts the real command as a subprocess on a token-authenticated
Unix socket, fetching its policies from a mock platform that also accepts
``POST /api/v1/logs/batch``. It records one governed step in a task it never
ends, confirms nothing has been exported yet, stops the server (SIGTERM, or
silence past ``--idle-exit``) and asserts that the process exits 0 and that
the platform received the recorded step, identified by its ``action_id``.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from tests.launcher.test_serve_idle_exit import (
    _TOKEN,
    _await_socket,
    _describe_failure,
    _kill,
    _post,
    _wait_for_exit,
)

_AGENT_ID = "open-task-agent"
_TASK = {"agent_id": _AGENT_ID, "task_id": "open-task"}

# A policy that judges every step and passes this one: the server is governed
# (it refuses to start with no policies) without blocking the recorded step.
_POLICIES: list[dict[str, Any]] = [
    {
        "id": 1,
        "name": "no-forbidden-step",
        "enforcement_point": "step_execution",
        "rule_type": "not",
        "params": {
            "condition": {
                "rule_type": "field_matches_regex",
                "params": {"field": "step_name", "pattern": "^forbidden$"},
            },
        },
        "severity": "high",
        "enabled": True,
    }
]

# Budgets a little above what the behavior needs, so a missing behavior fails
# at the bound instead of hanging: the idle server exits within 1 s of silence,
# and a shutdown delivers its batch well inside its own HTTP timeout.
_IDLE_EXIT_SECONDS = "1"
_EXIT_DEADLINE_SECONDS = 15.0


class _MockPlatform:
    """A platform answering the policy fetch and storing every trace batch."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._batches: list[dict[str, Any]] = []
        self.hits: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _reply(self, status: int, body: object, headers: dict[str, str]) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:  # noqa: N802 - http.server's naming
                with outer._lock:
                    outer.hits.append(f"GET {self.path}")
                if urlsplit(self.path).path.endswith("/api/v1/policies"):
                    self._reply(200, _POLICIES, {"X-Kyvvu-Agent-Id": _AGENT_ID})
                else:
                    self._reply(404, {"detail": "not found"}, {})

            def do_POST(self) -> None:  # noqa: N802 - http.server's naming
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                with outer._lock:
                    outer.hits.append(f"POST {self.path}")
                if urlsplit(self.path).path.endswith("/api/v1/logs/batch"):
                    body = json.loads(raw)
                    with outer._lock:
                        outer._batches.append(body)
                    steps = body.get("steps", [])
                    self._reply(
                        201,
                        {
                            "task_id": body.get("task_id"),
                            "steps_logged": len(steps),
                            "hash_tail": steps[-1].get("hash") if steps else None,
                        },
                        {},
                    )
                else:
                    self._reply(201, {}, {})

            def log_message(self, *_args: Any) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def exported_action_ids(self) -> list[str]:
        """Every ``action_id`` the platform received in a trace batch."""
        with self._lock:
            return [
                str(step["action_id"])
                for batch in self._batches
                for step in batch.get("steps", [])
                if step.get("action_id")
            ]

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


@pytest.fixture
def platform() -> Iterator[_MockPlatform]:
    mock = _MockPlatform()
    try:
        yield mock
    finally:
        mock.close()


@pytest.fixture
def token_file(tmp_path: Path) -> Path:
    path = tmp_path / "token"
    path.write_text(_TOKEN + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


@pytest.fixture
def socket_path(tmp_path: Path) -> Path:
    return tmp_path / "private" / "kyvvu.sock"


def _start_platform_serve(
    socket_path: Path, token_file: Path, platform: _MockPlatform, extra: list[str]
) -> subprocess.Popen[bytes]:
    """Start ``kyvvu-serve`` fetching from *platform*, on a private socket."""
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    log = open(  # noqa: SIM115 - closed by _describe_failure/_kill
        socket_path.parent / "serve.log", "ab", buffering=0
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith(("KV_", "KYVVU_"))}
    # The API key rides in the environment, as the per-session launcher does.
    env.update(
        {
            "KV_API_KEY": "KvKey-test",  # noqa: S105 - a fixture, not a credential
            "KV_HTTP_TIMEOUT_SECONDS": "5",
            "KV_REPORT_EXIT_FLUSH_SECONDS": "5",
        }
    )
    proc = subprocess.Popen(  # noqa: S603 - fixed interpreter and arguments; no shell
        [
            sys.executable,
            "-m",
            "kyvvu_engine.serve",

            "--api-url",
            platform.url,
            "--agent-key",
            "open-task-agent-key",
            "--uds",
            str(socket_path),
            "--token-file",
            str(token_file),
            *extra,
        ],
        stdout=log,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        env=env,
    )
    proc._kyvvu_log = log  # type: ignore[attr-defined]
    return proc


def _record_step_in_open_task(socket_path: Path) -> str:
    """Open a task and record one governed step in it; return its action_id.

    The task is deliberately never ended: that is the state a session leaves
    behind when it is stopped mid-task.
    """
    _post(
        socket_path,
        "/record",
        {"step": {**_TASK, "kind": "task.start", "step_name": "task.start"}},
    )
    step = {**_TASK, "kind": "step.model", "step_name": "summarise", "input": {"prompt": "hi"}}
    evaluated = _post(socket_path, "/evaluate", {"intended": step, "context": dict(_TASK)})
    assert not evaluated["blocked"], f"the recorded step was blocked: {evaluated}"
    action_id = str(evaluated["action_id"])
    _post(
        socket_path,
        "/record",
        {"step": {**step, "action_id": action_id, "output": {"status": "success"}}},
    )
    return action_id


def _assert_exported_before_exit(
    proc: subprocess.Popen[bytes],
    platform: _MockPlatform,
    socket_path: Path,
    action_id: str,
) -> None:
    exit_code = _wait_for_exit(proc, _EXIT_DEADLINE_SECONDS)
    assert action_id in platform.exported_action_ids(), (
        "the server exited without exporting the step recorded in the still-open "
        f"task (action_id {action_id}); the platform saw {platform.hits}; "
        f"{_describe_failure(proc)}"
    )
    assert exit_code == 0, (
        f"stopping the server must exit 0, got {exit_code}; {_describe_failure(proc)}"
    )
    assert not socket_path.exists(), f"the socket {socket_path} survived the exit"


def _assert_not_yet_exported(
    proc: subprocess.Popen[bytes], platform: _MockPlatform, action_id: str
) -> None:
    """The step must still be unexported, or the shutdown export is untested."""
    assert action_id not in platform.exported_action_ids(), (
        "the step reached the platform before the server was stopped, so this "
        f"test cannot tell whether the shutdown exports it; {_describe_failure(proc)}"
    )


class TestShutdownExportsStepsOfOpenTasks:
    """However the server stops, a step recorded in an open task is delivered."""

    def test_sigterm_exports_the_open_tasks_step_and_exits_zero(
        self, socket_path: Path, token_file: Path, platform: _MockPlatform
    ) -> None:
        proc = _start_platform_serve(socket_path, token_file, platform, [])
        try:
            _await_socket(socket_path, proc)
            action_id = _record_step_in_open_task(socket_path)
            _assert_not_yet_exported(proc, platform, action_id)

            proc.send_signal(signal.SIGTERM)

            _assert_exported_before_exit(proc, platform, socket_path, action_id)
        finally:
            _kill(proc)

    def test_idle_exit_exports_the_open_tasks_step_and_exits_zero(
        self, socket_path: Path, token_file: Path, platform: _MockPlatform
    ) -> None:
        proc = _start_platform_serve(
            socket_path, token_file, platform, ["--idle-exit", _IDLE_EXIT_SECONDS]
        )
        try:
            _await_socket(socket_path, proc)
            action_id = _record_step_in_open_task(socket_path)
            _assert_not_yet_exported(proc, platform, action_id)

            _assert_exported_before_exit(proc, platform, socket_path, action_id)
        finally:
            _kill(proc)
