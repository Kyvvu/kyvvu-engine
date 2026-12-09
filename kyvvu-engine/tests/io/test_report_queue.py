"""Outbound reports never block the caller.

Incident POSTs and trace flushes go through one bounded FIFO queue and one
worker thread. These tests use an ephemeral local server on port 0 (never a
fixed port) that accepts connections and never answers, which is the failure
the old inline path turned into ``http_timeout_seconds`` of added latency.
"""
from __future__ import annotations

import http.server
import logging
import os
import socket
import subprocess
import sys
import textwrap
import threading
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any

import pytest

from kyvvu_engine.io.exceptions import KyvvuBlockedError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import ActionKind, Behavior, EvalContext
from tests._lifecycle import start_task

# Generous against CI noise, tiny against the 1 s HTTP timeout used below.
BOUND = 0.5


class _Stalled:
    """A listening socket that accepts and never answers."""

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port: int = self.sock.getsockname()[1]
        self._held: list[socket.socket] = []
        self._stop = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self._held.append(conn)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self._stop = True
        self.sock.close()
        for c in self._held:
            c.close()


@pytest.fixture
def stalled() -> Iterator[_Stalled]:
    server = _Stalled()
    yield server
    server.close()


def _step(task_id: str = "t1", name: str = "s") -> Behavior:
    return Behavior(
        agent_id="a1",
        task_id=task_id,
        action_id=f"{task_id}:{name}",
        # A live preflight: KyvvuRunner.evaluate() bounds clock skew.
        timestamp=datetime.now(timezone.utc),
        kind=ActionKind.step_model,
        verb=None,
        step_name=name,
        properties={},
        input={"p": 1},
        output={"t": 2},
    )


def _runner(**overrides: Any) -> KyvvuRunner:
    defaults: dict[str, Any] = dict(
        policies=[],
        log_location="none",
        sweep_enabled=False,
        http_timeout_seconds=1,
        api_key="KvKey-test",
    )
    defaults.update(overrides)
    return KyvvuRunner(settings=KyvvuSettings(**defaults))


class _Recorder:
    """A non-inline sink that records what the worker delivers, in order."""

    def __init__(self, gate: threading.Event | None = None) -> None:
        self.tasks: list[tuple[str, list[str]]] = []
        self.incidents: list[dict[str, Any]] = []
        self.started = threading.Event()
        self._gate = gate

    def export_task(self, agent_id: str, task_id: str, steps: list[dict[str, Any]]) -> bool:
        self.started.set()
        if self._gate is not None:
            self._gate.wait(10)
        self.tasks.append((task_id, [s["step_name"] for s in steps]))
        return True

    def export_incident(self, payload: dict[str, Any]) -> None:
        self.started.set()
        if self._gate is not None:
            self._gate.wait(10)
        self.incidents.append(payload)

    def shutdown(self) -> None:
        pass


def test_blocked_evaluate_does_not_wait_on_a_stalled_incident_endpoint(
    stalled: _Stalled,
) -> None:
    blocking = {
        "name": "only_allowed",
        "enforcement_point": "step_execution",
        "rule_type": "field_in_list",
        "params": {"field": "step_name", "values": ["allowed_only"]},
        "severity": "critical",
        "enabled": True,
    }
    runner = _runner(policies=[blocking], log_location=stalled.url)
    ctx = EvalContext(agent_id="a1", task_id="t1")
    runner._ensure_policies()  # the first load is synchronous by design
    start_task(runner, "t1", agent_id="a1")
    intended = _step().model_copy(update={"output": None})
    start = time.monotonic()
    with pytest.raises(KyvvuBlockedError):
        runner.evaluate(intended, ctx)
    assert time.monotonic() - start < BOUND
    # The incident is queued, not lost: it is still being sent.
    assert runner.report_status().queued == 1
    assert runner.flush(timeout=10)
    assert runner.report_status().queued == 0
    runner.stop()


def test_end_task_returns_while_the_trace_endpoint_stalls(stalled: _Stalled) -> None:
    runner = _runner(log_location=stalled.url)
    start_task(runner, "t1", agent_id="a1")
    runner.record(_step())
    start = time.monotonic()
    runner.end_task("t1")
    assert time.monotonic() - start < BOUND
    assert runner.report_status().queued == 1
    assert runner.flush(timeout=0.05) is False  # still in flight
    assert runner.flush(timeout=10) is True  # HTTP timeout is 1 s
    assert runner.report_status().queued == 0
    runner.stop()


def test_overflow_drops_counts_and_warns(caplog: pytest.LogCaptureFixture) -> None:
    gate = threading.Event()
    rec = _Recorder(gate)
    runner = _runner(report_queue_size=2)
    runner._incident_exporter = rec  # type: ignore[assignment]
    caplog.set_level(logging.WARNING, logger="kyvvu_engine.io.dispatch")

    runner.report_incident({"n": 0})
    assert rec.started.wait(5)  # the worker holds item 0; the queue is empty
    for n in range(1, 10):
        runner.report_incident({"n": n})

    status = runner.report_status()
    assert status.capacity == 2
    assert status.dropped == 7  # 9 offered, 2 fit
    warnings_ = [
        r for r in caplog.records
        if r.levelno == logging.WARNING and r.name == "kyvvu_engine.io.dispatch"
    ]
    assert warnings_ and "dropped" in warnings_[0].getMessage()
    assert "1 dropped in total" in warnings_[0].getMessage()

    gate.set()
    assert runner.flush(timeout=5)
    assert [p["n"] for p in rec.incidents] == [0, 1, 2]
    assert runner.report_status().dropped == 7
    runner.stop()


def test_reports_keep_enqueue_order_per_task() -> None:
    rec = _Recorder()
    runner = _runner()
    runner._exporters = [rec]  # type: ignore[list-item]
    # A task_id is never reused, so each round is a new task.
    for i in range(20):
        tid = f"t{i % 3}-{i}"
        start_task(runner, tid, agent_id="a1")
        runner.record(_step(task_id=tid, name=f"{tid}-step"))
        runner.end_task(tid)
    assert runner.flush(timeout=5)
    assert [t for t, _ in rec.tasks] == [f"t{i % 3}-{i}" for i in range(20)]
    for tid, names in rec.tasks:
        assert names == ["task.start", f"{tid}-step"]
    runner.stop()


def test_inline_sinks_stay_synchronous(capsys: pytest.CaptureFixture[str]) -> None:
    runner = _runner(log_location="stdout")
    start_task(runner, "t1", agent_id="a1")
    runner.record(_step())
    runner.end_task("t1")
    assert '"task_id": "t1"' in capsys.readouterr().out
    assert runner.report_status().queued == 0
    assert runner._dispatcher._thread is None  # no worker was ever started


def test_stop_joins_the_worker_without_a_leak() -> None:
    rec = _Recorder()
    runner = _runner()
    runner._exporters = [rec]  # type: ignore[list-item]
    start_task(runner, "t1", agent_id="a1")
    runner.record(_step())
    runner.end_task("t1")
    worker = runner._dispatcher._thread
    assert worker is not None and worker.is_alive()
    runner.stop()
    assert rec.tasks == [("t1", ["task.start", "s"])]  # delivered before shutdown
    assert not worker.is_alive()
    assert runner._dispatcher._thread is None


_CHILD = textwrap.dedent(
    """
    import sys
    from datetime import datetime, timezone
    from kyvvu_engine.io.runner import KyvvuRunner
    from kyvvu_engine.io.settings import KyvvuSettings
    from kyvvu_engine.schemas import Behavior, ActionKind, Verb

    r = KyvvuRunner(settings=KyvvuSettings(
        policies=[], log_location=sys.argv[1], sweep_enabled=False,
        http_timeout_seconds=1, api_key="KvKey-test",
    ))
    r.record(Behavior(agent_id="a", task_id="exit-task",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=ActionKind.task_start, step_name="task.start"))
    r.record(Behavior(agent_id="a", task_id="exit-task",
        action_id="exit-step",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=ActionKind.step_model, verb=None, step_name="s",
        properties={}, input={"p": 1}, output={"t": 2}))
    r.end_task("exit-task")
    # No flush() and no stop(): the atexit hook has to deliver it.
    """
)


def test_atexit_flush_delivers_queued_entries_within_the_deadline() -> None:
    received: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            time.sleep(0.3)  # slower than the child's whole lifetime otherwise
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append(body.decode())
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args: Any) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        start = time.monotonic()
        subprocess.run([sys.executable, "-c", _CHILD, url], check=True, timeout=30)  # noqa: S603 - test invokes a fixed local command with no shell
        elapsed = time.monotonic() - start
    finally:
        server.shutdown()
    assert len(received) == 1 and "exit-task" in received[0]
    assert elapsed < 10


# A queued incident, then the runner is dropped before exit -- as a kyvvu-claude
# hook process drops every runner it builds. exit-hook cleanup: the exit hook held the runner
# by weak reference, found None at exit and delivered nothing. (A queued trace
# hid the bug: its job keeps the runner alive until it runs.)
_INCIDENT_CHILD = textwrap.dedent(
    """
    import gc
    import sys
    from kyvvu_engine.io.runner import KyvvuRunner
    from kyvvu_engine.io.settings import KyvvuSettings

    r = KyvvuRunner(settings=KyvvuSettings(
        policies=[], log_location="none", incident_location=sys.argv[1],
        sweep_enabled=False, http_timeout_seconds=1, api_key="KvKey-test",
    ))
    r.report_incident({
        "agent_id": "a", "enforcement_point": "step_execution",
        "action": "block", "risk_score": 1.0, "violations": [],
        "timestamp": "2026-01-01T00:00:00Z",
    })
    if sys.argv[2] == "drop":
        del r
        gc.collect()
    """
)


@pytest.mark.parametrize("runner_ref", ["keep", "drop"])
def test_atexit_flush_delivers_a_queued_incident_after_the_runner_is_dropped(
    runner_ref: str,
) -> None:
    received: list[bytes] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            received.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args: Any) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        subprocess.run(  # noqa: S603 - test invokes a fixed local command with no shell
            [sys.executable, "-c", _INCIDENT_CHILD, url, runner_ref], check=True, timeout=30
        )
    finally:
        server.shutdown()
    assert len(received) == 1


def test_atexit_flush_is_bounded_when_the_endpoint_stalls(stalled: _Stalled) -> None:
    start = time.monotonic()
    subprocess.run(  # noqa: S603 - test invokes a fixed local command with no shell
        [sys.executable, "-c", _CHILD, stalled.url],
        check=True,
        timeout=30,
        env={**os.environ, "KV_REPORT_EXIT_FLUSH_SECONDS": "0.5"},
    )
    # 0.5 s deadline (HTTP timeout is 1 s): the process is not held for long.
    assert time.monotonic() - start < 5
