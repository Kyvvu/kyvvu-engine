"""``kyvvu-serve --idle-exit`` ends a forgotten session server, cleanly.

One ``kyvvu-serve`` runs per Claude session. When the session dies without
SessionEnd (crash, killed terminal, ephemeral desktop conversation), nothing
stops the sidecar: ``--idle-exit SECONDS`` is the safeguard. A monitor
records the time of the last request, and once no request has arrived for
SECONDS -- and none is in flight -- it sets uvicorn's ``should_exit``. The
shutdown flushes and stops the runner, removes the socket and exits 0, so a
forgotten server neither leaks nor loses what it recorded.

These tests start the real command as a subprocess on a real Unix socket,
the way the SessionStart hook does:

- one class asserts a server left alone after a single ``/health`` call
  exits 0 within a few seconds and removes its socket, while a default
  server (``--idle-exit`` unset, i.e. 0 = off) never exits on its own;
- the other points the server at a slow stub platform, ends a task so a
  trace batch is queued behind that platform's answer, sends SIGTERM while
  the delivery is still pending, and asserts the batch arrived before the
  process exited -- the flushing graceful shutdown, driven by what the
  receiving side actually saw.
"""

from __future__ import annotations

import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from .policy_fixture import POLICY_FILE

# A literal fixture, not a credential: this exact string must open the
# private socket in the tests below.
_TOKEN = "test-install-token"  # noqa: S105 - a test fixture, not a real credential

_AGENT = {"agent_id": "idle-agent", "task_id": "idle-task"}
# A second task whose only job is to occupy the report worker.
_FILLER = {"agent_id": "idle-agent", "task_id": "idle-filler"}


def _post(socket_path: Path, path: str, body: dict[str, Any]) -> dict[str, Any]:
    """One asserted POST against the served lifecycle; the JSON body back."""
    response = _request(socket_path, "POST", path, body)
    response_body = response.read()
    assert response.status == 200, response_body
    parsed: dict[str, Any] = json.loads(response_body)
    return parsed


def _complete_one_step(socket_path: Path, owner: dict[str, str]) -> None:
    """Drive one governed step of *owner*'s task through the served lifecycle.

    The requests a hook makes for a single completed tool call under the
    baseline policies, each asserted so a protocol change fails here, in the
    open, instead of surfacing as a mysteriously empty export later: open
    the task, pass the gate the baseline requires before code execution,
    then evaluate and record the step itself. A blocked evaluate would
    record the intent itself and refuse the record with 422, so the gate is
    not ceremony: without it this helper cannot complete a step at all.
    """
    context = {**owner, "agent_allowed_tools": ["Bash"]}
    step = {**owner, "kind": "step.exec", "step_name": "Bash", "input": {"command": "ls"}}
    _post(
        socket_path,
        "/record",
        {"step": {**owner, "kind": "task.start", "step_name": "task.start"}},
    )
    gate_eval = _post(
        socket_path,
        "/evaluate",
        {"intended": {**owner, "kind": "step.gate", "step_name": "review"}, "context": context},
    )
    _post(
        socket_path,
        "/record",
        {
            "step": {
                **owner,
                "kind": "step.gate",
                "step_name": "review",
                "action_id": gate_eval["action_id"],
                "output": {"decision": "pass", "status": "success"},
            }
        },
    )
    evaluated = _post(socket_path, "/evaluate", {"intended": step, "context": context})
    assert not evaluated["blocked"], f"the gated step was blocked: {evaluated}"
    _post(
        socket_path,
        "/record",
        {
            "step": {
                **step,
                "action_id": evaluated["action_id"],
                "output": {"status": "success"},
            }
        },
    )

# The wall-clock budgets the criteria name, each with a little headroom so
# the failure mode is "the behavior is missing", not a loaded host: the
# idle server must exit on its own within 5 s of its last request, and a
# graceful shutdown must finish within 10 s of SIGTERM. While the behavior
# is missing each process simply blocks, and the timeout is what fails the
# test -- the test never hangs on the server it started.
_IDLE_EXIT_SECONDS = "1"
_IDLE_DEADLINE_SECONDS = 5.0
_SHUTDOWN_DEADLINE_SECONDS = 10.0
_CONNECT_TIMEOUT_SECONDS = 2.5


@pytest.fixture(autouse=True)
def _no_ambient_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    """No environment may stand in for the flags, or leak into the child."""
    for name in (
        "KV_API_URL",
        "KV_API_KEY",
        "KV_AGENT_KEY",
        "KV_POLICY_FILE",
        "KV_LOG_LOCATION",
        "KV_LOG_FORMAT",
        "KV_INCIDENT_LOCATION",
        "KV_HTTP_TIMEOUT_SECONDS",
        "KV_REPORT_EXIT_FLUSH_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def token_file(tmp_path: Path) -> Path:
    """A per-install token file with the only permissions serve accepts."""
    path = tmp_path / "token"
    path.write_text(_TOKEN + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


@pytest.fixture
def socket_path(tmp_path: Path) -> Path:
    return tmp_path / "private" / "kyvvu.sock"


def _start_serve(socket_path: Path, token_file: Path, extra: list[str]) -> subprocess.Popen[bytes]:
    """Start ``kyvvu-serve --policy-file policies.yaml --uds S --token-file F`` as a subprocess.

    The child's standard streams go to a log file next to the socket instead
    of a pipe: nothing in these tests drains a pipe, and a chatty child must
    never block on one. On any assertion failure the log is printed.
    """
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    log = open(  # noqa: SIM115 - closed by _wait_for_exit/_kill on every path
        socket_path.parent / "serve.log", "ab", buffering=0
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith(("KV_", "KYVVU_"))}
    proc = subprocess.Popen(  # noqa: S603 - fixed interpreter and arguments; no shell
        [
            sys.executable,
            "-m",
            "kyvvu_engine.serve",

            "--policy-file", POLICY_FILE,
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
    proc._kyvvu_log = log  # type: ignore[attr-defined]  # closed by the helpers below
    return proc


def _describe_failure(proc: subprocess.Popen[bytes]) -> str:
    """What the server said, for the assertion message that needs it."""
    log = getattr(proc, "_kyvvu_log", None)
    if log is not None and not log.closed:
        log.close()
    try:
        output = Path(log.name).read_text(encoding="utf-8", errors="replace") if log else ""
    except OSError:
        output = ""
    return f"the server did not behave as expected; its output was:\n{output}"


def _kill(proc: subprocess.Popen[bytes]) -> None:
    """Leave no server behind from a failed test."""
    if proc.poll() is None:
        proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:  # pragma: no cover - kill cannot block
            pass
    log = getattr(proc, "_kyvvu_log", None)
    if log is not None and not log.closed:
        log.close()


def _wait_for_exit(proc: subprocess.Popen[bytes], timeout: float) -> int:
    """Wait up to *timeout* for the process to exit; fail, don't hang, if not.

    This is the time-limit stop the task asks for: while ``kyvvu-serve``
    still blocks forever, the test fails at the deadline -- killed server and
    all -- instead of running on.
    """
    try:
        return proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill(proc)
        pytest.fail(
            f"kyvvu-serve was still running {timeout:.0f} s after it should have "
            f"exited on its own; {_describe_failure(proc)}"
        )


def _request(
    socket_path: Path,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    timeout: float = _CONNECT_TIMEOUT_SECONDS,
) -> http.client.HTTPResponse:
    """One authenticated request over the private Unix socket.

    The raw ``http.client`` call rather than a higher-level client: nothing
    here may retry, swallow a refusal, or skip the token.
    """
    connection = http.client.HTTPConnection("localhost", timeout=timeout)
    connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        connection.sock.connect(str(socket_path))
        payload = json.dumps(body) if body is not None else None
        headers = {"Authorization": f"Bearer {_TOKEN}"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body=payload, headers=headers)
        return connection.getresponse()
    except Exception:
        connection.close()
        raise


def _await_socket(socket_path: Path, proc: subprocess.Popen[bytes]) -> None:
    """Return once the server answers on its socket; fail if it died first."""
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            pytest.fail(
                f"kyvvu-serve exited ({proc.returncode}) before it served; "
                f"{_describe_failure(proc)}"
            )
        try:
            response = _request(socket_path, "GET", "/health", timeout=1.0)
            response.read()
            return
        except OSError:
            time.sleep(0.1)
    _kill(proc)
    pytest.fail(
        f"kyvvu-serve never answered on {socket_path}; {_describe_failure(proc)}"
    )


class TestIdleExit:
    """No request for ``--idle-exit`` seconds and the server exits 0, cleanly."""

    def test_an_idle_server_exits_zero_and_removes_its_socket(
        self, socket_path: Path, token_file: Path
    ) -> None:
        """The criterion, end to end: one authenticated /health, then silence.

        The process must exit with code 0 within 5 s (threshold 1 s plus
        headroom) and the socket file must be gone: a leaked socket inode is
        how a crashed predecessor's path used to refuse the next bind.
        """
        proc = _start_serve(socket_path, token_file, ["--idle-exit", _IDLE_EXIT_SECONDS])
        try:
            _await_socket(socket_path, proc)
            assert socket_path.exists(), "the server never created its socket"

            response = _request(socket_path, "GET", "/health")
            body = response.read()
            assert response.status == 200, (
                f"an authenticated /health answered {response.status}: {body!r}"
            )

            exit_code = _wait_for_exit(proc, _IDLE_DEADLINE_SECONDS)
            assert exit_code == 0, (
                f"the idle exit must be a clean exit 0, got {exit_code}; "
                f"{_describe_failure(proc)}"
            )
            assert not socket_path.exists(), (
                f"the socket {socket_path} survived the server's exit"
            )
        finally:
            _kill(proc)

    def test_the_default_never_exits_for_idleness(
        self, socket_path: Path, token_file: Path
    ) -> None:
        """``--idle-exit`` defaults to 0 = off: only the opt-in exits.

        This is the control that gives the first test its meaning: an option
        that exited regardless of its value, or a server that simply died on
        its own, would satisfy that test while breaking every long session.
        """
        proc = _start_serve(socket_path, token_file, [])
        try:
            _await_socket(socket_path, proc)
            # Well past the 1 s threshold the opt-in test uses, so a default
            # that merely set a longer threshold would still fail here.
            deadline = time.monotonic() + 3.0
            while proc.poll() is None and time.monotonic() < deadline:
                time.sleep(0.1)
            assert proc.poll() is None, (
                "kyvvu-serve exited within 3 s with --idle-exit unset; the "
                f"default must be off. {_describe_failure(proc)}"
            )
            # And it still serves: 'up' means up, not hung.
            response = _request(socket_path, "GET", "/health")
            response.read()
            assert response.status == 200
        finally:
            _kill(proc)


class _LatchingPlatform:
    """A stub platform that holds the first batches back, then lets go.

    Each POST answers 201 ``{"steps_logged": n}`` -- the shape the generic
    JSON report path needs -- but the first ``hold`` requests first wait on
    a latch the test controls, so the trace batch sits *in flight on the
    runner's report worker* when the test sends SIGTERM. A shutdown that
    flushes before exiting opens the latch and lets the request finish; one
    that drops the queue never does -- and today's exits on the signal
    before any flush runs at all.

    The latch releases itself after a few seconds, so a wedged run fails
    fast instead of hanging the suite.
    """

    # The generic ``json`` format POSTs to the log location unchanged.
    path = "/"

    def __init__(self, hold: int) -> None:
        #: Batches fully delivered (the latch released and the 201 answered).
        self.received: list[dict[str, Any]] = []
        #: Batches the worker has POSTed so far, delivered or still held.
        self.requests: list[dict[str, Any]] = []
        #: Every request line that reached the stub, for diagnostics.
        self.hits: list[str] = []
        self._hold = hold
        self._lock = threading.Lock()
        self._release = threading.Event()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def handle_one_request(self) -> None:
                # A kill mid-test closes the socket under the handler; the
                # test's own assertions carry the failure, not this noise.
                try:
                    super().handle_one_request()
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_POST(self) -> None:  # noqa: N802 - http.server's naming
                with outer._lock:
                    outer.hits.append(f"POST {self.path}")
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                if self.path == outer.path:
                    with outer._lock:
                        outer.requests.append(body)
                        held = outer._hold > 0
                        if held:
                            outer._hold -= 1
                    if held:
                        outer._release.wait(timeout=15.0)
                    with outer._lock:
                        outer.received.append(body)
                    payload = json.dumps(
                        {"steps_logged": len(body.get("steps", []))}
                    ).encode()
                    self.send_response(201)
                else:
                    payload = b"{}"
                    self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_args: Any) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _LatchingPlatform:
        # The latch must never outlive the test: a wedged run still ends.
        threading.Timer(10.0, self._release.set).start()
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._release.set()  # never leave a handler thread parked
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def release(self) -> None:
        self._release.set()


class TestSigtermFlushesBeforeExit:
    """SIGTERM stops the runner: queued work is delivered before the exit."""

    def test_a_step_is_exported_before_the_server_exits(
        self, socket_path: Path, token_file: Path, tmp_path: Path
    ) -> None:
        """Record one step, SIGTERM while its batch is still in flight.

        ``/end_task`` hands the task's steps to the report worker, which
        POSTs them to the platform. The stub platform holds the POST back,
        so when SIGTERM arrives the batch is undelivered -- and, unlike an
        atexit flush, uvicorn owns the SIGTERM handler today and the
        interpreter exits without ever flushing the report queue. The
        graceful shutdown must deliver the batch -- the platform receiving
        it is the assertion -- and only then exit 0. Every recorded step
        exported before exit is what 'flushing graceful shutdown' means.
        """
        with _LatchingPlatform(hold=1) as platform:
            env = {
                "KV_LOG_LOCATION": platform.url,
                "KV_LOG_FORMAT": "json",
                # The in-flight POST may outlive uvicorn's shutdown; give the
                # runner's exit flush enough deadline to finish it.
                "KV_HTTP_TIMEOUT_SECONDS": "10",
                "KV_REPORT_EXIT_FLUSH_SECONDS": "8",
            }
            log = open(tmp_path / "serve.log", "ab", buffering=0)  # noqa: SIM115
            try:
                child_env = {
                    k: v for k, v in os.environ.items() if not k.startswith(("KV_", "KYVVU_"))
                }
                child_env.update(env)
                proc = subprocess.Popen(  # noqa: S603 - fixed interpreter and arguments
                    [
                        sys.executable,
                        "-m",
                        "kyvvu_engine.serve",

                        "--policy-file", POLICY_FILE,
                        "--uds",
                        str(socket_path),
                        "--token-file",
                        str(token_file),
                    ],
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    env=child_env,
                )
                proc._kyvvu_log = log  # type: ignore[attr-defined]
                try:
                    _await_socket(socket_path, proc)

                    # Fill the report queue first: a filler task whose batch
                    # the runner's single report worker POSTs and the stub
                    # holds back. Only then end the observed task: its batch
                    # lands in the queue behind the held one, so when SIGTERM
                    # arrives the worker is demonstrably mid-delivery and the
                    # observed batch is still undelivered. The order matters
                    # -- ending the observed task first would race the worker
                    # (it might POST before the signal lands, and the test
                    # would pass against a shutdown that flushes nothing).
                    _complete_one_step(socket_path, _FILLER)
                    _post(socket_path, "/end_task", dict(_FILLER))
                    arrived = time.monotonic() + 3.0
                    while not platform.requests and time.monotonic() < arrived:
                        if proc.poll() is not None:
                            break
                        time.sleep(0.02)
                    assert platform.requests, (
                        "the runner never POSTed the filler task's batch to "
                        f"the platform (the stub saw {platform.hits}); "
                        f"{_describe_failure(proc)}"
                    )
                    _complete_one_step(socket_path, _AGENT)
                    _post(socket_path, "/end_task", dict(_AGENT))
                    # The observed task's batch must be queued behind the
                    # held request when the signal lands, or the delivery
                    # assert below could pass against a shutdown that flushed
                    # nothing -- with the latch's self-release, the worker
                    # might otherwise have delivered it on its own already.
                    assert len(platform.requests) == 1 and not platform.received, (
                        "the observed task's batch reached the platform before "
                        "SIGTERM; the flush is untested "
                        f"(requests={len(platform.requests)}, "
                        f"received={len(platform.received)}); "
                        f"{_describe_failure(proc)}"
                    )

                    proc.send_signal(signal.SIGTERM)

                    deadline = time.monotonic() + _SHUTDOWN_DEADLINE_SECONDS
                    while time.monotonic() < deadline:
                        if proc.poll() is not None:
                            break  # it exited; what the platform saw is final
                        if len(platform.received) >= 2:
                            break  # both batches delivered before the exit
                        time.sleep(0.05)

                    observed = [
                        batch for batch in platform.received
                        if batch.get("task_id") == _AGENT["task_id"]
                    ]
                    assert observed, (
                        "SIGTERM dropped the recorded step: the platform never "
                        "received the task's batch before the server exited "
                        f"(the stub saw {platform.hits}, exit code "
                        f"{proc.poll()}); {_describe_failure(proc)}"
                    )
                    kinds = [
                        step.get("kind")
                        for step in observed[0].get("steps", [])
                    ]
                    assert "step.exec" in kinds, (
                        f"the exported batch reached the platform without the "
                        f"recorded step.exec: {kinds}"
                    )

                    exit_code = _wait_for_exit(proc, _SHUTDOWN_DEADLINE_SECONDS)
                    assert exit_code == 0, (
                        f"a flushing SIGTERM shutdown must exit 0, got "
                        f"{exit_code}; {_describe_failure(proc)}"
                    )
                    assert not socket_path.exists(), (
                        f"the socket {socket_path} survived the server's exit"
                    )
                finally:
                    platform.release()  # let a stuck handler finish, whatever happened
                    _kill(proc)
            finally:
                if not log.closed:
                    log.close()
