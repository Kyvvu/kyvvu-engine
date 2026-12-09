# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The warn-path UserWarning names the caller's line, not ours.

``warnings.warn(..., stacklevel=2)`` named whoever called ``KyvvuRunner.evaluate``,
which is always decorator integration code, so the partner saw ``_base.py:338`` and the line
``self.kv.runner.evaluate(...)``. Also pins the wording of the failed-fetch
log, which claimed "Using cached policies" on a cold start with no cache.
"""
from __future__ import annotations

import logging
import threading
import warnings
from typing import Any

import pytest

from kyvvu_engine import compat, register_client
from kyvvu_engine.io.runner import KyvvuRunner, _caller_stacklevel, _is_internal_module
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import ActionKind, Behavior, EvalContext
from tests._lifecycle import start_task


@pytest.fixture(autouse=True)
def registered_adapter():
    compat._reset_client()
    register_client("example-adapter", "1.0", warning_modules=(
        "example_adapter", "example_framework", "langchain_core", "langgraph", "kyvvu_langchain", "kyvvu_crewai", "crewai",
    ))
    yield
    compat._reset_client()

_WARN_MANIFEST = """\
name: Warn
version: "1.0.0"
policies:
  - name: Exec warns
    rule_type: step_requires_gate
    params: {target_kinds: ["step.exec"]}
    severity: high
    enforcement_point: step_execution
"""


def _runner(tmp_path: Any) -> KyvvuRunner:
    manifest = tmp_path / "m.yml"
    manifest.write_text(_WARN_MANIFEST)
    runner = KyvvuRunner(
        KyvvuSettings(
            policy_file=str(manifest),
            api_url="",
            api_key="",
            agent_key="a",
            log_location="none",
            explicit_fields=frozenset({"policy_file", "api_url", "api_key", "agent_key", "log_location"}),
        )
    )
    # Open the task before any test captures warnings, so the evaluate under
    # test is the only call that can warn.
    start_task(runner, "t", agent_id="a")
    return runner


def _exec() -> Behavior:
    return Behavior(agent_id="a", task_id="t", kind=ActionKind.step_exec, step_name="run")


def test_a_direct_call_names_the_calling_line(tmp_path: Any) -> None:
    runner = _runner(tmp_path)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        runner.evaluate(_exec(), EvalContext(agent_id="a", task_id="t"))
    [w] = [w for w in caught if "Policy warning" in str(w.message)]
    assert w.filename == __file__


def test_a_call_through_an_sdk_shaped_frame_skips_it(tmp_path: Any) -> None:
    """A frame from a ``kyvvu*`` module between the caller and the runner is skipped."""
    runner = _runner(tmp_path)
    namespace: dict[str, Any] = {"__name__": "kyvvu.integrations.fake"}
    exec(  # noqa: S102 - builds a frame whose module name is an decorator integration module
        "def emit(runner, behavior, ctx):\n    return runner.evaluate(behavior, ctx)\n",
        namespace,
    )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        namespace["emit"](runner, _exec(), EvalContext(agent_id="a", task_id="t"))
    [w] = [w for w in caught if "Policy warning" in str(w.message)]
    assert w.filename == __file__, w.filename


def test_a_framework_frame_is_skipped_too(tmp_path: Any) -> None:
    runner = _runner(tmp_path)
    inner: dict[str, Any] = {"__name__": "kyvvu.integrations._base"}
    outer: dict[str, Any] = {"__name__": "example_framework.callbacks.manager"}
    exec("def emit(f):\n    return f()\n", outer)  # noqa: S102 - creates a controlled test frame
    exec("def emit(runner, b, c):\n    return runner.evaluate(b, c)\n", inner)  # noqa: S102 - creates a controlled test frame
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        outer["emit"](lambda: inner["emit"](runner, _exec(), EvalContext(agent_id="a", task_id="t")))
    [w] = [w for w in caught if "Policy warning" in str(w.message)]
    assert w.filename == __file__, w.filename


def test_stacklevel_with_no_user_frame_stops_at_the_outermost() -> None:
    assert _caller_stacklevel() >= 1


@pytest.mark.parametrize(
    ("name", "internal"),
    [
        ("kyvvu", True),
        ("kyvvu.integrations._base", True),
        ("kyvvu_engine.io.runner", True),
        ("langgraph.pregel", True),
        ("kyvvu_langchain.langchain", True),
        ("kyvvu_crewai.crewai", True),
        ("crewai.events.event_bus", True),
        ("__main__", False),
        ("kyvvu_demos.agent", False),
        ("my_agent", False),
    ],
)
def test_is_internal_module(name: str, internal: bool) -> None:
    assert _is_internal_module(name) is internal


def test_failed_fetch_on_a_cold_start_does_not_claim_a_cache(
    caplog: pytest.LogCaptureFixture,
) -> None:
    runner = KyvvuRunner(
        KyvvuSettings(
            api_url="http://127.0.0.1:9",
            api_key="KvKey-x",
            agent_key="a",
            log_location="none",
            http_timeout_seconds=1,
            explicit_fields=frozenset({"api_url", "api_key", "agent_key", "log_location"}),
        )
    )
    with caplog.at_level(logging.WARNING, logger="kyvvu_engine.io.runner"):
        runner.fetch_policies()
    text = " ".join(r.getMessage() for r in caplog.records)
    assert "Policy fetch failed" in text
    assert "Using cached policies" not in text
    assert "No policies are loaded yet" in text


class _AnswerWith:
    """A local stub platform that answers every request with one HTTP status."""

    def __init__(self, status: int) -> None:
        import http.server

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - http.server API
                body = b'{"detail": "refused"}'
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.mark.parametrize(
    ("status", "says"),
    [
        (401, "HTTP 401: {url} rejected the API key"),
        (403, "HTTP 403: {url} does not permit this API key"),
        (404, "HTTP 404: {url} knows no agent"),
        (503, "HTTP 503: {url} answered with a server error"),
    ],
)
def test_an_http_refusal_is_not_called_a_network_failure(
    caplog: pytest.LogCaptureFixture, status: int, says: str
) -> None:
    """The platform answered, so the label is its status, not "network".

    The state is unchanged: a refused fetch on a cold start leaves nothing in
    effect, exactly as an unreachable platform does, so it fails closed alike.
    """
    from kyvvu_engine.schemas import PolicyLoadState

    stub = _AnswerWith(status)
    try:
        runner = KyvvuRunner(
            KyvvuSettings(
                api_url=stub.url,
                api_key="KvKey-x",
                agent_key="a",
                log_location="none",
                http_timeout_seconds=2,
                explicit_fields=frozenset({"api_url", "api_key", "agent_key", "log_location"}),
            )
        )
        with caplog.at_level(logging.WARNING, logger="kyvvu_engine.io.runner"):
            runner.fetch_policies()
    finally:
        stub.close()
    # fetch_policies() runs on this thread. Another test's background refresh
    # thread can log into the same capture on a shared worker -- in CI one
    # logged "Policy fetch failed (network)" for its own closed stub -- so
    # read only this thread's records.
    me = threading.get_ident()
    text = " ".join(r.getMessage() for r in caplog.records if r.thread == me)
    assert "Policy fetch failed (network)" not in text
    assert says.format(url=stub.url) in text
    assert runner.policy_count() == 0
    assert runner.policy_status().load_state is PolicyLoadState.unavailable


def test_registration_skips_arbitrary_adapter_and_framework_modules() -> None:
    assert _is_internal_module("example_adapter.callbacks")
    assert _is_internal_module("example_framework.callbacks")
    assert not _is_internal_module("example_framework_app")
    compat._reset_client()
    assert not _is_internal_module("example_framework.callbacks")
