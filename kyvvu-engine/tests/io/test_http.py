"""Tests for HTTP/payload utilities — Phase E."""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import ActionKind, Behavior, Verb
from tests._lifecycle import start_task


def _settings(**overrides):
    defaults = dict(
        api_url="http://localhost:8000",
        api_key="KvKey-test",
        agent_key="test-agent",
        log_location=None,  # Prevent stdout trace in tests by default
    )
    defaults.update(overrides)
    return KyvvuSettings(**defaults)


def _b(**kwargs):
    defaults = dict(
        agent_id="agent-1", task_id="task-1",
        action_id=uuid4().hex,
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=ActionKind.step_model, verb=None,
        step_name="call_llm", properties={"model": "gpt-4o"},
        input={"prompt": "hello", "context": {"key": "value"}},
        output={"text": "response", "tokens": 42},
    )
    defaults.update(kwargs)
    return Behavior(**defaults)


class TestRedactionInPayload:
    """E.4: log_payloads=metadata_only transforms input/output."""

    def test_metadata_only_shape_preserved(self):
        """Redacted payloads keep kind, verb, step_name, properties, timestamp."""
        runner = KyvvuRunner(settings=_settings(log_location="stdout", log_payloads="metadata_only"))
        runner._engine.load_policies([])
        start_task(runner, "task-1", agent_id="agent-1")
        runner.record(_b())
        steps = runner._build_step_dicts(runner._task_buffers["task-1"])
        step = steps[-1]

        # Metadata preserved
        assert step["kind"] == "step.model"
        assert "verb" not in step
        assert step["step_name"] == "step.model"
        assert step["properties"] == {}  # Caller-supplied model names have no trusted provenance.

        # Input redacted
        assert step["input"]["redacted"] is True
        assert "prompt" in step["input"]["keys"]
        assert "context" in step["input"]["keys"]
        assert step["input"]["length"] == 2

        # Output redacted
        assert step["output"]["redacted"] is True
        assert "text" in step["output"]["keys"]
        assert "tokens" in step["output"]["keys"]
        assert step["output"]["length"] == 2

    def test_full_payloads_not_redacted(self):
        """log_payloads='full' sends raw values."""
        runner = KyvvuRunner(settings=_settings(log_location="stdout", log_payloads="full"))
        runner._engine.load_policies([])
        start_task(runner, "task-1", agent_id="agent-1")
        runner.record(_b())
        steps = runner._build_step_dicts(runner._task_buffers["task-1"])
        step = steps[-1]
        assert step["input"]["prompt"] == "hello"
        assert step["output"]["text"] == "response"

    def test_multiple_steps_all_redacted(self):
        """All steps in a batch are redacted when metadata_only."""
        runner = KyvvuRunner(settings=_settings(log_location="stdout", log_payloads="metadata_only"))
        runner._engine.load_policies([])
        start_task(runner, "task-1", agent_id="agent-1")
        runner.record(_b(input={"a": 1}))
        runner.record(_b(
            kind=ActionKind.step_resource, verb=Verb.GET,
            step_name="fetch_data", input={"url": "http://example.com"},
            output={"data": "result"},
        ))
        steps = runner._build_step_dicts(runner._task_buffers["task-1"])
        assert [step["kind"] for step in steps] == ["task.start", "step.model", "step.resource"]
        for step in steps[1:]:
            assert step["input"]["redacted"] is True
            assert step["output"]["redacted"] is True
