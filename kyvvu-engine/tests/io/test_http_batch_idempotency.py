"""HTTP batch exports carry a caller-supplied delivery key without changing the payload."""

from __future__ import annotations

import json
from unittest.mock import patch

from kyvvu_engine import chain_steps
from kyvvu_engine.io.exporters.http import HttpExporter
from tests._report_client import AcceptedResponse, report_client


def _headers(request) -> dict[str, str]:
    return {name.lower(): value for name, value in request.header_items()}


def test_export_with_key_sends_idempotency_header_and_original_batch() -> None:
    url = "https://example.test/api/v1/logs/batch"
    exporter = HttpExporter(url, client=report_client(url, "test-key"))
    steps = [{"kind": "task.start", "step_name": "start"}]

    with patch("urllib.request.urlopen", return_value=AcceptedResponse(b'{"steps_logged": 1}')) as urlopen:
        accepted = exporter.export_task(
            "agent-test", "task-test", steps, idempotency_key="delivery-range-1-1"
        )

    assert accepted is True
    request = urlopen.call_args.args[0]
    assert _headers(request)["idempotency-key"] == "delivery-range-1-1"
    chained, _ = chain_steps("agent-test", "task-test", steps)
    assert json.loads(request.data) == {
        "agent_id": "agent-test", "task_id": "task-test", "steps": chained,
    }


def test_later_export_without_key_omits_previous_idempotency_header() -> None:
    url = "https://example.test/api/v1/logs/batch"
    exporter = HttpExporter(url, client=report_client(url, "test-key"))

    with patch(
        "urllib.request.urlopen",
        side_effect=[AcceptedResponse(b'{"steps_logged": 1}'), AcceptedResponse(b'{"steps_logged": 1}')],
    ) as urlopen:
        assert exporter.export_task(
            "agent-test", "task-first", [{"kind": "task.start"}],
            idempotency_key="first-delivery",
        )
        assert exporter.export_task("agent-test", "task-test", [{"kind": "task.start"}])

    first_request = urlopen.call_args_list[0].args[0]
    second_request = urlopen.call_args_list[1].args[0]
    assert _headers(first_request)["idempotency-key"] == "first-delivery"
    assert "idempotency-key" not in _headers(second_request)
