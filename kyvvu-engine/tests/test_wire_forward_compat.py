# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Wire-format guarantees 1.0 freezes so the 1.1 audit chain can build on them.

Payloads are I-JSON (RFC 7493), the sha256 digest is over RFC 8785 canonical
JSON, eval details obey ``log_payloads`` redaction, timestamps are fixed-format
UTC, and the HTTP exporter declares its version.
"""

from __future__ import annotations

import enum
import hashlib
import json
from collections import OrderedDict
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import rfc8785

from kyvvu_engine import __version__
from kyvvu_engine._ijson import MAX_SAFE_INTEGER, canonical_json_bytes, to_ijson
from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.io.exporters.file import FileExporter
from kyvvu_engine.io.exporters.http import HttpExporter
from kyvvu_engine.io.exporters.stdout import StdoutExporter
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.io.step_builder import _redact_sha256, build_step_dicts
from kyvvu_engine.schemas import ActionKind, Behavior, EvalContext, Verb
from tests._lifecycle import start_task

_TS = datetime(2026, 10, 14, 10, 0, 1, tzinfo=timezone.utc)


def _step(**overrides: Any) -> Behavior:
    fields: dict[str, Any] = {
        "agent_id": "agent-1",
        "task_id": "task-1",
        "action_id": "a-1",
        "timestamp": _TS,
        "kind": ActionKind.step_exec,
        "step_name": "Bash",
    }
    fields.update(overrides)
    return Behavior(**fields)


# ---------------------------------------------------------------------------
# 1. I-JSON payloads
# ---------------------------------------------------------------------------


class _Colour(str, enum.Enum):
    red = "red"


class _Level(enum.IntEnum):
    high = 3


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ({"items": [1, 2, float("nan")]}, r"input\.items\[2\]: float NaN is not I-JSON"),
        ({"x": float("inf")}, r"input\.x: float Infinity is not I-JSON"),
        ({"x": -float("inf")}, r"input\.x: float -Infinity is not I-JSON"),
        ({"x": 2**53}, r"input\.x: int 9007199254740992 is outside the I-JSON range"),
        ({"x": -(2**53)}, r"input\.x: int -9007199254740992 is outside"),
        ({"x": (1, 2)}, r"input\.x: tuple is not I-JSON .*convert it to a list"),
        ({"x": {1, 2}}, r"input\.x: set is not I-JSON"),
        ({"x": b"raw"}, r"input\.x: bytes is not I-JSON"),
        ({"x": datetime(2026, 1, 1)}, r"input\.x: datetime is not I-JSON"),
        ({"x": date(2026, 1, 1)}, r"input\.x: date is not I-JSON"),
        ({"x": Decimal("1.5")}, r"input\.x: Decimal is not I-JSON"),
        ({"x": object()}, r"input\.x: object is not I-JSON"),
        ({"x": {1: "a"}}, r"input\.x: key 1 \(int\) is not I-JSON"),
        ({"x": "lone \ud800 surrogate"}, r"input\.x: string contains code point U\+D800"),
        ({"x": "nonchar ￿"}, r"input\.x: string contains code point U\+FFFF"),
        ({"a.b": [{"c": float("nan")}]}, r"input\['a\.b'\]\[0\]\.c: float NaN"),
    ],
)
def test_behavior_input_rejects_non_ijson_with_path(payload: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _step(input=payload)


@pytest.mark.parametrize("field", ["input", "output", "properties", "meta"])
def test_every_payload_field_is_checked(field: str) -> None:
    with pytest.raises(ValueError, match=rf"{field}\.bad: float NaN is not I-JSON"):
        _step(**{field: {"bad": float("nan")}})


def test_ijson_values_are_accepted_and_normalised() -> None:
    step = _step(
        input={
            "max": MAX_SAFE_INTEGER,
            "min": -MAX_SAFE_INTEGER,
            "f": 1.5,
            "neg_zero": -0.0,
            "s": "héllo \U0001F600",
            "b": True,
            "n": None,
            "nested": OrderedDict(a=[_Colour.red, _Level.high]),
        },
    )
    assert step.input is not None
    nested = step.input["nested"]
    assert type(nested) is dict
    assert type(nested["a"][0]) is str and nested["a"][0] == "red"
    assert type(nested["a"][1]) is int and nested["a"][1] == 3
    assert json.loads(json.dumps(step.input, allow_nan=False)) == step.input


def test_record_rechecks_a_step_built_with_model_copy() -> None:
    engine = PolicyEngine()
    poisoned = _step().model_copy(update={"output": {"score": float("nan")}})
    with pytest.raises(ValueError, match=r"output\.score: float NaN is not I-JSON"):
        engine.record(poisoned)


def test_build_step_dicts_rechecks_a_step_built_with_model_copy() -> None:
    poisoned = _step().model_copy(update={"output": {"when": datetime(2026, 1, 1)}})
    with pytest.raises(ValueError, match=r"output\.when: datetime is not I-JSON"):
        build_step_dicts([poisoned])


def test_serve_route_refuses_nan_in_a_json_body() -> None:
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from kyvvu_engine.serve.app import create_app

    client = TestClient(create_app(
        policies=[], api_url="", api_key="", agent_key="",
        log_location="none", incident_location="none", sweep_enabled=False,
    ))
    body = (
        '{"intended": {"agent_id": "agent-1", "task_id": "t", "kind": "step.exec", '
        '"step_name": "Bash", "input": {"x": NaN}}, "context": {"agent_id": "agent-1"}}'
    )
    response = client.post("/evaluate", content=body, headers={"Content-Type": "application/json"})
    assert response.status_code == 422
    assert "is not I-JSON" in response.text


@pytest.mark.parametrize("exporter_cls", [FileExporter, StdoutExporter])
def test_inline_exporters_refuse_rather_than_write_invalid_json(exporter_cls: type, tmp_path: Path) -> None:
    exporter = exporter_cls(tmp_path / "out.jsonl") if exporter_cls is FileExporter else exporter_cls()
    assert exporter.export_task("agent-1", "task-1", [{"kind": "step.exec", "x": float("nan")}]) is False


# ---------------------------------------------------------------------------
# 3. RFC 8785 canonical JSON
# ---------------------------------------------------------------------------


def test_canonical_json_sorts_keys_by_utf16_code_units() -> None:
    # RFC 8785 section 3.2.3 sorting example.
    value = {
        "€": "Euro Sign",
        "\r": "Carriage Return",
        "דּ": "Hebrew Letter Dalet With Dagesh",
        "1": "One",
        "\U0001F600": "Emoji: Grinning Face",
        "\u0080": "Control",
        "ö": "Latin Small Letter O With Diaeresis",
    }
    keys = list(json.loads(canonical_json_bytes(value)))
    assert keys == ["\r", "1", "\u0080", "ö", "€", "\U0001F600", "דּ"]


@pytest.mark.parametrize(
    ("number", "expected"),
    [
        (1.0, b"1"),
        (-0.0, b"0"),
        (1e21, b"1e+21"),
        (1e-7, b"1e-7"),
        (0.1, b"0.1"),
        (333333333.3333333, b"333333333.3333333"),
        (MAX_SAFE_INTEGER, b"9007199254740991"),
    ],
)
def test_canonical_json_uses_ecmascript_number_formatting(number: float, expected: bytes) -> None:
    assert canonical_json_bytes(number) == expected


def test_canonical_json_matches_rfc_example_and_refuses_non_ijson() -> None:
    assert canonical_json_bytes({"b": [1, "é"], "a": None}) == '{"a":null,"b":[1,"é"]}'.encode()
    with pytest.raises(ValueError, match=r"\$\.x: float NaN"):
        canonical_json_bytes({"x": float("nan")})


def test_sha256_redaction_digest_is_over_jcs() -> None:
    value = {"z": 1.0, "a": "€", "\U0001F600": [1e21]}
    expected = rfc8785.dumps(value)
    summary = _redact_sha256(value)
    assert summary == {
        "redacted": True,
        "bytes": len(expected),
        "sha256": hashlib.sha256(expected).hexdigest(),
    }


def test_to_ijson_default_path_is_root() -> None:
    with pytest.raises(ValueError, match=r"^\$: tuple"):
        to_ijson((1,))


# ---------------------------------------------------------------------------
# 2. Redaction of the eval record
# ---------------------------------------------------------------------------

_PRIVATE_VALUE = "alice@secret.example"

_EVAL_META = {
    "kyvvu.eval": {
        "action": "block",
        "risk_score": 1.0,
        "policies": [
            {
                "name": "recipient_allowlist",
                "rule_type": "field_in_list",
                "severity": "critical",
                "violated": True,
                "violation_details": {"field": "input.recipient", "value": _PRIVATE_VALUE},
            },
            {
                "name": "compound",
                "rule_type": "all_of",
                "severity": "high",
                "violated": True,
                "violation_details": {
                    "sub_results": [
                        {"rule_type": "field_in_list", "label": "recipient", "passed": False},
                    ],
                },
            },
            {
                "name": "domain",
                "rule_type": "domain_allowlist",
                "severity": "high",
                "violated": True,
                "violation_details": {"host": None},
            },
            {"name": "ok", "rule_type": "field_not_empty", "severity": "low", "violated": False},
        ],
    },
    "custom": "kept",
}


def _wire_meta(redaction: Any) -> dict[str, Any]:
    step = _step(input={"recipient": _PRIVATE_VALUE}, output={"sent": True}, meta=_EVAL_META)
    [wire] = build_step_dicts([step], redaction=redaction)
    assert _PRIVATE_VALUE not in json.dumps(wire) or redaction == "full"
    meta: dict[str, Any] = wire["meta"]
    return meta


def test_full_mode_keeps_eval_details() -> None:
    assert _wire_meta("full") == _EVAL_META


def test_metadata_only_drops_detail_values_but_keeps_which_field_failed() -> None:
    meta = _wire_meta("metadata_only")
    policies = meta["kyvvu.eval"]["policies"]
    assert policies[0]["violation_details"] == {"field": "input.recipient", "value": {"redacted": True}}
    assert policies[0]["name"] == "recipient_allowlist"
    assert policies[1]["violation_details"] == _EVAL_META["kyvvu.eval"]["policies"][1]["violation_details"]
    assert policies[2]["violation_details"] == {"host": None}
    assert "violation_details" not in policies[3]
    assert meta["custom"] == {"redacted": True}
    assert meta["kyvvu.eval"]["action"] == "block"


def test_sha256_mode_digests_detail_values() -> None:
    meta = _wire_meta("sha256")
    details = meta["kyvvu.eval"]["policies"][0]["violation_details"]
    assert details["field"] == "input.recipient"
    assert details["value"] == _redact_sha256(_PRIVATE_VALUE)
    assert details["value"]["sha256"] == hashlib.sha256(rfc8785.dumps(_PRIVATE_VALUE)).hexdigest()


def test_runner_metadata_only_redacts_eval_details_end_to_end() -> None:
    received: list[list[dict[str, Any]]] = []
    settings = KyvvuSettings(log_location="none", log_payloads="metadata_only", sweep_enabled=False)
    runner = KyvvuRunner(
        settings=settings,
        policies=[{
            "id": 1,
            "name": "recipient_allowlist",
            "enforcement_point": "step_execution",
            "rule_type": "field_in_list",
            "params": {"field": "input.recipient", "values": ["bob@example.com"]},
            "severity": "low",
        }],
    )
    from kyvvu_engine.io.exporters.callback import CallbackExporter

    runner._exporters = [CallbackExporter(lambda _a, _t, steps: received.append(steps))]
    # A live preflight: KyvvuRunner.evaluate() bounds clock skew.
    intended = _step(input={"recipient": _PRIVATE_VALUE}, timestamp=datetime.now(timezone.utc))
    start_task(runner, intended.task_id, agent_id=intended.agent_id)
    with pytest.warns(UserWarning):
        runner.evaluate(intended, EvalContext(agent_id="agent-1"))
    runner.record(intended.model_copy(update={"output": {"sent": True}}))
    runner.end_task("task-1")

    [steps] = received
    assert _PRIVATE_VALUE not in json.dumps(steps)
    assert steps[0]["kind"] == "task.start"
    [policy] = steps[1]["meta"]["kyvvu.eval"]["policies"]
    assert policy["violation_details"] == {"field": "input.recipient", "value": {"redacted": True}}


# ---------------------------------------------------------------------------
# 4. Timestamps
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("timestamp", "expected"),
    [
        (datetime(2026, 10, 14, 10, 0, 1, tzinfo=timezone.utc), "2026-10-14T10:00:01.000000Z"),
        (datetime(2026, 10, 14, 12, 0, 1, 250, tzinfo=timezone(timedelta(hours=2))), "2026-10-14T10:00:01.000250Z"),
        (datetime(2026, 10, 14, 5, 30, tzinfo=timezone(timedelta(hours=-4, minutes=-30))), "2026-10-14T10:00:00.000000Z"),
    ],
)
def test_wire_timestamp_is_utc_with_fixed_microseconds(timestamp: datetime, expected: str) -> None:
    [wire] = build_step_dicts([_step(timestamp=timestamp, output={"ok": True})])
    assert wire["timestamp"] == expected
    assert datetime.fromisoformat(wire["timestamp"].replace("Z", "+00:00")) == timestamp


# ---------------------------------------------------------------------------
# 5. HTTP exporter version headers
# ---------------------------------------------------------------------------


def test_http_exporter_declares_engine_and_wire_version() -> None:
    from tests._report_client import report_client
    url = "http://test:8000/api/v1/logs/batch"
    exporter = HttpExporter(url=url, client=report_client(url, "KvKey-test", instance_id="i-1"))
    with patch("urllib.request.urlopen") as mock_urlopen:
        response = MagicMock()
        response.status = 201
        response.read.return_value = b'{"steps_logged": 1}'
        mock_urlopen.return_value.__enter__.return_value = response
        assert exporter.export_task("agent-1", "task-1", build_step_dicts([_step(output={"ok": True})])) is True
    request = mock_urlopen.call_args[0][0]
    assert request.get_header("User-agent") == f"kyvvu-engine/{__version__}"
    assert request.get_header("X-kyvvu-wire-version") == "1"
    assert request.get_header("X-kyvvu-instance-id").startswith("i-1-")
    assert request.get_header("Authorization") == "Bearer KvKey-test"
    assert request.get_header("Content-type") == "application/json"


def test_http_exporter_refuses_a_non_ijson_batch_without_sending() -> None:
    from tests._report_client import report_client
    url = "http://test:8000/api/v1/logs/batch"
    exporter = HttpExporter(url=url, client=report_client(url, "KvKey-test"))
    with patch("urllib.request.urlopen") as mock_urlopen:
        assert exporter.export_task("agent-1", "task-1", [{"kind": "step.exec", "x": float("inf")}]) is False
    mock_urlopen.assert_not_called()


def test_verb_enum_in_properties_is_written_as_its_value() -> None:
    [wire] = build_step_dicts([_step(properties={"auth": {"verb": Verb.GET}}, output={"ok": True})])
    assert json.dumps(wire["properties"]) == '{"auth": {"verb": "GET"}}'
