# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The client computes the v1 log hash chain; the platform verifies it.

Known-answer vectors pin the algorithm byte for byte: they are the digests the
platform computed before client-side hashing, so rows it already stores validate unchanged.
The exporter and runner tests drive a stub platform that verifies each batch
the way ``POST /logs/batch`` does (``seq`` = tail + 1, each ``hash``
recomputed) and refuses anything else.
"""

from __future__ import annotations

import json
import logging
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from kyvvu_engine import (
    ActionKind,
    Behavior,
    ChainHead,
    EvalContext,
    HttpExporter,
    KyvvuBlockedError,
    KyvvuRunner,
    Verb,
    chain_entry_hash,
    chain_steps,
)
from kyvvu_engine.io.exporters.http import MAX_BATCH_STEPS
from tests._report_client import report_client

AGENT = "agent-chain"


def _exporter() -> HttpExporter:
    url = "http://platform.test/api/v1/logs/batch"
    return HttpExporter(url, client=report_client(url))

# -- known-answer vectors ------------------------------------------------------

GENESIS_EMPTY = "899eaf84e75a7687ac9d3641bbaca91e63b22e83896cbd88ee310f4afb0147ad"
LINKED = "8c6c66d35d1454634fe6a3be7b612162fe75f3f198a5b04443dcf38a828ad83e"
NESTED_UNICODE = "b76f25d7b16f6386e16c3e6b93d9313f47c785c2ed2963f300d2008bb7723cc9"
LEGACY_STEP_DIGEST = "84b1b73e5ef433f4c5f9b4d398bf3ff1e6b3456ef587b57a97aab1062c9239b8"

NESTED_INPUT: dict[str, Any] = {
    "z": [1, 2.5, None, True],
    "a": {"nested": {"ünï": " çødé ✓ 🚀"}},
    "n": -0.0,
    "big": 9007199254740991,
}


def test_known_answer_first_entry_has_no_previous_hash() -> None:
    assert chain_entry_hash("agent_kav", "task_kav", 1, {}) == GENESIS_EMPTY


def test_known_answer_entry_linked_to_its_predecessor() -> None:
    assert chain_entry_hash(
        "agent_kav", "task_kav", 2, {"prompt": "hello"}, GENESIS_EMPTY
    ) == LINKED


def test_known_answer_nested_unicode_input() -> None:
    assert chain_entry_hash("agent_kav", "task_kav", 3, NESTED_INPUT, LINKED) == NESTED_UNICODE


def test_known_answer_pre_0054_ordinal_key() -> None:
    assert chain_entry_hash("agent_kav", "task_kav", 1, {}, ordinal_key="step") == LEGACY_STEP_DIGEST


def test_absent_input_and_empty_previous_hash_hash_as_the_platform_stores_them() -> None:
    assert chain_entry_hash("agent_kav", "task_kav", 1, None) == GENESIS_EMPTY
    assert chain_entry_hash("agent_kav", "task_kav", 1, {}, "") == GENESIS_EMPTY


# -- chain_steps ---------------------------------------------------------------


def _wire(n: int, start_seq: int = 1) -> list[dict[str, Any]]:
    return [
        {
            "action_id": f"a{i}",
            "seq": start_seq + i,
            "kind": "step.resource",
            "verb": "GET",
            "step_name": "read",
            "input": {"i": i},
            "timestamp": "2026-10-26T10:00:00.000000Z",
        }
        for i in range(n)
    ]


def test_chain_steps_numbers_from_the_head_and_links_every_hash() -> None:
    steps = _wire(3)
    chained, head = chain_steps(AGENT, "t", steps)

    assert [s["seq"] for s in chained] == [1, 2, 3]
    previous = None
    for step in chained:
        assert step["hash"] == chain_entry_hash(AGENT, "t", step["seq"], step["input"], previous)
        previous = step["hash"]
    assert head == ChainHead(seq=3, hash=previous)
    assert all("hash" not in s for s in steps), "the caller's steps are not modified"


def test_chaining_in_two_parts_equals_chaining_at_once() -> None:
    steps = _wire(5)
    whole, whole_head = chain_steps(AGENT, "t", steps)
    first, head = chain_steps(AGENT, "t", steps[:2])
    second, second_head = chain_steps(AGENT, "t", steps[2:], head)

    assert first + second == whole
    assert second_head == whole_head


def test_a_boundary_without_input_hashes_as_empty_input() -> None:
    chained, _ = chain_steps(AGENT, "t", [{"kind": "task.start", "step_name": "start"}])
    assert chained[0]["hash"] == chain_entry_hash(AGENT, "t", 1, {})


def test_the_exported_seq_is_contiguous_whatever_the_steps_carried(
    caplog: pytest.LogCaptureFixture,
) -> None:
    steps = _wire(3)
    steps[2]["seq"] = 7
    with caplog.at_level(logging.WARNING, logger="kyvvu_engine.chain"):
        chained, _ = chain_steps(AGENT, "t", steps)
    assert [s["seq"] for s in chained] == [1, 2, 3]
    assert "recorded as seq 7 is exported as seq 3" in caplog.text


# -- a stub platform that verifies like POST /logs/batch -----------------------


class _VerifyingPlatform:
    """Answers urlopen like the API: verifies the chain, refuses on mismatch."""

    def __init__(self) -> None:
        self.heads: dict[tuple[str, str], ChainHead] = {}
        self.bodies: list[dict[str, Any]] = []
        self.fail_next: list[bool] = []
        self.refusals: list[str] = []

    def urlopen(self, request: Any, timeout: float) -> Any:
        import urllib.error

        body = json.loads(request.data)
        self.bodies.append(body)
        if self.fail_next and self.fail_next.pop(0):
            raise urllib.error.URLError("connection reset")
        key = (body["agent_id"], body["task_id"])
        head = self.heads.get(key, ChainHead())
        seq, previous = head.seq, head.hash
        for index, step in enumerate(body["steps"]):
            seq += 1
            expected = chain_entry_hash(body["agent_id"], body["task_id"], seq, step.get("input"), previous)
            if step.get("seq") != seq or step.get("hash") != expected:
                self.refusals.append(f"steps[{index}]")
                raise urllib.error.HTTPError(request.full_url, 422, "Unprocessable", {}, None)  # type: ignore[arg-type]
            previous = expected
        self.heads[key] = ChainHead(seq=seq, hash=previous)
        response = MagicMock()
        response.status = 201
        response.__enter__.return_value = response
        response.__enter__.return_value.read.return_value = json.dumps(
            {"task_id": body["task_id"], "steps_logged": len(body["steps"]), "hash_tail": previous}
        ).encode()
        return response


@pytest.fixture
def platform() -> Any:
    stub = _VerifyingPlatform()
    with patch("kyvvu_engine.io.exporters.http.urllib.request.urlopen", stub.urlopen):
        yield stub


def test_a_split_task_is_contiguous_across_batches(platform: _VerifyingPlatform) -> None:
    exporter = _exporter()
    assert exporter.export_task(AGENT, "t", _wire(2 * MAX_BATCH_STEPS + 1, start_seq=1))

    assert [len(b["steps"]) for b in platform.bodies] == [MAX_BATCH_STEPS, MAX_BATCH_STEPS, 1]
    sent = [s["seq"] for b in platform.bodies for s in b["steps"]]
    assert sent == list(range(1, 2 * MAX_BATCH_STEPS + 2))
    assert platform.refusals == []
    assert exporter.chain_head(AGENT, "t") == platform.heads[(AGENT, "t")]


def test_a_failed_batch_is_chained_identically_when_sent_again(platform: _VerifyingPlatform) -> None:
    exporter = _exporter()
    steps = _wire(3)
    platform.fail_next = [True]

    assert exporter.export_task(AGENT, "t", steps, idempotency_key="k1") is False
    assert exporter.chain_head(AGENT, "t") is None, "the head advances only on a 201"
    assert exporter.export_task(AGENT, "t", steps, idempotency_key="k1") is True

    assert platform.bodies[0] == platform.bodies[1]
    assert exporter.chain_head(AGENT, "t") == ChainHead(seq=3, hash=platform.bodies[1]["steps"][-1]["hash"])


def test_a_later_export_of_the_same_task_continues_the_chain(platform: _VerifyingPlatform) -> None:
    exporter = _exporter()
    assert exporter.export_task(AGENT, "t", _wire(2))
    assert exporter.export_task(AGENT, "t", _wire(2, start_seq=3))
    assert platform.refusals == []
    assert exporter.chain_head(AGENT, "t") is not None
    assert exporter.chain_head(AGENT, "t").seq == 4  # type: ignore[union-attr]


def test_partial_delivery_keeps_the_head_of_the_batches_accepted(platform: _VerifyingPlatform) -> None:
    exporter = _exporter()
    platform.fail_next = [False, True]

    assert exporter.export_task(AGENT, "t", _wire(MAX_BATCH_STEPS + 5)) is False
    head = exporter.chain_head(AGENT, "t")
    assert head is not None and head.seq == MAX_BATCH_STEPS
    # A caller that persists the head resumes exactly where the platform is.
    resumed = _exporter()
    assert resumed.export_task(AGENT, "t", _wire(5), chain_from=head)
    assert platform.heads[(AGENT, "t")].seq == MAX_BATCH_STEPS + 5


def test_chain_from_overrides_the_remembered_head(platform: _VerifyingPlatform) -> None:
    exporter = _exporter()
    platform.heads[(AGENT, "t")] = ChainHead(seq=2, hash=chain_steps(AGENT, "t", _wire(2))[1].hash)
    head = chain_steps(AGENT, "t", _wire(2))[1]

    assert exporter.export_task(AGENT, "t", _wire(1), chain_from=head)
    assert platform.bodies[-1]["steps"][0]["seq"] == 3


def test_an_unchained_export_sends_no_hash(platform: _VerifyingPlatform) -> None:
    exporter = _exporter()
    steps = _wire(2)
    with patch.object(exporter, "_post", return_value=True) as post:
        assert exporter.export_task(AGENT, "t", steps, chained=False)
    sent = post.call_args.args[2]
    assert sent == steps
    assert exporter.chain_head(AGENT, "t") is None


def test_a_hash_tail_that_is_not_the_head_is_a_warning(caplog: pytest.LogCaptureFixture) -> None:
    exporter = _exporter()
    response = MagicMock()
    response.status = 201
    response.__enter__.return_value = response
    response.__enter__.return_value.read.return_value = b'{"steps_logged": 1, "hash_tail": "' + b"0" * 64 + b'"}'
    with patch("kyvvu_engine.io.exporters.http.urllib.request.urlopen", return_value=response):
        with caplog.at_level(logging.WARNING, logger="kyvvu_engine.io.exporters.http"):
            assert exporter.export_task(AGENT, "t", _wire(1)) is True
    assert "is not this client's chain head" in caplog.text


def test_a_matching_hash_tail_is_silent(
    platform: _VerifyingPlatform, caplog: pytest.LogCaptureFixture,
) -> None:
    exporter = _exporter()
    with caplog.at_level(logging.WARNING, logger="kyvvu_engine.io.exporters.http"):
        assert exporter.export_task(AGENT, "t", _wire(3))
    assert "chain head" not in caplog.text


# -- the runner exports a gap-free chain ---------------------------------------

_BLOCK_WORD = {
    "id": 1,
    "name": "allowed-words",
    "enforcement_point": "step_execution",
    "rule_type": "field_in_list",
    "params": {"field": "input.word", "values": ["ok"]},
    "severity": "critical",
    "enabled": True,
}


def _runner() -> KyvvuRunner:
    return KyvvuRunner(
        policies=[_BLOCK_WORD],
        log_payloads="full",
        log_location="http://platform.test",
        api_key="KvKey-test",
        incident_location="none",
        sweep_enabled=False,
    )


def _step(word: str, action_id: str | None = None) -> Behavior:
    return Behavior(
        agent_id=AGENT, task_id="t", action_id=action_id, kind=ActionKind.step_resource,
        verb=Verb.GET, step_name="read", input={"word": word},
    )


def _ctx() -> EvalContext:
    return EvalContext(agent_id=AGENT, task_id="t")


def test_the_runner_exports_blocked_and_abandoned_steps_without_gaps(
    platform: _VerifyingPlatform, caplog: pytest.LogCaptureFixture,
) -> None:
    runner = _runner()
    recorded = [runner.record(Behavior(
        agent_id=AGENT, task_id="t", kind=ActionKind.task_start, step_name="start",
    )).seq]
    allowed = runner.evaluate(_step("ok"), _ctx())
    recorded.append(runner.record(_step("ok", allowed.action_id).model_copy(
        update={"output": {"status": "success"}},
    )).seq)
    with pytest.raises(KyvvuBlockedError) as blocked:
        runner.evaluate(_step("forbidden"), _ctx())
    assert blocked.value.result.recorded_seq is not None
    recorded.append(blocked.value.result.recorded_seq)
    runner.evaluate(_step("ok"), _ctx())  # never recorded: abandoned at task end
    with caplog.at_level(logging.WARNING, logger="kyvvu_engine.chain"):
        recorded.append(runner.record(Behavior(
            agent_id=AGENT, task_id="t", kind=ActionKind.task_end, step_name="end",
        )).seq)
        runner.end_task("t")
        assert runner.flush(timeout=10)

    steps = [s for b in platform.bodies for s in b["steps"]]
    assert [s["seq"] for s in steps] == [1, 2, 3, 4, 5]
    assert [s.get("output", {}).get("status") for s in steps] == [
        None, "success", "blocked", "abandoned", None,
    ]
    # The abandoned intent was recorded before the closing boundary.
    assert recorded == [1, 2, 3, 5]
    assert platform.refusals == []
    assert "exported as seq" not in caplog.text, "exported seq equals recorded seq"


def test_the_runner_chains_a_task_longer_than_one_batch(platform: _VerifyingPlatform) -> None:
    runner = _runner()
    runner.record(Behavior(agent_id=AGENT, task_id="t", kind=ActionKind.task_start, step_name="start"))
    for _ in range(MAX_BATCH_STEPS + 10):
        result = runner.evaluate(_step("ok"), _ctx())
        runner.record(_step("ok", result.action_id).model_copy(update={"output": {"status": "success"}}))
    runner.end_task("t")
    assert runner.flush(timeout=30)

    sent = [s["seq"] for b in platform.bodies for s in b["steps"]]
    assert len(platform.bodies) == 2
    assert sent == list(range(1, MAX_BATCH_STEPS + 12))
    assert platform.refusals == []


# -- a continuation exported elsewhere ------------------------------------------


def test_a_continuation_without_a_head_is_sent_unchained(
    caplog: pytest.LogCaptureFixture,
) -> None:
    exporter = _exporter()
    steps = _wire(2, start_seq=3)
    with patch.object(exporter, "_post", return_value=True) as post:
        with caplog.at_level(logging.INFO, logger="kyvvu_engine.io.exporters.http"):
            assert exporter.export_task(AGENT, "t", steps)

    assert post.call_args.args[2] == steps, "not renumbered from 1 and not hashed"
    assert "no chain head here" in caplog.text
    assert exporter.chain_head(AGENT, "t") is None


def test_a_restored_task_is_exported_unchained(platform: _VerifyingPlatform) -> None:
    runner = _runner()
    runner.restore_task("t", AGENT)
    result = runner.evaluate(_step("ok"), _ctx())
    runner.record(_step("ok", result.action_id).model_copy(update={"output": {"status": "success"}}))
    runner.end_task("t")
    assert runner.flush(timeout=10)

    assert len(platform.bodies) == 1
    assert all("hash" not in step for step in platform.bodies[0]["steps"])
