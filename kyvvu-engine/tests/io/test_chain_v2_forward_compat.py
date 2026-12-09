# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Runner behavior that 1.0 must fix before audit chain v2 builds on it.

Each test pins one refusal or ordering rule: a task_id is never reopened, an
action_id is unique per task, a closing boundary is the last recorded step,
incidents follow the trace's redaction and timestamp form, timestamps are never
naive, the ``kyvvu.`` meta namespace is the runner's, long tasks are delivered
in API-sized batches, and the policy set is complete and stably ordered.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from kyvvu_engine import KyvvuConfigError, KyvvuRunner, KyvvuSettings, PolicyLoadError
from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.io.exporters.http import MAX_BATCH_STEPS, HttpExporter
from kyvvu_engine.io.exporters.incident import FileIncidentExporter
from kyvvu_engine.io.step_builder import build_step_dicts
from kyvvu_engine.path_tracker import PathTracker
from kyvvu_engine.schemas import ActionKind, Behavior, EvalContext, Verb
from tests._report_client import report_client

AGENT = "agent-1"
_Z_FORM = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$")

_FIELD_POLICY = {
    "id": 7,
    "name": "allowed-words",
    "enforcement_point": "step_execution",
    "rule_type": "field_in_list",
    "params": {"field": "input.word", "values": ["x", "ok"]},
    "severity": "high",
    "enabled": True,
}


class _Capture:
    """An exporter that keeps every batch it is given."""

    runs_inline = True

    def __init__(self) -> None:
        self.batches: list[list[dict[str, Any]]] = []

    def export_task(self, agent_id: str, task_id: str, steps: list[dict[str, Any]]) -> bool:
        self.batches.append(steps)
        return True

    def shutdown(self) -> None:
        """Nothing to release."""


def _runner(policies: list[dict[str, Any]] | None = None, **kwargs: Any) -> KyvvuRunner:
    options: dict[str, Any] = {
        "policies": policies or [],
        "log_location": "none",
        "incident_location": "none",
        "sweep_enabled": False,
        **kwargs,
    }
    return KyvvuRunner(**options)


def _ctx(task_id: str = "t") -> EvalContext:
    return EvalContext(agent_id=AGENT, task_id=task_id)


def _start(task_id: str = "t") -> Behavior:
    return Behavior(agent_id=AGENT, task_id=task_id, kind=ActionKind.task_start, step_name="start")


def _boundary(kind: ActionKind, task_id: str = "t") -> Behavior:
    return Behavior(agent_id=AGENT, task_id=task_id, kind=kind, step_name=kind.value)


def _step(task_id: str = "t", action_id: str | None = None, **kwargs: Any) -> Behavior:
    fields: dict[str, Any] = {
        "agent_id": AGENT,
        "task_id": task_id,
        "action_id": action_id,
        "kind": ActionKind.step_resource,
        "verb": Verb.GET,
        "step_name": "read",
        **kwargs,
    }
    return Behavior(**fields)


def _done(step: Behavior, action_id: str | None = None) -> Behavior:
    return step.model_copy(update={
        "action_id": action_id or step.action_id, "output": {"status": "success"},
    })


# -- 1. an ended task is never reopened ----------------------------------------


def test_a_task_ended_by_the_runner_refuses_every_later_write() -> None:
    runner = _runner()
    runner.record(_start())
    first = runner.evaluate(_step(), _ctx())
    runner.record(_done(_step(), first.action_id))
    runner.end_task("t")

    assert runner.is_task_closed("t")
    with pytest.raises(KyvvuConfigError, match="already ended"):
        runner.record(_start())
    with pytest.raises(KyvvuConfigError, match="already ended"):
        runner.evaluate(_step(), _ctx())


def test_seq_never_restarts_for_a_reused_task_id() -> None:
    runner = _runner()
    seqs = [runner.record(_start()).seq]
    runner.end_task("t")
    with pytest.raises(KyvvuConfigError):
        seqs.append(runner.record(_start()).seq)
    assert seqs == [1]


def test_an_expired_task_is_refused_with_its_own_reason() -> None:
    runner = _runner()
    runner.record(_start())
    runner._task_created_at["t"] -= 10_000
    assert runner.sweep_stale_tasks(max_age_seconds=1) == 1
    with pytest.raises(KyvvuConfigError, match="expired"):
        runner.record(_start())


# -- 2. action_id handling -----------------------------------------------------


def test_the_same_action_id_in_two_tasks_keeps_both_decision_records() -> None:
    runner = _runner([_FIELD_POLICY])
    for task in ("a", "b"):
        runner.record(_start(task))
        runner.evaluate(_step(task, "shared-id", input={"word": "x"}), _ctx(task))
    recorded = [
        runner.record(_done(_step(task, "shared-id", input={"word": "x"}))) for task in ("a", "b")
    ]
    assert all(step.meta and "kyvvu.eval" in step.meta for step in recorded)


def test_a_duplicate_action_id_is_refused_but_its_completion_pairs() -> None:
    runner = _runner()
    runner.record(_start())
    runner.evaluate(_step(action_id="act-1"), _ctx())
    with pytest.raises(ValueError, match="already used"):
        runner.evaluate(_step(action_id="act-1"), _ctx())
    runner.record(_done(_step(action_id="act-1")))
    with pytest.raises(ValueError, match="already recorded"):
        runner.record(_done(_step(action_id="act-1")))
    with pytest.raises(ValueError, match="already used"):
        runner.evaluate(_step(action_id="act-1"), _ctx())


def test_the_tracker_refuses_an_intent_whose_id_is_open_or_settled() -> None:
    tracker = PathTracker()
    tracker.register_intent(_step(action_id="i"))
    with pytest.raises(ValueError):
        tracker.register_intent(_step(action_id="i"))
    tracker.record(_done(_step(action_id="i")))
    with pytest.raises(ValueError):
        tracker.register_intent(_step(action_id="i"))
    with pytest.raises(ValueError):
        tracker.record(_done(_step(action_id="i")))


# -- 3. open intents are settled before the closing boundary -----------------


@pytest.mark.parametrize("kind", [ActionKind.task_end, ActionKind.task_error])
def test_abandoned_intents_precede_the_closing_boundary(kind: ActionKind) -> None:
    capture = _Capture()
    runner = _runner()
    runner._exporters = [capture]  # type: ignore[list-item]
    runner.record(_start())
    runner.evaluate(_step(action_id="open-one"), _ctx())
    runner.record(_boundary(kind))
    runner.end_task("t")

    steps = capture.batches[0]
    assert [s["kind"] for s in steps] == ["task.start", "step.resource", kind.value]
    assert steps[1]["output"] == {"status": "abandoned"}
    assert steps[1]["seq"] < steps[2]["seq"]


def test_abandon_open_intents_is_public_and_returns_what_it_recorded() -> None:
    runner = _runner()
    runner.record(_start())
    runner.evaluate(_step(action_id="x"), _ctx())
    abandoned = runner.abandon_open_intents("t")
    assert [(s.action_id, s.output) for s in abandoned] == [("x", {"status": "abandoned"})]
    assert runner.abandon_open_intents("t") == []


# -- 5. incidents ---------------------------------------------------------------


def test_a_step_incident_is_redacted_timestamped_and_names_its_action() -> None:
    runner = _runner([_FIELD_POLICY], log_payloads="metadata_only")
    sent: list[dict[str, Any]] = []
    class IncidentSink:
        runs_inline = True
        export_incident = staticmethod(sent.append)

    runner._incident_exporter = IncidentSink()
    runner.record(_start())
    with pytest.warns(UserWarning):
        result = runner.evaluate(_step(action_id="leak", input={"word": "hunter2"}), _ctx())

    (incident,) = sent
    assert incident["action_id"] == result.action_id == "leak"
    assert _Z_FORM.match(incident["timestamp"])
    assert "hunter2" not in json.dumps(incident)


def test_full_mode_keeps_the_incident_details() -> None:
    runner = _runner([_FIELD_POLICY], log_payloads="full")
    sent: list[dict[str, Any]] = []
    class IncidentSink:
        runs_inline = True
        export_incident = staticmethod(sent.append)

    runner._incident_exporter = IncidentSink()
    runner.record(_start())
    with pytest.warns(UserWarning):
        runner.evaluate(_step(input={"word": "hunter2"}), _ctx())
    assert "hunter2" in json.dumps(sent[0])


def test_incident_exporters_drop_a_payload_that_is_not_ijson(tmp_path: Path) -> None:
    path = tmp_path / "incidents.jsonl"
    exporter = FileIncidentExporter(path)
    exporter.export_incident({"risk_score": float("nan")})
    exporter.export_incident({"when": datetime.now(timezone.utc)})
    exporter.export_incident({"ok": 1})
    assert path.read_text(encoding="utf-8").splitlines() == ['{"ok": 1}']


def test_registration_data_that_is_not_ijson_is_refused() -> None:
    runner = _runner()
    with pytest.raises(ValueError, match="agent_data"):
        runner.evaluate_registration({"name": "a", "score": float("inf")}, _ctx())


# -- 6. naive timestamps --------------------------------------------------------


def test_a_naive_timestamp_set_by_model_copy_is_refused_at_record_and_export() -> None:
    naive = _start().model_copy(update={"timestamp": datetime(2026, 1, 1, 12, 0)})
    with pytest.raises(ValueError, match="timezone"):
        PolicyEngine().record(naive)
    with pytest.raises(ValueError, match="timezone"):
        build_step_dicts([naive])


# -- 7. reserved meta namespace ---------------------------------------------------


@pytest.mark.parametrize("key", ["kyvvu.eval", "kyvvu.manifests", "kyvvu.anything"])
def test_a_caller_cannot_supply_a_reserved_meta_key(key: str) -> None:
    runner = _runner()
    runner.record(_start())
    forged = _step(action_id="f", meta={key: {"action": "allow"}})
    with pytest.raises(ValueError, match="reserved"):
        runner.evaluate(forged, _ctx())
    with pytest.raises(ValueError, match="reserved"):
        runner.record(_done(forged))


def test_the_runner_still_writes_its_own_decision_record() -> None:
    runner = _runner()
    runner.record(_start())
    result = runner.evaluate(_step(meta={"trace": "x"}), _ctx())
    recorded = runner.record(_done(_step(meta={"trace": "x"}), result.action_id))
    assert recorded.meta is not None
    assert recorded.meta["trace"] == "x"
    assert recorded.meta["kyvvu.eval"]["action"] == "allow"


# -- 8. batches of at most 1000 steps -------------------------------------------


def _steps(n: int) -> list[dict[str, Any]]:
    return [{"seq": i, "kind": "step.model"} for i in range(n)]


def test_a_long_task_is_posted_in_ordered_batches_of_at_most_1000() -> None:
    bodies: list[dict[str, Any]] = []

    def fake_urlopen(req: Any, timeout: float) -> Any:
        bodies.append(json.loads(req.data))
        response = MagicMock()
        response.status = 201
        response.__enter__.return_value = response
        response.__enter__.return_value.read.return_value = b"{}"
        return response

    with patch("kyvvu_engine.io.exporters.http.urllib.request.urlopen", fake_urlopen):
        assert HttpExporter("http://x", client=report_client("http://x")).export_task("a", "t", _steps(2500))

    assert [len(b["steps"]) for b in bodies] == [MAX_BATCH_STEPS, MAX_BATCH_STEPS, 500]
    # The client numbers the exported steps: contiguous from 1 across
    # every batch, whatever seq the steps carried.
    assert [s["seq"] for b in bodies for s in b["steps"]] == list(range(1, 2501))


def test_a_failed_batch_stops_the_rest() -> None:
    exporter = HttpExporter("http://x", client=report_client("http://x"))
    with patch.object(exporter, "_post", side_effect=[True, False, True]) as post:
        assert exporter.export_task("a", "t", _steps(2500)) is False
    assert post.call_count == 2


# -- 9. policy-set determinism ----------------------------------------------------


def _policy(pid: int | None, name: str) -> dict[str, Any]:
    return {
        "id": pid, "name": name, "enforcement_point": "step_execution",
        "rule_type": "field_not_empty", "params": {"field": "step_name"},
        "severity": "low", "enabled": True,
    }


def test_the_policy_order_does_not_depend_on_the_source_order() -> None:
    policies = [_policy(3, "c"), _policy(None, "z"), _policy(1, "a"), _policy(None, "m"), _policy(2, "b")]
    orders = []
    for ordering in (policies, list(reversed(policies))):
        engine = PolicyEngine()
        engine.load_policies(ordering)
        result = engine.evaluate(_step(), _ctx())
        orders.append([p.name for p in result.policies])
    assert orders[0] == orders[1] == ["a", "b", "c", "m", "z"]


def _page_server(pages: list[list[dict[str, Any]]]) -> tuple[Any, list[str]]:
    urls: list[str] = []

    def fake_urlopen(req: Any, timeout: float) -> Any:
        urls.append(req.full_url)
        response = MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(pages[len(urls) - 1]).encode()
        return response

    return fake_urlopen, urls


def _api_runner() -> KyvvuRunner:
    return KyvvuRunner(settings=KyvvuSettings(
        api_url="http://api", api_key="KvKey-x", agent_key="agent",
        log_location="none", incident_location="none", sweep_enabled=False,
    ))


def test_a_policy_set_larger_than_one_page_is_fetched_whole() -> None:
    first = [_policy(i, f"p{i:05d}") for i in range(1000)]
    second = [_policy(1000 + i, f"q{i}") for i in range(5)]
    fake, urls = _page_server([first, second])
    runner = _api_runner()
    with patch("kyvvu_engine.io.platform.urllib.request.urlopen", fake):
        runner.fetch_policies()
    assert runner.policy_count() == 1005
    assert ["skip=0" in urls[0], "skip=1000" in urls[1]] == [True, True]


def test_a_set_that_changed_between_pages_is_refused() -> None:
    first = [_policy(i, f"p{i}") for i in range(1000)]
    second = [_policy(999, "p999")]
    fake, _ = _page_server([first, second])
    runner = _api_runner()
    with patch("kyvvu_engine.io.platform.urllib.request.urlopen", fake):
        with pytest.raises(PolicyLoadError, match="changed"):
            runner.fetch_policies()
    assert runner.policy_count() == 0


# -- 10. small API items -----------------------------------------------------------


def test_settings_are_keyword_only() -> None:
    with pytest.raises(TypeError):
        KyvvuSettings("http://api")  # type: ignore[misc]

