"""Author cases through the installed engine's command line."""

import copy
import json
import subprocess
import sys

import pytest
import yaml

from kyvvu_engine import __version__
from kyvvu_engine.io.exporters.file import FileExporter
from kyvvu_engine.io.exporters.stdout import StdoutExporter
from kyvvu_engine.rules import PolicyRule


def cli(*args):
    return subprocess.run(  # noqa: S603 - fixed module, arguments are paths and flags
        [sys.executable, "-m", "kyvvu_engine.conformance", *map(str, args)],
        capture_output=True, text=True, check=False,
    )


@pytest.mark.parametrize("rule_type", PolicyRule.get_all_rules())
def test_scaffold_prefills_registry_params_and_cannot_pass(tmp_path, rule_type):
    out = tmp_path / "case.yaml"
    result = cli("new", rule_type, out)
    assert result.returncode == 0, result.stderr
    data = yaml.safe_load(out.read_text())
    meta = PolicyRule.get_all_rules()[rule_type]
    assert data["policy"]["rule_type"] == rule_type
    assert data["policy"]["enforcement_point"] in meta["enforcement_points"]
    assert set(data["policy"]["params"]) == set(meta["params_schema"])
    assert data["action_sequence"][0]["expect"] == "TODO"
    rejected = cli(tmp_path)
    assert rejected.returncode == 1
    assert "expect" in rejected.stdout


def policy():
    return {"name": "one-model", "enforcement_point": "step_execution", "rule_type": "execution_max_steps",
            "params": {"kind": "step.model", "max_steps": 1}, "severity": "critical"}


def actions():
    base = {"agent_id": "agent", "task_id": "task", "timestamp": "2026-01-01T10:00:00Z"}
    return [
        {**base, "kind": "task.start", "step_name": "start", "aag_version": "0.7.0", "parent_task_id": "parent"},
        {**base, "kind": "step.model", "step_name": "first", "action_id": "first", "input": {"prompt": "hello"},
         "output": {"answer": "world"}, "meta": {"kyvvu.eval": {"action": "block"}}},
        {**base, "kind": "step.model", "step_name": "second", "action_id": "second", "output": {}},
        {**base, "kind": "task.end", "step_name": "end"},
    ]


@pytest.mark.parametrize("format", ["aag", "file", "stdout"])
@pytest.mark.parametrize("manifest", [False, True])
def test_trace_snapshot_replays_current_decisions(tmp_path, capsys, format, manifest):
    trace = tmp_path / "trace.json"
    recorded = actions()
    if format == "aag":
        trace.write_text("\n".join(json.dumps(a) for a in [{"future_record": True}, *recorded]))
    elif format == "file":
        assert FileExporter(trace).export_task("agent", "task", [{"future_record": True}, *recorded])
    else:
        steps = [{k: v for k, v in a.items() if k not in {"agent_id", "task_id"}} for a in recorded]
        assert StdoutExporter().export_task("agent", "task", [{"future_record": True}, *steps])
        trace.write_text(capsys.readouterr().out)
    source = tmp_path / "policy.yaml"
    other = {**policy(), "name": "other", "params": {"kind": "step.model", "max_steps": 0}}
    source.write_text(yaml.safe_dump({"name": "manifest", "policies": [other, policy()]} if manifest else policy()))
    suite = tmp_path / "suite"
    suite.mkdir()
    out = suite / "snapshot.yaml"
    args = ["--name", "one-model"] if manifest else []
    result = cli("from-trace", trace, "--policy", source, *args, out)
    assert result.returncode == 0, result.stderr
    assert "regression snapshot" in out.read_text().lower()
    assert __version__ in out.read_text()
    data = yaml.safe_load(out.read_text())
    assert [s["expect"] for s in data["action_sequence"]] == ["allow", "allow", "block", "allow"]
    assert [s["action"] for s in data["action_sequence"]] == recorded
    result = cli(suite)
    assert result.returncode == 0, result.stdout
    data["policy"]["params"]["max_steps"] = 0
    out.write_text(yaml.safe_dump(data))
    assert cli(suite).returncode == 1


def test_scaffold_unknown_rule_and_existing_output_are_errors(tmp_path):
    out = tmp_path / "case.yaml"
    assert cli("new", "imaginary", out).returncode != 0
    assert not out.exists()
    out.write_text("keep me")
    assert cli("new", "working_hours_only", out).returncode != 0
    assert out.read_text() == "keep me"


@pytest.mark.parametrize("problem", ["empty", "bad-json", "invalid-action", "version", "policy", "ambiguous", "missing-name", "missing-field", "registration"])
def test_trace_refuses_unusable_input_without_writing_case(tmp_path, problem):
    trace = tmp_path / "trace.jsonl"
    recorded = copy.deepcopy(actions())
    if problem == "invalid-action":
        recorded[1]["timestamp"] = "yesterday"
    if problem == "version":
        recorded[0]["aag_version"] = "99.0"
    trace.write_text("\n".join(json.dumps(a) for a in recorded))
    source = tmp_path / "policy.yaml"
    chosen = policy()
    if problem == "policy":
        chosen["rule_type"] = "imaginary"
    if problem == "missing-field":
        chosen.pop("name")
    if problem == "registration":
        chosen.update(rule_type="field_not_empty", enforcement_point="agent_registration", params={"field": "purpose"})
    source.write_text(yaml.safe_dump(chosen))
    if problem in {"ambiguous", "missing-name"}:
        source.write_text(yaml.safe_dump({"name": "many", "policies": [chosen, {**chosen, "name": "second"}]}))
    if problem == "empty":
        trace.write_text('{"unknown_record": true}\n')
    if problem == "bad-json":
        trace.write_text('{"kind":')
    out = tmp_path / "out.yaml"
    args = ["--name", "absent"] if problem == "missing-name" else []
    result = cli("from-trace", trace, "--policy", source, *args, out)
    assert result.returncode != 0
    assert not out.exists()
    assert "Traceback" not in result.stderr


def test_scaffold_becomes_runnable_after_review(tmp_path):
    out = tmp_path / "hours.yaml"
    assert cli("new", "working_hours_only", out).returncode == 0
    data = yaml.safe_load(out.read_text())
    assert data["policy"]["params"] == PolicyRule.get_all_rules()["working_hours_only"]["example_params"]
    data["action_sequence"][0]["expect"] = "allow"
    out.write_text(yaml.safe_dump(data))
    assert cli(tmp_path).returncode == 0


def test_snapshot_of_pending_gate_retains_history_and_warns(tmp_path):
    trace = tmp_path / "trace.jsonl"
    base = {"agent_id": "agent", "task_id": "task", "timestamp": "2026-01-01T10:00:00Z"}
    recorded = [
        {**base, "kind": "step.gate", "step_name": "pending", "action_id": "pending", "properties": {"kind": "human"}},
        {**base, "kind": "step.resource", "verb": "POST", "step_name": "send", "action_id": "send", "output": {}},
        {**base, "kind": "step.gate", "step_name": "approved", "action_id": "approved",
         "properties": {"kind": "human"}, "output": {"decision": "pass"}},
        {**base, "kind": "step.resource", "verb": "POST", "step_name": "send-again", "action_id": "send-again", "output": {}},
    ]
    trace.write_text("\n".join(json.dumps(a) for a in recorded))
    source = tmp_path / "policy.yaml"
    source.write_text(yaml.safe_dump({**policy(), "rule_type": "step_requires_gate", "severity": "medium",
                                      "params": {"gate_kind": "human", "target_kinds": ["step.resource"]}}))
    suite = tmp_path / "suite"
    suite.mkdir()
    out = suite / "snapshot.yaml"
    result = cli("from-trace", trace, "--policy", source, out)
    assert result.returncode == 0, result.stderr
    data = yaml.safe_load(out.read_text())
    assert data["action_sequence"][0]["pending"] is True
    assert [s["expect"] for s in data["action_sequence"]] == ["allow", "warn", "allow", "allow"]
    result = cli(suite)
    assert result.returncode == 0, result.stdout
    original = out.read_bytes()
    assert cli("from-trace", trace, "--policy", source, out).returncode != 0
    assert out.read_bytes() == original


def test_invalid_trace_kind_has_a_validation_error(tmp_path):
    trace = tmp_path / "trace.jsonl"
    trace.write_text(json.dumps({**actions()[1], "kind": None}))
    source = tmp_path / "policy.yaml"
    source.write_text(yaml.safe_dump(policy()))
    out = tmp_path / "snapshot.yaml"
    result = cli("from-trace", trace, "--policy", source, out)
    assert result.returncode != 0
    assert "Traceback" not in result.stderr
    assert not out.exists()
