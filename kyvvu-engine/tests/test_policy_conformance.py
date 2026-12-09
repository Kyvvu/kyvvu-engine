"""The installed engine CLI is the conformance suite's public interface."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


def case():
    return {
        "description": "A recorded timestamp determines working hours",
        "aag_version": "0.7.0",
        "engine": ">=1.0,<3",
        "policy": {
            "name": "hours",
            "enforcement_point": "step_execution",
            "rule_type": "working_hours_only",
            "params": {"start_hour": 9, "end_hour": 17},
            "severity": "critical",
        },
        "action_sequence": [
            {
                "action": {"agent_id": "agent", "task_id": "task", "step_name": "model", "timestamp": "2026-01-01T10:00:00Z", "kind": "step.model"},
                "expect": "allow",
            }
        ],
    }


def run(directory):
    return subprocess.run(  # noqa: S603 - fixed module, directory is a single argument
        [sys.executable, "-m", "kyvvu_engine.conformance", str(directory)], capture_output=True, text=True, check=False
    )


def test_cli_reports_mismatch_and_keeps_running(tmp_path):
    good = case()
    (tmp_path / "good.yaml").write_text(yaml.safe_dump(good))
    good["action_sequence"][0]["expect"] = "block"
    (tmp_path / "bad.yml").write_text(yaml.safe_dump(good))
    result = run(tmp_path)
    assert result.returncode == 1
    assert "bad.yml: step 1: expected block, actual allow" in result.stdout
    assert "PASS good.yaml" in result.stdout


@pytest.mark.parametrize("mutation", ["kind", "timestamp", "verb", "extra", "version", "expect", "policy", "range"])
def test_cli_refuses_invalid_cases(tmp_path, mutation):
    data = case()
    action = data["action_sequence"][0]["action"]
    if mutation == "kind":
        action["kind"] = "step.imaginary"
    elif mutation == "timestamp":
        action["timestamp"] = "yesterday"
    elif mutation == "verb":
        action["verb"] = "GET"
    elif mutation == "extra":
        data["typo"] = True
    elif mutation == "version":
        data["aag_version"] = "9.0.0"
    elif mutation == "expect":
        data["action_sequence"][0]["expect"] = "alow"
    elif mutation == "policy":
        data["policy"]["rule_type"] = "imaginary"
    else:
        data["engine"] = "next release"
    (tmp_path / "invalid.yaml").write_text(yaml.safe_dump(data))
    assert run(tmp_path).returncode == 1


def test_only_engine_range_skips(tmp_path):
    data = case()
    data["engine"] = ">=999"
    (tmp_path / "future.yaml").write_text(yaml.safe_dump(data))
    (tmp_path / "current.yaml").write_text(yaml.safe_dump(case()))
    result = run(tmp_path)
    assert result.returncode == 0
    assert "SKIP future.yaml" in result.stdout
    assert ">=999" in result.stdout


def test_a_suite_where_every_case_skips_fails(tmp_path):
    """A release whose engine no case applies to must not pass the gate silently."""
    data = case()
    data["engine"] = ">=999"
    (tmp_path / "future.yaml").write_text(yaml.safe_dump(data))
    result = run(tmp_path)
    assert result.returncode == 1
    assert "no case applies" in result.stdout


def test_empty_or_missing_suite_is_an_error(tmp_path):
    assert run(tmp_path).returncode == 1
    assert run(tmp_path / "missing").returncode == 1


def test_packaged_aag_pin_matches_reviewed_source():
    import kyvvu_engine.conformance as runner

    for name in ("pin.json", "action.schema.json"):
        assert Path(runner.__file__).with_name(name).read_bytes() == (ROOT / "conformance/aag" / name).read_bytes()
    assert json.loads((ROOT / "conformance/aag/pin.json").read_text())["version"] == "0.7.0"


def test_invalid_input_never_becomes_a_version_skip(tmp_path):
    data = case()
    data["engine"] = ">=999"
    data["action_sequence"][0]["action"]["kind"] = "step.imaginary"
    (tmp_path / "bad.yaml").write_text(yaml.safe_dump(data))
    result = run(tmp_path)
    assert result.returncode == 1
    assert "SKIP" not in result.stdout
    assert "FAIL bad.yaml" in result.stdout


def test_nested_cases_are_discovered(tmp_path):
    nested = tmp_path / "rule"
    nested.mkdir()
    (nested / "case.yaml").write_text(yaml.safe_dump(case()))
    result = run(tmp_path)
    assert result.returncode == 0
    assert "PASS rule/case.yaml" in result.stdout


def test_parallel_intents_are_evaluated_against_each_other(tmp_path):
    data = case()
    data["policy"].update(rule_type="execution_max_steps", params={"kind": "step.model", "max_steps": 1})
    first = data["action_sequence"][0]
    first["pending"] = True
    first["action"]["action_id"] = "first"
    import copy

    second = copy.deepcopy(first)
    second["action"]["action_id"] = "second"
    second["expect"] = "block"
    data["action_sequence"].append(second)
    (tmp_path / "parallel.yaml").write_text(yaml.safe_dump(data))
    assert run(tmp_path).returncode == 0
    first["action"]["task_id"] = "another-task"
    (tmp_path / "parallel.yaml").write_text(yaml.safe_dump(data))
    result = run(tmp_path)
    assert result.returncode == 1
    assert "step 2: expected block, actual allow" in result.stdout


def test_blocked_pending_attempt_is_recorded(tmp_path):
    import copy

    data = case()
    data["policy"].update(rule_type="max_consecutive_same_type", params={"kind": "step.model", "max_consecutive": 1})
    first = data["action_sequence"][0]
    first.update(pending=True)
    first["action"]["action_id"] = "first"
    second = copy.deepcopy(first)
    second["action"]["action_id"] = "denied"
    second["expect"] = "block"
    third = copy.deepcopy(first)
    third["pending"] = False
    third["action"].update(kind="step.resource", verb="GET", action_id="third")
    third["expect"] = "block"
    data["action_sequence"] += [second, third]
    (tmp_path / "attempts.yaml").write_text(yaml.safe_dump(data))
    result = run(tmp_path)
    assert result.returncode == 0, result.stdout
