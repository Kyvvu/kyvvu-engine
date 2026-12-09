"""Exercise the local CI command with real manifests and the real engine."""
import json
import socket

import httpx
import pytest
from typer.testing import CliRunner

from kyvvu_cli.main import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def offline(monkeypatch, tmp_path):
    def forbidden(*args, **kwargs):
        pytest.fail("check attempted network access")
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setenv("KV_POLICY_FILE", "/missing/hostile.yaml")
    monkeypatch.setenv("KV_API_KEY", "unused-test-key")
    monkeypatch.setenv("KV_LOG_LOCATION", "http://127.0.0.1:1")
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_FILE", tmp_path / "absent.toml")


def inputs(tmp_path, severity="critical", gate_kind="guardrail"):
    manifest = tmp_path / "policy.yaml"
    manifest.write_text(f"""name: test
version: 1.0.0
policies:
- name: gate
  rule_type: step_requires_gate
  enforcement_point: step_execution
  severity: {severity}
  params:
    target_kinds: [step.exec]
    gate_kind: {gate_kind}
""")
    steps = tmp_path / "steps.json"
    steps.write_text(json.dumps({"steps": [{"step_name": "run", "kind": "step.exec"}]}))
    return ["check", "-m", str(manifest), "--steps", str(steps)]


@pytest.mark.parametrize("severity,code,action", [("critical", 3, "block"), ("high", 0, "warn")])
def test_decisions(tmp_path, severity, code, action):
    result = runner.invoke(app, inputs(tmp_path, severity))
    assert result.exit_code == code, result.output
    assert result.stdout.strip() == f"run: {action}"
    if action == "warn":
        assert "warn" in result.stderr.lower()


def test_allow_and_stdin_json(tmp_path):
    args = inputs(tmp_path)
    steps = {"steps": [{"step_name": "read", "kind": "step.resource", "verb": "GET"}]}
    result = runner.invoke(app, args[:-1] + ["-", "--json"], input=json.dumps(steps))
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["decisions"][0]["action"] == "allow"
    assert data["counts"] == {"allow": 1, "warn": 0, "block": 0}
    assert data["blocked"] is False


def test_invalid_manifest(tmp_path):
    args = inputs(tmp_path)
    (tmp_path / "policy.yaml").write_text("policies: invalid")
    result = runner.invoke(app, args)
    assert result.exit_code == 1
    assert result.stdout == ""
    assert "Error" in result.stderr


def test_wrong_option():
    assert runner.invoke(app, ["check", "--not-an-option"]).exit_code == 2


@pytest.mark.parametrize("status", [401, 403])
def test_platform_rejection_is_auth_failure(monkeypatch, status):
    from kyvvu_cli.client import _handle_http_error
    import typer
    with pytest.raises(typer.Exit) as error:
        _handle_http_error(httpx.Response(status))
    assert error.value.exit_code == 5


def test_human_approval(tmp_path):
    result = runner.invoke(app, inputs(tmp_path, gate_kind="human") + ["--json"])
    assert result.exit_code == 4, result.output
    assert json.loads(result.stdout)["decisions"][0]["action"] == "block"


def test_block_wins_over_approval_across_steps(tmp_path):
    args = inputs(tmp_path, gate_kind="human")
    with (tmp_path / "policy.yaml").open("a") as file:
        file.write("""- name: guardrail
  rule_type: step_requires_gate
  enforcement_point: step_execution
  severity: critical
  params:
    target_kinds: [step.message]
    gate_kind: guardrail
""")
    (tmp_path / "steps.json").write_text(json.dumps({"steps": [
        {"step_name": "send", "kind": "step.message", "verb": "POST"},
        {"step_name": "run", "kind": "step.exec"},
    ]}))
    result = runner.invoke(app, args)
    assert result.exit_code == 3, result.output
    assert len(result.stdout.splitlines()) == 2


def test_block_wins_over_approval_on_same_step(tmp_path):
    args = inputs(tmp_path, gate_kind="human")
    # Repeating manifests also proves -m is repeatable.
    other = tmp_path / "other.yaml"
    other.write_text((tmp_path / "policy.yaml").read_text().replace("name: test", "name: other").replace(
        "name: gate", "name: guardrail").replace("gate_kind: human", "gate_kind: guardrail"))
    result = runner.invoke(app, args + ["-m", str(other)])
    assert result.exit_code == 3, result.output


def test_human_deny_gate_is_a_block(tmp_path):
    args = inputs(tmp_path, gate_kind="human")
    with (tmp_path / "policy.yaml").open("a") as file:
        file.write("    gate_decision: deny\n")
    assert runner.invoke(app, args).exit_code == 3


@pytest.mark.parametrize("contents", ["[]", "steps: []", "steps: [bad]", "steps: [{step_name: x}]",
                                      "steps: [{step_name: x, kind: invalid}]", "[invalid"])
def test_invalid_steps_are_clean_errors(tmp_path, contents):
    args = inputs(tmp_path)
    (tmp_path / "steps.json").write_text(contents)
    result = runner.invoke(app, args)
    assert result.exit_code == 1
    assert result.stdout == ""
    assert "Error" in result.stderr


def test_a_gate_of_any_kind_asks_like_an_agent_integration(tmp_path):
    """kyvvu check and the harness integrations share one rule: a gate with no kind is one a human may pass."""
    args = inputs(tmp_path, gate_kind="human")
    manifest = tmp_path / "policy.yaml"
    manifest.write_text(manifest.read_text().replace("    gate_kind: human\n", ""))
    assert runner.invoke(app, args).exit_code == 4
