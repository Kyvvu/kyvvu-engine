"""New agent projects use the public action kind vocabulary."""

from __future__ import annotations

import ast

from typer.testing import CliRunner

from kyvvu_cli.main import app


def test_generated_agent_imports_and_uses_action_kind(tmp_path) -> None:
    project = tmp_path / "action-kind-agent"
    result = CliRunner().invoke(app, ["init", str(project)])
    assert result.exit_code == 0, result.output

    source = (project / "agent.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    kyvvu_imports = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == "kyvvu"
        for alias in node.names
    }
    assert "ActionKind" in kyvvu_imports
    assert "StepType" not in kyvvu_imports

    decorated_kinds = [
        call.args[0]
        for call in ast.walk(tree)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and isinstance(call.func.value, ast.Name)
        and call.func.value.id == "kv"
        and call.func.attr == "step"
    ]
    assert decorated_kinds
    assert all(
        isinstance(kind, ast.Attribute)
        and isinstance(kind.value, ast.Name)
        and kind.value.id == "ActionKind"
        for kind in decorated_kinds
    )
    assert {kind.attr for kind in decorated_kinds} == {
        "step_model", "step_resource", "step_message", "step_exec",
    }
    assert "StepType" not in source
