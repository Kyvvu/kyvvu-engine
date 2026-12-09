"""A manifest whose params do not match its rule is refused by the CLI.

``kyvvu try`` and ``kyvvu serve --policy-file`` both load through the engine's
manifest loader, so the same ``PolicyLoadError`` reaches them. They must print
it and exit non-zero, not show a traceback.
"""
from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from kyvvu_engine.serve.launcher import app

runner = CliRunner()

_BAD = (
    "name: Bad\npolicies:\n"
    "  - name: Taint\n    rule_type: tainted_path_block\n    severity: high\n"
    "    enforcement_point: step_execution\n"
    "    params:\n      taint_kind: step.credential\n"
    "      blocked_step_types: [step.exec]\n"
)


def _write(tmp_path: Path) -> Path:
    path = tmp_path / "bad.yaml"
    path.write_text(_BAD, encoding="utf-8")
    return path



def test_serve_refuses_a_manifest_with_unknown_and_missing_params(tmp_path: Path) -> None:
    result = runner.invoke(app, [ "--policy-file", str(_write(tmp_path))])
    assert result.exit_code == 1
    assert "unknown param 'blocked_step_types'" in result.output
