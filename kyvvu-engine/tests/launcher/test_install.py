"""The standalone launcher offers local and platform policies."""

import re

from typer.testing import CliRunner

from kyvvu_engine.serve import flag_policy_files
from kyvvu_engine.serve.launcher import app


def test_help_has_policy_file_but_no_baseline() -> None:
    # Rich colours help when CI forces colour (GITHUB_ACTIONS, FORCE_COLOR),
    # which splits option names with escape codes; read the text as a user does.
    result = CliRunner().invoke(app, ["--help"], color=False)
    assert result.exit_code == 0
    text = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    assert "policy-file" in text
    assert "baseline" not in text


def test_missing_source_names_the_available_sources(monkeypatch) -> None:
    for key in ("KV_API_KEY", "KV_AGENT_KEY", "KV_POLICY_FILE"):
        monkeypatch.delenv(key, raising=False)
    result = CliRunner().invoke(app, [])
    assert result.exit_code == 1
    assert "--policy-file" in result.output
    assert "KV_API_KEY" in result.output
    assert "KV_AGENT_KEY" in result.output
    assert "baseline" not in result.output


def test_policy_flags_normalize_repeated_and_comma_separated_paths() -> None:
    assert flag_policy_files(["a.yaml,b.yaml", "c.yaml"]) == "a.yaml,b.yaml,c.yaml"
    assert flag_policy_files(None) == ""
