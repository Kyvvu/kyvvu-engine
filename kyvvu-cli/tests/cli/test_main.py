"""Tests for the main CLI app."""
from __future__ import annotations

import pytest
from click import unstyle
from typer.testing import CliRunner

from kyvvu_cli.__version__ import __version__
from kyvvu_cli.main import app

runner = CliRunner()


def test_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "The kyvvu command: try policies offline" in result.output


@pytest.mark.parametrize("command,description", [
    ("template", "Inspect behavior templates"),
    ("check", "YAML or JSON behavior path"),
])
def test_behavior_spelling_in_help(command, description):
    result = runner.invoke(app, [command, "--help"])
    assert result.exit_code == 0
    output = " ".join(unstyle(result.output).split())
    assert description in output
    assert "behaviour" not in output.lower()


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_no_args_shows_help():
    result = runner.invoke(app, [])
    assert result.exit_code in (0, 2)  # typer uses 2 for no_args_is_help
    assert "Commands" in result.output
