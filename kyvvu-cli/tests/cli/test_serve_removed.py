"""The engine launcher is no longer a platform CLI command."""

from typer.testing import CliRunner

from kyvvu_cli.main import app


def test_serve_is_not_a_cli_command() -> None:
    result = CliRunner().invoke(app, ["serve"])
    assert result.exit_code == 2
    assert "No such command" in result.output
