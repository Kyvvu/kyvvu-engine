"""An installed CLI plugin used by the command and diagnostic tests."""

import typer


app = typer.Typer(help="Commands from the installed test plugin.")


@app.callback()
def main() -> None:
    """Commands from the installed test plugin."""


@app.command()
def ping() -> None:
    """Print the plugin's response."""
    typer.echo("test plugin pong")


def status() -> str:
    """Summarize this plugin for the integrations command."""
    return "test plugin ready"


def doctor() -> dict[str, str]:
    """Contribute one healthy check to the doctor report."""
    return {"name": "Test plugin", "status": "ok", "detail": "test plugin doctor passed"}
