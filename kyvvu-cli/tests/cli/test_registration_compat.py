"""CLI startup supports both engine registration signatures in its range."""

import subprocess
import sys

import pytest


@pytest.mark.parametrize("supports_upgrade", [False, True])
def test_cli_starts_with_supported_engine_registration(supports_upgrade):
    signature = ', *, upgrade_command=None' if supports_upgrade else ''
    recorded = ', upgrade_command' if supports_upgrade else ''
    expected = ', "uv tool upgrade kyvvu-cli"' if supports_upgrade else ''
    script = f'''
import kyvvu_engine
calls = []
def register_client(name, version{signature}):
    calls.append((name, version{recorded}))
kyvvu_engine.register_client = register_client
from kyvvu_cli.main import app
from kyvvu_cli.__version__ import __version__
from typer.testing import CliRunner
result = CliRunner().invoke(app, ["--version"])
assert result.exit_code == 0, result.output
assert "kyvvu " + __version__ in result.output
assert calls == [("kyvvu-cli", __version__{expected})], calls
'''
    result = subprocess.run(  # noqa: S603 - fixed test script in the current interpreter
        [sys.executable, "-c", script], capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
