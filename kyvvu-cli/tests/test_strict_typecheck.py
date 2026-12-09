"""The CLI strict type gate checks only the CLI repository."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

CLI_ROOT = Path(__file__).resolve().parents[1]


def test_strict_mypy_of_cli_passes_with_a_cold_cache() -> None:
    """A cold cache resolves the CLI and engine types without integrations."""
    result = subprocess.run(  # noqa: S603 - resolved executable; fixed arguments, no shell
        [
            shutil.which("uv") or "uv",
            "run",
            "--no-sync",
            "mypy",
            "--strict",
            "--no-incremental",
            "--cache-dir=/dev/null",
            "kyvvu_cli/",
        ],
        cwd=CLI_ROOT,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert result.returncode == 0, result.stdout + result.stderr
