# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Invocation-scoped output options shared by the platform commands."""
from __future__ import annotations

import json
from contextvars import ContextVar
from dataclasses import dataclass

import typer


@dataclass
class OutputOptions:
    """The output preferences for one invocation, never persisted to config."""

    json: bool = False
    verbose: int = 0
    quiet: bool = False
    no_color: bool = False


options: ContextVar[OutputOptions] = ContextVar('cli_output')


def current_options() -> OutputOptions:
    """Return defaults for handlers also called outside the command tree."""
    return options.get(OutputOptions())


def emit_json(data: object) -> bool:
    """Emit data when JSON was requested; tell the caller to skip its table."""
    if not current_options().json:
        return False
    typer.echo(json.dumps(data, ensure_ascii=False))
    return True


def message(text: str) -> None:
    """Print a non-error message, respecting quiet mode."""
    if not current_options().quiet:
        typer.echo(text, err=True)


def renamed(old: str, new: str) -> None:
    """Explain a hidden compatibility alias on stderr."""
    message(f"'kyvvu {old}' is now 'kyvvu {new}'. The old name goes in the next minor release.")
