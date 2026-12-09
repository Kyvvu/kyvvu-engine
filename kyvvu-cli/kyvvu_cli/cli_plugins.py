# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Installed extensions for the ``kyvvu`` command."""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from importlib.metadata import entry_points
from typing import Callable, TYPE_CHECKING

import typer


if TYPE_CHECKING:
    from kyvvu_cli.doctor import Check


@dataclass(frozen=True)
class CliPlugin:
    """A validated CLI entry point and its optional diagnostics."""

    name: str
    app: typer.Typer | None
    status: Callable[[], str] | None
    doctor: Callable[[], dict[str, str]] | None
    kind: str = "harness"
    install_hint: str | None = None
    distribution: str | None = None


def warn(name: str, error: Exception) -> None:
    """Report one failed plugin operation without interrupting the CLI."""
    from kyvvu_cli.output import message
    detail = " ".join(str(error).splitlines())
    message(f"Warning: CLI plugin {name}: {detail}")


@lru_cache(maxsize=1)
def cli_plugins() -> tuple[CliPlugin, ...]:
    """Load installed plugins once, isolating each distribution's import."""
    plugins = []
    for entry in entry_points(group="kyvvu.cli_plugins"):
        try:
            module = entry.load()
            plugin_app = getattr(module, "app", None)
            kind = getattr(module, "kind", "framework" if plugin_app is None else "harness")
            if kind not in ("harness", "framework"):
                raise ValueError("kind must be 'harness' or 'framework'")
            install_hint = getattr(module, "install_hint", None)
            if install_hint is not None and (not isinstance(install_hint, str) or not install_hint.strip()
                                             or len(install_hint.splitlines()) != 1):
                raise TypeError("install_hint must be a non-empty single-line string")
            if plugin_app is not None and not isinstance(plugin_app, typer.Typer):
                raise TypeError("app must be a Typer instance")
            status = getattr(module, "status", None)
            doctor = getattr(module, "doctor", None)
            if status is not None and not callable(status):
                raise TypeError("status must be callable")
            if doctor is not None and not callable(doctor):
                raise TypeError("doctor must be callable")
            if kind == "harness" and plugin_app is None:
                raise TypeError("harness app must be a Typer instance")
            plugins.append(CliPlugin(entry.name, plugin_app, status, doctor, kind, install_hint,
                                     entry.dist.metadata["Name"] if entry.dist is not None else None))
        except Exception as exc:
            warn(entry.name, exc)
    return tuple(plugins)


def doctor_checks() -> list[Check]:
    """Run optional plugin checks while preserving the rest of the report."""
    from kyvvu_cli.doctor import Check, Status

    checks = []
    plugins = cli_plugins()
    if not any(plugin.kind == "harness" for plugin in plugins):
        checks.append(Check(
            name="Harness integrations", status=Status.info,
            detail="No harness integrations installed; a harness integration provides its own diagnostics and repair.",
            remedy="See https://docs.kyvvu.com/integrations/writing-an-integration/",
        ))
    for plugin in plugins:
        if plugin.doctor is None:
            continue
        try:
            data = plugin.doctor()
            checks.append(Check(
                name=data["name"], status=Status(data["status"]),
                detail=data["detail"], remedy=data.get("remedy", ""),
            ))
        except Exception as exc:
            warn(plugin.name, exc)
    return checks
