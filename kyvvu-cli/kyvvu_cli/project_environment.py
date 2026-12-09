# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Select a project's Python and inspect its installed Kyvvu packages."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from collections import ChainMap
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator


@dataclass(frozen=True)
class ProjectEnvironment:
    """The interpreter and probe answer for one project."""

    interpreter: str
    distributions: dict[str, str]
    templates: dict[str, Path]


def project_settings_env(project_dir: Path) -> dict[str, str]:
    """Keep project provenance for KyvvuSettings while exported values take precedence."""
    from kyvvu_engine.io.settings import _read_dotenv

    return {
        **_read_dotenv(project_dir / ".env"),
        **{key: value for key, value in os.environ.items() if key.startswith("KV_")},
    }


@contextmanager
def project_evaluation_settings(
    project_dir: Path, *, default_environment: str | None = None,
    export_environment: bool = False,
) -> Iterator[None]:
    """Resolve plugin evaluations through project settings, including legacy shell readers."""
    from kyvvu_engine.io.settings import KyvvuSettings, _using_settings_environment

    project_env = project_settings_env(project_dir)
    environment = project_env.get("KV_ENVIRONMENT", default_environment)
    defaults = {"KV_ENVIRONMENT": environment} if environment is not None else {}
    previous = os.environ.get("KV_ENVIRONMENT")
    if export_environment:
        settings = KyvvuSettings._from_environment({**defaults, **project_env})
        os.environ["KV_ENVIRONMENT"] = settings.environment
    try:
        with _using_settings_environment(ChainMap(os.environ, defaults)):
            yield
    finally:
        if export_environment:
            if previous is None:
                os.environ.pop("KV_ENVIRONMENT", None)
            else:
                os.environ["KV_ENVIRONMENT"] = previous


def project_python(explicit: Path | None) -> Path | None:
    """Find the requested Python, active venv, or working-directory venv."""
    location = explicit
    if location is None:
        active = os.environ.get("VIRTUAL_ENV")
        location = Path(active) if active else Path.cwd() / ".venv"
        if not location.exists():
            return None
        if location.resolve() == Path(sys.prefix).resolve():
            return None
    interpreter = location / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not location.is_dir():
        interpreter = location
    if not interpreter.is_file():
        raise ValueError(f"No project Python interpreter at {interpreter}")
    return interpreter


async def _run_probe(interpreter: Path) -> tuple[int | None, str, str]:
    process = await asyncio.create_subprocess_exec(
        str(interpreter), "-m", "kyvvu_engine.info",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await process.communicate()
    return process.returncode, stdout.decode("utf-8"), stderr.decode("utf-8")


def _field(item: object, name: str) -> str:
    """Read a string field from one probe record."""
    if not isinstance(item, dict):
        raise ValueError(f"invalid {name} in probe response")
    value = item.get(name)
    if not isinstance(value, str):
        raise ValueError(f"invalid {name} in probe response")
    return value


def inspect_project(interpreter: Path) -> ProjectEnvironment:
    """Run the installed engine's versioned probe in the selected interpreter."""
    code, stdout, stderr = asyncio.run(_run_probe(interpreter))
    if code:
        raise ValueError(f"Project probe failed for {interpreter}: {stderr.strip()}")
    try:
        answer = json.loads(stdout)
        if not isinstance(answer, dict) or answer.get("probe_version") != 1:
            raise ValueError("unsupported probe response")
        reported = answer["interpreter"]
        distributions = answer["distributions"]
        templates = answer["templates"]
        if not isinstance(reported, str) or not isinstance(distributions, list) or not isinstance(templates, list):
            raise ValueError("invalid probe response")
        versions = {_field(item, "name"): _field(item, "version") for item in distributions}
        paths = {_field(item, "name"): Path(_field(item, "path")) for item in templates}
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"Invalid project probe response from {interpreter}: {exc}") from exc
    return ProjectEnvironment(reported, versions, paths)


def inspected_environment(explicit: Path | None) -> ProjectEnvironment | None:
    """Probe a project when found; otherwise let callers use this CLI process."""
    interpreter = project_python(explicit)
    return inspect_project(interpreter) if interpreter is not None else None
