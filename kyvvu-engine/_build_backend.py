"""Setuptools adapter that preserves source provenance in wheels and sdists.

Canonical source; scripts/sync-build-backend.py vendors this file into each
distribution so source archives build without the monorepo or another package.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path
from typing import Any

PROJECTS = ("kyvvu-engine", "kyvvu-cli")


def read_versions(source: Path) -> dict[str, str]:
    versions = {}
    for line in source.read_text().splitlines():
        declaration = line.partition("#")[0].strip()
        if not declaration:
            continue
        match = re.fullmatch(r"([A-Z][A-Z0-9_]*)=(.*)", declaration)
        if not match or match[1] in versions:
            raise ValueError(f"Invalid or duplicate VERSIONS declaration: {declaration}")
        versions[match[1]] = match[2].strip()
    return versions


def checkout_metadata(project: Path) -> dict[str, Any] | None:
    git = shutil.which("git")
    if git is None:
        return None
    try:
        repository = subprocess.check_output(  # noqa: S603 - resolved executable; fixed arguments
            [git, "rev-parse", "--show-toplevel"], cwd=project, text=True, stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return None
    root = Path(repository)
    if root != project.parent or not (root / "VERSIONS").is_file():
        return None
    tracked = subprocess.run(  # noqa: S603 - resolved executable; path follows --
        [git, "ls-files", "--error-unmatch", "--", f"{project.name}/pyproject.toml"],
        cwd=root, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if tracked.returncode:
        return None
    commit = subprocess.check_output([git, "rev-parse", "HEAD"], cwd=root, text=True).strip()  # noqa: S603
    return {"commit": commit, "versions": read_versions(root / "VERSIONS")}


def validate_metadata(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or not isinstance(value.get("commit"), str):
        raise TypeError("Build provenance must name its source commit")
    if not re.fullmatch(r"[0-9a-f]{40}", value["commit"]):
        raise ValueError("Build provenance needs a full 40-character commit SHA")
    versions = value.get("versions")
    if not isinstance(versions, dict) or not {"ENGINE_VERSION", "SDK_VERSION"} <= versions.keys():
        raise ValueError("Build provenance is missing its VERSIONS snapshot")
    if not all(isinstance(key, str) and isinstance(item, str) for key, item in versions.items()):
        raise ValueError("Build provenance versions must be strings")
    return value


def capture_metadata(project: Path) -> Path:
    project = project.resolve()
    config = tomllib.loads((project / "pyproject.toml").read_text())
    module = config["tool"]["setuptools"]["dynamic"]["version"]["attr"].split(".")[0]
    destination = project / module / "_build_info.json"
    metadata = checkout_metadata(project)
    if metadata is None:
        if not destination.is_file():
            raise RuntimeError("Source provenance is unavailable; build from a Git checkout or a prepared sdist")
        metadata = json.loads(destination.read_text())
    payload = json.dumps(validate_metadata(metadata), indent=2, sort_keys=True) + "\n"
    if destination.is_file() and destination.read_text() == payload:
        return destination
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=destination.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(payload)
        temporary.chmod(0o644)
        os.replace(temporary, destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return destination


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    from setuptools import build_meta

    capture_metadata(Path(__file__).parent)
    # Concurrent builds must not share setuptools' build/lib or bdist staging.
    with tempfile.TemporaryDirectory(prefix="kyvvu-build-") as build_directory:
        settings = dict(config_settings or {})
        options = settings.get("--build-option") or []
        if isinstance(options, str):
            options = shlex.split(options)
        settings["--build-option"] = [*options, "build", "--build-base", build_directory]
        return build_meta.build_wheel(wheel_directory, settings, metadata_directory)


def build_sdist(sdist_directory, config_settings=None):
    from setuptools import build_meta

    capture_metadata(Path(__file__).parent)
    return build_meta.build_sdist(sdist_directory, config_settings)


def build_editable(wheel_directory, config_settings=None, metadata_directory=None):
    from setuptools import build_meta

    capture_metadata(Path(__file__).parent)
    return build_meta.build_editable(wheel_directory, config_settings, metadata_directory)


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    from setuptools import build_meta

    return getattr(build_meta, name)
