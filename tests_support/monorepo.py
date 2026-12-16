"""Checks that compare the engine or CLI with files only the source repository carries.

Tests marked ``monorepo`` read the documentation site, the API or the CI
configuration. They run in the source repository, where a missing file still fails
them, and are skipped in the public kyvvu-engine repository, which is exported
without those files (scripts/export-engine.py).
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
MARKER = "monorepo"


def skip_outside_monorepo(items: Iterable[Any], root: Path = ROOT) -> None:
    """Skip the ``monorepo`` tests unless ``root`` is the source repository."""
    if (root / "kyvvu-api").is_dir():
        return
    skip = pytest.mark.skip(reason="needs files from the source repository")
    for item in items:
        if MARKER in item.keywords:
            item.add_marker(skip)
