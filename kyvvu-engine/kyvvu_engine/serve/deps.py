# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Dependency injection for the shared KyvvuRunner instance."""
from __future__ import annotations

from kyvvu_engine.io.runner import KyvvuRunner

_runner: KyvvuRunner | None = None


def set_runner(runner: KyvvuRunner) -> None:
    """Set the shared runner instance (called once at app startup)."""
    global _runner
    _runner = runner


def get_runner() -> KyvvuRunner:
    """Return the shared runner instance.

    Raises:
        RuntimeError: If ``set_runner()`` has not been called.
    """
    if _runner is None:
        raise RuntimeError("KyvvuRunner not initialised — call set_runner() first")
    return _runner
