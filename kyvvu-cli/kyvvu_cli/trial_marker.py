# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Read the local trial marker written by the decorator's CLI plugin.

The CLI can report this optional local record without depending on the
integration that writes it. The writer and deletion command live in kyvvu.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional


# Same directory as the CLI's config.toml, and for the same reason: one place a
# user can inspect or delete. Module-level so tests can redirect it, matching
# ``kyvvu_cli.config``.
_MARKER_DIR = Path.home() / ".kyvvu"
_MARKER_FILE = _MARKER_DIR / "try-marker.json"

# Bumped only if the shape changes incompatibly. A reader that does not
# recognise the version must treat the marker as absent rather than guess.
MARKER_SCHEMA_VERSION = 1

# The one-line invitation printed when a run was *not* recorded. Stated as a
# constant so the CLI and its tests cannot drift on the wording of the only
# place the user is asked.
OPT_IN_HINT = (
    "No trial record was written. Pass --record-trial to keep a local note "
    "of this run (opt-in, stays on this machine, sent nowhere); "
    "--forget-trial deletes it."
)


def marker_path() -> Path:
    """Return the marker's path. Indirection so tests can redirect it."""
    return _MARKER_FILE


def read_marker() -> Optional[Dict[str, Any]]:
    """Return the recorded marker, or ``None`` when there is nothing to read.

    Never raises. A missing file, an unreadable one, malformed JSON, a
    non-object payload and an unrecognised schema version all read as "no
    marker": this is an optional breadcrumb, and no caller should have to
    guard a read of it.

    Returns:
        The marker dict, or ``None``.
    """
    try:
        raw = _MARKER_FILE.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    if data.get("schema") != MARKER_SCHEMA_VERSION:
        return None
    return data


__all__ = ["MARKER_SCHEMA_VERSION", "OPT_IN_HINT", "marker_path", "read_marker"]
