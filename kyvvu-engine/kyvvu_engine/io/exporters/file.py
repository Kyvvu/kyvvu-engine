# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""File exporter — writes one JSON line per step to a JSONL file.

Each line is a *record*. Every line written today is a step: it carries
``kind`` (plus ``agent_id`` and ``task_id``). Consumers must ignore records of
a type they do not know -- in particular any line without ``kind`` -- so that
later versions can add record types (for example the signed audit-chain
checkpoints planned for 1.1) without breaking readers. Lines are strict JSON:
payloads are I-JSON and ``NaN``/``Infinity`` are never written.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from kyvvu_engine._ijson import dumps_ijson

logger = logging.getLogger(__name__)

class FileExporter:
    """Write steps as JSONL to a file, one record per line.

    Lines without ``kind`` are reserved for future record types; readers must
    skip them rather than fail.
    """

    #: Runs on the caller's thread: no network, so no reason to queue it.
    runs_inline: bool = True

    def __init__(self, path: str | Path) -> None:
        """Open the JSONL sink, creating parent directories as needed.

        Args:
            path: Destination file path. Steps are appended; parent
                directories are created if missing.
        """
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)

    def export_task(self, agent_id: str, task_id: str, steps: list[dict[str, Any]]) -> bool:
        """Append one JSON line per step to the file.

        Args:
            agent_id: Agent identifier (added to each line).
            task_id: Task identifier (added to each line).
            steps: List of step dicts to serialise.

        Returns:
            ``True`` when every line was written, ``False`` on an I/O error --
            an unwritable path or a full disk.
        """
        try:
            # Encode every line before writing any, so a batch with one
            # record that is not I-JSON is dropped whole, not half-written.
            lines = [
                dumps_ijson({"agent_id": agent_id, "task_id": task_id, **step})
                for step in steps
            ]
            with self._path.open("a", encoding="utf-8") as f:
                for line in lines:
                    f.write(line + "\n")
        except OSError as exc:
            logger.warning("FileExporter: could not write task %s: %s", task_id, exc)
            return False
        except (TypeError, ValueError) as exc:
            logger.warning("FileExporter: task %s has a step that is not I-JSON: %s", task_id, exc)
            return False
        return True

    def shutdown(self) -> None:
        """No-op — each export opens and closes the file itself."""
        pass
