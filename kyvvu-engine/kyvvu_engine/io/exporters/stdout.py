# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Stdout exporter — prints task steps as JSON to stdout.

Each printed document is a record: today ``{"agent_id", "task_id", "steps"}``,
whose entries are steps (they carry ``kind``). Consumers must ignore entries
of a type they do not know (entries without ``kind``), so later versions can
add record types. Values are strict JSON: steps carry only I-JSON payloads,
and ``NaN``/``Infinity`` are never written.
"""

from __future__ import annotations

import sys
from typing import Any

from kyvvu_engine._ijson import dumps_ijson


class StdoutExporter:
    """Print steps as JSON to stdout."""

    #: Runs on the caller's thread: no network, so no reason to queue it.
    runs_inline: bool = True

    def export_task(self, agent_id: str, task_id: str, steps: list[dict[str, Any]]) -> bool:
        """Print the task and its steps as indented JSON to stdout.

        Args:
            agent_id: Agent identifier.
            task_id: Task identifier.
            steps: List of step dicts to serialise.

        Returns:
            ``True`` when the payload was written, ``False`` if stdout could
            not take it (a closed pipe, a full disk behind a redirect).
        """
        payload = {"agent_id": agent_id, "task_id": task_id, "steps": steps}
        try:
            print(dumps_ijson(payload, indent=2), file=sys.stdout, flush=True)
        except (OSError, ValueError, TypeError):  # TypeError/ValueError: not I-JSON
            return False
        return True

    def shutdown(self) -> None:
        """No-op — stdout requires no teardown."""
        pass
