# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Callback exporter — delegates to a user-provided function."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)

class CallbackExporter:
    """Delegate export to a caller-provided function."""

    #: Runs on the caller's thread: no network, so no reason to queue it.
    runs_inline: bool = True

    def __init__(self, fn: Callable[[str, str, list[dict[str, Any]]], None]) -> None:
        """Store the user callback invoked for every exported batch.

        Args:
            fn: Callable receiving ``(agent_id, task_id, steps)`` for each
                batch of a task's steps. A task may be delivered in several
                batches, and is delivered at the latest by ``end_task()``.
                ``steps`` has the same shape as the runner's
                ``_build_step_dicts`` output.
        """
        self._fn = fn

    def export_task(self, agent_id: str, task_id: str, steps: list[dict[str, Any]]) -> bool:
        """Forward a batch of a task's steps to the user callback.

        A task may be delivered in several batches, and is delivered at the
        latest by ``end_task()``.

        Args:
            agent_id: Agent identifier.
            task_id: Task identifier.
            steps: List of step dicts to export.

        Returns:
            ``True`` when the callback returned, ``False`` when it raised. A
            user callback that throws has not taken delivery, and saying
            otherwise would let a caller discard the only copy.
        """
        try:
            self._fn(agent_id, task_id, steps)
        except Exception as exc:  # noqa: BLE001 — a sink must not break its caller
            logger.warning("CallbackExporter: callback raised for task %s: %s", task_id, exc)
            return False
        return True

    def shutdown(self) -> None:
        """No-op — the callback owns any resources it allocates."""
        pass
