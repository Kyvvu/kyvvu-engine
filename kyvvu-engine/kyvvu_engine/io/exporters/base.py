# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Exporter protocol definition."""

from __future__ import annotations

from typing import Any, Protocol


class Exporter(Protocol):
    """Protocol for log exporters."""

    def export_task(
        self,
        agent_id: str,
        task_id: str,
        steps: list[dict[str, Any]],
    ) -> bool:
        """Export a batch of a task's steps, and say whether it worked.

        A task may be delivered in several batches, and is delivered at the
        latest by ``end_task()``.

        Exporters do not raise on a failed export -- a telemetry sink must not
        take the caller down with it -- which used to mean a caller could not
        tell an accepted batch from one that vanished into a network error. A
        caller holding the only copy of an audit trail needs to know: releasing
        it on a silent failure is how the trail is lost.

        Args:
            agent_id: Agent identifier.
            task_id: Task identifier.
            steps: List of step dicts (same shape as _build_step_dicts output).

        Returns:
            ``True`` when the steps reached their destination, ``False`` when
            they did not. An exporter written against the older contract
            returns ``None``; callers must treat that as success rather than
            failure, or every third-party exporter starts reporting loss.
        """
        ...

    def shutdown(self) -> None:
        """Clean up resources (close files, flush buffers, etc.)."""
        ...
