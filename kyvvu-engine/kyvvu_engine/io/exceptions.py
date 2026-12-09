# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Public exceptions raised by KyvvuRunner."""
from __future__ import annotations

from typing import TYPE_CHECKING

# Defined below the engine so PolicyEngine can raise them without importing
# this package (which imports the runner); re-exported here, where they have
# always been importable from.
from kyvvu_engine.errors import (
    AgentBindingError,
    KyvvuConfigError,
    TaskClosedError,
    TaskStateError,
)

if TYPE_CHECKING:
    from kyvvu_engine.schemas import EvalResult


class KyvvuBlockedError(Exception):
    """Raised by ``KyvvuRunner.evaluate()`` when the engine returns ``Action.block``.

    For a ``step.*`` behavior the runner has already **recorded** the blocked
    step when this is raised (decision D1): ``result.recorded_seq`` is its
    ``seq`` and ``result.action_id`` its ``action_id``. The caller must not
    record it again; a second ``record()`` of that ``action_id`` is refused as
    a duplicate. ``recorded_seq`` is ``None`` for a blocked task boundary,
    which is not recorded.

    Attributes:
        result: The full :class:`~kyvvu_engine.schemas.EvalResult` that
            triggered the block.
        step_name: Name of the step that was blocked.
    """

    def __init__(self, result: EvalResult, step_name: str = "") -> None:
        """Retain the denying evaluation and format its user-facing step message."""
        from kyvvu_engine._decision import blocked_message

        self.result = result
        self.step_name = step_name
        super().__init__(blocked_message(result, step_name))


__all__ = [
    "AgentBindingError",
    "KyvvuBlockedError",
    "KyvvuConfigError",
    "TaskClosedError",
    "TaskStateError",
]
