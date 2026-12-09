# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Per-task completed history and open preflight intents.

Rule history contains completed steps in completion order, followed by open
intents in evaluation order. Recorded steps (completed, failed, blocked)
receive a seq that is strictly increasing per task and may have gaps; open
intents do not.

Thread safety
-------------
A single :class:`threading.Lock` guards all reads and writes. The runner also
serializes evaluation, intent registration and recording for each task. Direct
engine callers must order those operations themselves.

Design invariants
-----------------
- No SQLAlchemy, FastAPI, or httpx imports.
- Zero I/O; all state is in-process.
- ``record()`` assigns ``seq``. The contract is only that ``seq`` orders a
  task's recorded steps: strictly increasing per (agent_id, task_id), assigned
  by the recording client. Consumers must not assume it is contiguous, starts
  at a particular value, or reflects wall-clock order; a value supplied by the
  caller may be ignored. (This implementation happens to count from 1.)
- ``action_id`` is unique per (agent_id, task_id). The one legal reuse is
  pairing an intent with its own completion: ``register_intent()`` refuses an
  ``action_id`` that is already open or settled in the task, and ``record()``
  refuses one that is already settled.
"""

from __future__ import annotations

import threading

from kyvvu_engine.schemas import Behavior


class PathTracker:
    """Thread-safe in-memory store of completed steps and open intents per task.

    Lifecycle per task:
    1. ``register_intent()`` makes an allowed step visible to policy rules.
    2. ``record()`` settles its intent and appends the completed step.
    3. ``end_task()`` evicts both lists when the task completes.

    Tasks that never receive ``end_task()`` (e.g., crashed agents) accumulate
    indefinitely. Production deployments should call ``end_task()`` from a
    cleanup hook or from the decorator integration's task-end callback.
    """

    def __init__(self) -> None:
        self._history: dict[str, list[Behavior]] = {}
        self._open_intents: dict[str, dict[str, Behavior]] = {}
        # action_ids already recorded per task, so a duplicate is refused.
        self._settled: dict[str, set[str]] = {}
        self._lock = threading.Lock()

    def action_id_in_use(self, task_id: str, action_id: str) -> bool:
        """Whether *action_id* is already open or settled in *task_id*."""
        with self._lock:
            return self._in_use_locked(task_id, action_id)

    def _in_use_locked(self, task_id: str, action_id: str) -> bool:
        return action_id in self._open_intents.get(task_id, {}) or action_id in self._settled.get(
            task_id, ()
        )

    def register_intent(self, intended: Behavior) -> None:
        """Keep an allowed step visible until its outcome is recorded.

        Raises:
            ValueError: If the intent has no ``task_id`` or ``action_id``, or
                its ``action_id`` is already open or settled in the task.
        """
        if not intended.task_id or not intended.action_id:
            raise ValueError("intent requires task_id and action_id")
        with self._lock:
            if self._in_use_locked(intended.task_id, intended.action_id):
                raise ValueError(
                    f"action_id {intended.action_id!r} is already used in task "
                    f"{intended.task_id!r}; an action_id is unique per (agent_id, task_id)"
                )
            self._open_intents.setdefault(intended.task_id, {})[intended.action_id] = (
                intended.model_copy(update={"seq": None})
            )

    def record(self, step: Behavior) -> Behavior:
        """Append a completed step to the task's history.

        Assigns ``seq`` (see the module docstring for what callers may rely
        on) and returns the updated Behavior. Use the returned object to
        obtain the assigned value; a ``seq`` on *step* is ignored.

        Args:
            step: A completed Behavior. ``output`` should be set by now, but
                the tracker does not enforce this.

        Returns:
            The same Behavior with ``seq`` assigned.

        Raises:
            ValueError: If ``task_id`` is empty, or ``action_id`` was already
                recorded in the task. Recording the completion of an open
                intent with the same ``action_id`` is the one legal reuse.
        """
        if not step.task_id:
            raise ValueError("step.task_id must be a non-empty string")
        with self._lock:
            if step.action_id:
                settled = self._settled.setdefault(step.task_id, set())
                if step.action_id in settled:
                    raise ValueError(
                        f"action_id {step.action_id!r} was already recorded in task "
                        f"{step.task_id!r}; an action_id is unique per (agent_id, task_id)"
                    )
                open_intents = self._open_intents.get(step.task_id)
                if open_intents is not None:
                    open_intents.pop(step.action_id, None)
                    if not open_intents:
                        del self._open_intents[step.task_id]
                settled.add(step.action_id)
            history = self._history.setdefault(step.task_id, [])
            assigned_seq = len(history) + 1
            recorded = step.model_copy(update={"seq": assigned_seq})
            history.append(recorded)
            return recorded

    def get_history(self, task_id: str) -> list[Behavior]:
        """Return a snapshot of completed steps for *task_id*, oldest first.

        Returns an empty list for unknown task IDs.

        Args:
            task_id: The task whose history to retrieve.

        Returns:
            Ordered list of completed Behavior objects (immutable snapshot).
        """
        with self._lock:
            return list(self._history.get(task_id, []))

    def get_rule_history(self, task_id: str) -> list[Behavior]:
        """Return completed steps followed by open intents for policy rules."""
        with self._lock:
            return [
                *self._history.get(task_id, []),
                *self._open_intents.get(task_id, {}).values(),
            ]

    def get_open_intents(self, task_id: str) -> list[Behavior]:
        """Return open intents in evaluation order for task-end settlement."""
        with self._lock:
            return list(self._open_intents.get(task_id, {}).values())

    def get_previous(self, task_id: str) -> Behavior | None:
        """Return the most recently recorded step for *task_id*, or ``None``.

        Args:
            task_id: The task to query.

        Returns:
            The last recorded Behavior, or ``None`` if history is empty.
        """
        with self._lock:
            history = self._history.get(task_id, [])
            return history[-1] if history else None

    def end_task(self, task_id: str) -> None:
        """Evict all history for *task_id* from memory.

        Call when a task completes (``task.end`` or ``task.error``). Safe to
        call for unknown task IDs (no-op).

        Args:
            task_id: The task to evict.
        """
        with self._lock:
            self._history.pop(task_id, None)
            self._open_intents.pop(task_id, None)
            self._settled.pop(task_id, None)

    def active_task_ids(self) -> list[str]:
        """Return the list of task IDs currently tracked.

        Useful for diagnostics and health checks.

        Returns:
            Snapshot list of task ID strings.
        """
        with self._lock:
            return list(dict.fromkeys([*self._history, *self._open_intents]))
