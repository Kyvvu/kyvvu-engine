# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""RuleContext — context object passed to every rule evaluation function."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from kyvvu_engine.rules._helpers import _counts_for, _happened
from kyvvu_engine.schemas import AgentRecord, EvalContext


class RuleContext:
    """Context object passed to every rule evaluation function.

    Provides access to the task's step history (pre-fetched from the engine's
    internal :class:`~kyvvu_engine.path_tracker.PathTracker`) and agent
    metadata (pre-fetched from :class:`~kyvvu_engine.schemas.EvalContext`).

    No I/O occurs inside this class. All data is supplied at construction.

    Attributes:
        enforcement_point:
            When this evaluation runs (``"step_execution"`` |
            ``"agent_registration"``).
        agent_id:
            String identifier of the agent being evaluated.
        task_id:
            Identifier of the current task/execution run.
        current_step_id:
            Integer DB id of the step being evaluated (informational).
        now:
            The evaluation time, in UTC: the ``timestamp`` of the behavior being
            evaluated, which the engine passes in. ``None`` when there is
            no behavior, as at ``agent_registration``, where no registered rule
            reads the time. This class never reads the wall clock, so a verdict
            replays from the recorded behavior alone.
        hour:
            UTC hour of ``now``, or ``None`` when ``now`` is.
    """

    def __init__(
        self,
        context: EvalContext | None = None,
        enforcement_point: str = "",
        agent_id: str | None = None,
        task_id: str | None = None,
        current_step_id: int | None = None,
        task_history: list[Any] | None = None,
        agent: Any | None = None,
        user_id: int | None = None,
        policy_store: Any | None = None,
        now: datetime | None = None,
    ) -> None:
        """Build a context from pre-fetched data; performs no I/O.

        Args:
            context: Agent identity and execution metadata, when known.
            enforcement_point: The enforcement point being evaluated.
            agent_id: Agent identifier, used when *context* is ``None``.
            task_id: Task identifier, used when *context* is ``None``.
            current_step_id: Informational id of the step being evaluated.
            task_history: The task's rule history, oldest first.
            agent: A pre-seeded agent record, if any.
            user_id: Owning user id, used when *context* is ``None``.
            policy_store: Store holding pre-compiled policy parameters.
            now: The evaluated behavior's ``timestamp``. Must be
                timezone-aware; it is normalised to UTC. ``None`` leaves the
                context without an evaluation time.
        """
        self._eval_context = context
        self.enforcement_point = enforcement_point
        self.agent_id = context.agent_id if context else agent_id
        self.task_id = context.task_id if context else task_id
        self.current_step_id = current_step_id
        self._task_history = task_history
        self.now: datetime | None = now.astimezone(timezone.utc) if now is not None else None
        self.hour: int | None = self.now.hour if self.now is not None else None
        self._user_id = context.user_id if context else user_id
        self._policy_store = policy_store

        # Caches
        self._agent = agent
        self._all_steps: list[Any] | None = None
        self._previous_step: Any | None = None
        # Immutable history is shared by all rules in this one evaluation.
        # Memoize a complete matching scan, including a negative result.
        self._history_queries: dict[tuple[object, ...], bool] = {}

        # Side-channel for compound rules to report sub-results (Phase D).
        # Reset by the engine before each rule call; read after the call to
        # populate PolicyResult.violation_details.
        self.last_violation_details: dict[str, Any] | None = None

    def compiled_params(self, policy_id: int | None) -> dict[str, Any] | None:
        """Return pre-compiled regex data for *policy_id*, or ``None`` on miss."""
        if self._policy_store is None or policy_id is None:
            return None
        result: dict[str, Any] | None = self._policy_store.get_compiled(policy_id)
        return result

    def get_current_agent(self) -> Any | None:
        """Return the agent record for the current evaluation.

        Prefers the pre-seeded ``agent`` argument; falls back to constructing
        an :class:`~kyvvu_engine.schemas.AgentRecord` from ``EvalContext``.

        Returns:
            :class:`~kyvvu_engine.schemas.AgentRecord` or ``None``.
        """
        if self._agent is None and self._eval_context is not None:
            self._agent = AgentRecord(
                agent_id=self._eval_context.agent_id,
                name=self._eval_context.agent_name,
                purpose=self._eval_context.agent_purpose,
                owner_id=self._eval_context.agent_owner,
                declared_tools=self._eval_context.agent_allowed_tools,
                risk_classification=self._eval_context.risk_classification,
            )
        return self._agent

    @property
    def project_root(self) -> str | None:
        """Return the session/project root from ``EvalContext``, or ``None``.

        Populated by integrations that run inside a project tree (e.g.
        kyvvu-claude sets it from the session ``cwd``). Consumed by
        allowlist-containment rules such as ``path_within_root``. ``None`` when
        no project root is known.
        """
        if self._eval_context is not None:
            return self._eval_context.project_root
        return None

    def get_previous_step(self, required_kind: str | None = None) -> Any | None:
        """Return the most recent step in task history that happened, or ``None``.

        "Happened" is :func:`~kyvvu_engine.rules._helpers._happened`: open
        intents (no step number yet) and blocked, failed or abandoned
        outcomes are attempts, and are looked past. The last history entry
        is therefore not necessarily the previous step.

        Args:
            required_kind: The kind the calling rule requires of the step it
                is looking for, if any. When it is ``step.gate``, a gate that
                did not pass (pending, denied, or with no decision) is looked
                past as well, as :func:`~kyvvu_engine.rules._helpers._counts_for`
                defines.

        Returns:
            The matching history entry, or ``None`` when no step happened.
        """
        if required_kind is not None:
            return next(
                (s for s in reversed(self.get_all_steps_in_task()) if _counts_for(s, required_kind)),
                None,
            )
        if self._previous_step is None:
            self._previous_step = next(
                (s for s in reversed(self.get_all_steps_in_task()) if _happened(s)),
                None,
            )
        return self._previous_step

    def get_all_steps_in_task(self) -> list[Any]:
        """Return the full ordered step history for the current task."""
        if self._all_steps is None:
            self._all_steps = list(self._task_history) if self._task_history else []
        return self._all_steps

    def history_contains(
        self,
        query: tuple[object, ...],
        predicate: Callable[[Any], bool],
    ) -> bool:
        """Return whether immutable task history has a step satisfying *predicate*.

        The caller encodes all query parameters in *query*. Repeated policies
        in this evaluation share a completed scan without sharing verdicts or
        retaining history beyond the evaluation.
        """
        if query not in self._history_queries:
            self._history_queries[query] = any(predicate(step) for step in self.get_all_steps_in_task())
        return self._history_queries[query]

    def count_steps_of_kind(self, kind: str) -> int:
        """Count completed steps of the given kind.

        Args:
            kind: The action kind to count (e.g. ``"step.model"``).

        Returns:
            Count of matching steps in history.
        """
        return sum(1 for s in self.get_all_steps_in_task() if s.kind.value == kind)
