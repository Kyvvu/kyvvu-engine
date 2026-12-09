# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""HTTP route handlers for kyvvu-serve.

One local sidecar serves one agent. These routes trust local callers to supply
their own agent IDs; they do not authenticate callers. With the platform as the
policy source, the one agent is the platform ``agent_id`` the policy set was
served for, and every route refuses another ``agent_id`` with 409:
none of the agent's own policies would apply to it, so evaluating it would be
a silent allow.

Task lifecycle
--------------
A task is opened by recording its ``task.start``. Until then only an
``/evaluate`` of that ``task.start`` is accepted for it; any other
``/evaluate`` or ``/record`` answers 409, as do a second ``task.start``, an
``/end_task`` for a task that was never opened, and any write into a task
already ended, closing (its ``task.end``/``task.error`` recorded) or
evicted. ``action_id`` is unique per (``agent_id``, ``task_id``); a duplicate
answers 422.

A blocked ``step.*`` behavior is recorded by ``/evaluate`` itself (decision
D1): the response carries ``blocked: true`` and the assigned
``recorded_seq``, and a later ``/record`` of that ``action_id`` answers 422.

Evaluation time
---------------
Time-based rules evaluate against ``intended.timestamp``, which the caller
records when it forms the intent. ``context`` has no ``now`` field, so a
``context.now`` answers 422 like any other unknown key. ``/evaluate`` answers
422, naming both times and the setting, when that timestamp is more than
``max_clock_skew_seconds`` (``KV_MAX_CLOCK_SKEW_SECONDS``) from this host's
clock; ``/record`` replays history and accepts any recorded time.
"""
from __future__ import annotations

import threading
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, field_validator

from kyvvu_engine._identifiers import check_agent_id, check_task_id
from kyvvu_engine.io.exceptions import (
    AgentBindingError,
    KyvvuBlockedError,
    KyvvuConfigError,
    TaskStateError,
)
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.schemas import (
    ActionKind,
    Behavior,
    EvalContext,
    PolicyStatus,
)
from kyvvu_engine.serve.deps import get_runner

router = APIRouter()

# Serialises the check-and-open of a task.start, so two concurrent
# ``task.start`` records for one task cannot both be accepted.
_start_lock = threading.Lock()


def _require_lifecycle(
    runner: KyvvuRunner,
    step: Behavior,
    context: EvalContext | None,
    *,
    recording: bool,
) -> None:
    """Refuse a write that does not fit the task lifecycle, with 409.

    A ``context`` naming another agent than the step is refused first, then
    an agent this server does not govern, so the agent mismatch, not
    the task state, is what the caller is told.

    Args:
        runner: The sidecar's runner.
        step: The intended or completed step.
        context: The request's context, when it has one.
        recording: Whether this is ``/record`` (``task.start`` then opens the
            task) rather than ``/evaluate``.
    """
    if context is not None and context.agent_id != step.agent_id:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Behavior agent_id {step.agent_id!r} differs from context "
                f"agent_id {context.agent_id!r}; one server governs one agent."
            ),
        )
    try:
        runner.check_agent(step.agent_id)
    except AgentBindingError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    task_id = step.task_id
    if runner.is_task_closed(task_id):
        raise HTTPException(
            status_code=409,
            detail=(
                f"task {task_id!r} is closing or has ended; only /end_task may "
                "follow a recorded task.end or task.error, and a task_id is never reused"
            ),
        )
    started = runner.is_task_open(task_id)
    if step.kind is ActionKind.task_start:
        if started:
            raise HTTPException(
                status_code=409,
                detail=f"task {task_id!r} is already open; a task is started once",
            )
    elif not started:
        raise HTTPException(
            status_code=409,
            detail=(
                f"task {task_id!r} is not open: record its task.start first "
                f"({'/record' if recording else '/evaluate'} of {step.kind.value!r})"
            ),
        )


# ---------------------------------------------------------------------------
# Request schemas
# ---------------------------------------------------------------------------


# Strict HTTP context validation: reject unknown context fields.
class ServeContext(EvalContext):
    """The ``context`` object of ``/evaluate`` and ``/register_agent``.

    Stricter than :class:`~kyvvu_engine.schemas.EvalContext`, which in-process
    callers build from typed code: over HTTP an unknown key is a 422 naming it
    (a misspelt ``agent_allowed_tool`` used to be dropped, so the tool
    allowlist saw nothing and the rule failed open), and ``environment`` and
    ``risk_classification`` must be one of the platform's enum values.
    """

    model_config = ConfigDict(extra="forbid")

    environment: Literal["development", "qa", "staging", "production"] = "development"
    risk_classification: (
        Literal["high", "limited", "minimal", "unacceptable", "unclassified"] | None
    ) = None

    @field_validator("agent_id", mode="after")
    @classmethod
    def _check_agent_id(cls, value: str) -> str:
        """Refuse an ``agent_id`` outside the identifier grammar (422)."""
        return check_agent_id(value)

    @field_validator("task_id", mode="after")
    @classmethod
    def _check_task_id(cls, value: str | None) -> str | None:
        """Refuse a ``task_id`` outside the identifier grammar (422)."""
        return None if value is None else check_task_id(value)


class EvaluateRequest(BaseModel):
    """Request body for ``POST /evaluate``.

    ``intended`` is a wire-level :class:`~kyvvu_engine.schemas.Behavior`.
    It forbids unknown fields, so a serialized ``Behavior`` round-trips as-is
    and requests containing any other key are rejected with 422.

    ``intended.action_id`` is optional (the server generates one) and unique
    per (``agent_id``, ``task_id``): reuse it only for the ``/record`` of this
    same step. ``meta`` keys starting with ``kyvvu.`` are reserved (422).
    """

    intended: Behavior
    context: ServeContext


class RegisterAgentRequest(BaseModel):
    agent_data: dict[str, Any]
    context: ServeContext


class RecordRequest(BaseModel):
    """Request body for ``POST /record``.

    ``step`` names the Behavior object, not its ordinal. The same strict-input
    rules as :class:`EvaluateRequest` apply to its fields. ``step.action_id``
    is unique per (``agent_id``, ``task_id``): it is the ``action_id`` the
    ``/evaluate`` of this step returned, or one not used before in the task.
    """

    step: Behavior
    context: ServeContext | None = None


class EndTaskRequest(BaseModel):
    """``agent_id`` lets the runner check task ownership before eviction.

    Both follow the identifier grammar of :class:`~kyvvu_engine.schemas.Behavior`
    (422 otherwise).
    """

    task_id: str
    agent_id: str

    @field_validator("task_id", mode="after")
    @classmethod
    def _check_task_id(cls, value: str) -> str:
        return check_task_id(value)

    @field_validator("agent_id", mode="after")
    @classmethod
    def _check_agent_id(cls, value: str) -> str:
        return check_agent_id(value)


class EvaluateResponse(BaseModel):
    """Response body for ``POST /evaluate`` and ``/register_agent``.

    ``recorded_seq`` is set when the server recorded the evaluated step
    itself: a blocked ``step.*`` behavior is recorded by ``/evaluate``
    (decision D1), and the caller must not ``/record`` it. Clients must
    ignore fields they do not know.
    """

    action: str
    risk_score: float
    policies: list[dict[str, Any]]
    action_id: str | None = None
    blocked: bool = False
    recorded_seq: int | None = None


class RecordResponse(BaseModel):
    seq: int
    task_id: str


class EndTaskResponse(BaseModel):
    status: str
    task_id: str


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/health")
def health(runner: KyvvuRunner = Depends(get_runner)) -> PolicyStatus:  # noqa: B008
    """Liveness probe — returns the runner's policy cache status."""
    return runner.policy_status()


@router.post("/evaluate")
def evaluate(
    req: EvaluateRequest,
    runner: KyvvuRunner = Depends(get_runner),  # noqa: B008
) -> EvaluateResponse:
    """Preflight evaluation for this sidecar's agent; another agent gets 409."""
    _require_lifecycle(runner, req.intended, req.context, recording=False)
    try:
        result = runner.evaluate(req.intended, req.context)
    except KyvvuBlockedError as exc:
        result = exc.result
        return EvaluateResponse(
            action=result.action.value,
            risk_score=result.risk_score,
            policies=[p.model_dump() for p in result.policies],
            action_id=result.action_id,
            blocked=True,
            recorded_seq=result.recorded_seq,
        )
    except (AgentBindingError, TaskStateError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except KyvvuConfigError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Policy engine not configured: {exc}. Set KV_API_KEY and KV_AGENT_KEY.",
        ) from exc
    return EvaluateResponse(
        action=result.action.value,
        risk_score=result.risk_score,
        policies=[p.model_dump() for p in result.policies],
        action_id=result.action_id,
        blocked=False,
    )


@router.post("/register_agent")
def register_agent(
    req: RegisterAgentRequest,
    runner: KyvvuRunner = Depends(get_runner),  # noqa: B008
) -> EvaluateResponse:
    """Evaluate agent-registration policies; an agent this server does not govern gets 409."""
    try:
        result = runner.evaluate_registration(req.agent_data, req.context)
    except AgentBindingError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except KyvvuBlockedError as exc:
        result = exc.result
        return EvaluateResponse(
            action=result.action.value,
            risk_score=result.risk_score,
            policies=[p.model_dump() for p in result.policies],
            blocked=True,
        )
    return EvaluateResponse(
        action=result.action.value,
        risk_score=result.risk_score,
        policies=[p.model_dump() for p in result.policies],
        blocked=False,
    )


@router.post("/record")
def record(
    req: RecordRequest,
    runner: KyvvuRunner = Depends(get_runner),  # noqa: B008
) -> RecordResponse:
    """Record a completed step for this sidecar's agent; another gets 409."""
    try:
        if req.step.kind is ActionKind.task_start:
            with _start_lock:
                _require_lifecycle(runner, req.step, req.context, recording=True)
                recorded = runner.record(req.step, context=req.context)
        else:
            _require_lifecycle(runner, req.step, req.context, recording=True)
            recorded = runner.record(req.step, context=req.context)
    except (AgentBindingError, TaskStateError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return RecordResponse(seq=recorded.seq or 0, task_id=recorded.task_id)


@router.post("/end_task")
def end_task(
    req: EndTaskRequest,
    runner: KyvvuRunner = Depends(get_runner),  # noqa: B008
) -> EndTaskResponse:
    """Close a task; a foreign agent ID or an unopened task gets 409."""
    if not runner.is_task_open(req.task_id):
        raise HTTPException(
            status_code=409,
            detail=f"task {req.task_id!r} is not open; nothing to end",
        )
    try:
        runner.end_task(req.task_id, agent_id=req.agent_id)
    except AgentBindingError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return EndTaskResponse(status="ok", task_id=req.task_id)
