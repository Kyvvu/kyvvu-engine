# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The decision record and the one shape of a blocked step.

:func:`eval_record` builds ``meta["kyvvu.eval"]`` from an
:class:`~kyvvu_engine.schemas.EvalResult`; :func:`blocked_step` builds the
recorded form of a blocked ``step.*`` behavior. Both are used by
``KyvvuRunner`` and ``PolicyEngine.evaluate_and_record()``, so every surface
that records a block (decision D1) records the same thing.
"""

from __future__ import annotations

from typing import Any

from kyvvu_engine.schemas import TASK_BOUNDARY_KINDS, ActionKind, Behavior, EvalResult

#: Longest ``output.error`` a blocked step carries; the rest is cut with a
#: marker. Matches the decorator integration's capture limit for strings.
_MAX_ERROR_LENGTH = 2000


def policy_label(name: str, manifest_name: str | None) -> str:
    """Name a policy the way a person can tell it apart from its namesakes.

    A policy is identified by its source and its name: two manifests on
    one agent may both carry "Agent must have a documented purpose", so the
    name alone reads "X; X" when both fire.

    Args:
        name: The policy's name.
        manifest_name: Its source manifest's name, when it has one.

    Returns:
        ``<name> (manifest <manifest>)``, or just the name for a policy with
        no manifest.
    """
    return f"{name} (manifest {manifest_name})" if manifest_name else name


def blocked_message(result: EvalResult, step_name: str = "") -> str:
    """The text of a block: the same as ``str(KyvvuBlockedError(...))``.

    Args:
        result: The blocking evaluation.
        step_name: The blocked step's name, when known.

    Returns:
        ``Step '<name>' blocked (risk_score=1.00): <policy>; <policy>``, each
        policy qualified by its manifest when it came from one.
    """
    violated = [p for p in result.policies if p.violated]
    reasons = (
        "; ".join(policy_label(p.name, p.manifest_name) for p in violated)
        if violated else "policy violation"
    )
    return (
        f"Step{' ' + repr(step_name) if step_name else ''} blocked "
        f"(risk_score={result.risk_score:.2f}): {reasons}"
    )


def eval_record(result: EvalResult) -> dict[str, Any]:
    """Build the ``meta["kyvvu.eval"]`` decision record for *result*.

    Args:
        result: The evaluation whose decision is recorded.

    Returns:
        ``{"action", "risk_score", "policies": [...]}``; each policy carries
        ``name``, ``rule_type``, ``severity``, ``violated`` and, when set,
        ``policy_id``, ``manifest_id``, ``manifest_name`` and (when violated)
        ``violation_details``.
    """
    return {
        "action": result.action.value,
        "risk_score": result.risk_score,
        "policies": [
            {
                "name": p.name,
                "rule_type": p.rule_type,
                "severity": p.severity,
                "violated": p.violated,
                **({"policy_id": p.policy_id} if p.policy_id is not None else {}),
                **({"manifest_id": p.manifest_id} if p.manifest_id is not None else {}),
                **({"manifest_name": p.manifest_name} if p.manifest_name is not None else {}),
                **(
                    {"violation_details": p.violation_details}
                    if p.violated and p.violation_details else {}
                ),
            }
            for p in result.policies
        ],
    }


def blocked_step(intended: Behavior, result: EvalResult) -> Behavior:
    """Return *intended* in the one shape a blocked step is recorded in.

    The step keeps every field of *intended* and gains:

    - ``action_id``: the evaluation's (``result.action_id``), falling back to
      the intended step's own;
    - ``output``: ``{"status": "blocked", "error": <message>}``, plus
      ``"decision": "deny"`` on a ``step.gate`` (a denied gate never
      satisfies ``step_requires_gate``). The message is the
      :class:`~kyvvu_engine.io.exceptions.KyvvuBlockedError` text, cut at
      2000 characters.

    ``KyvvuRunner.evaluate()`` and ``PolicyEngine.evaluate_and_record()``
    record this themselves, with ``meta["kyvvu.eval"]``; a caller uses the
    builder only to keep its own copy of the step (a session file, say) in
    the same shape. It does not record anything.

    Args:
        intended: The blocked ``step.*`` behavior.
        result: Its blocking evaluation.

    Returns:
        A new :class:`~kyvvu_engine.schemas.Behavior`.

    Raises:
        ValueError: If *intended* is a task boundary. How a blocked boundary
            is represented is not part of the 1.0 contract.
    """
    if intended.kind in TASK_BOUNDARY_KINDS:
        raise ValueError(
            f"{intended.kind.value} is a task boundary; a blocked boundary is not recorded as a step"
        )
    message = blocked_message(result, intended.step_name)
    if len(message) > _MAX_ERROR_LENGTH:
        message = message[:_MAX_ERROR_LENGTH] + "...[truncated]"
    output: dict[str, Any] = {"status": "blocked", "error": message}
    if intended.kind is ActionKind.step_gate:
        output["decision"] = "deny"
    return intended.model_copy(
        update={"action_id": result.action_id or intended.action_id, "output": output}
    )
