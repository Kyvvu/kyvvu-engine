# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Score aggregation strategies for kyvvu-engine.

Given a list of per-policy outcomes, these functions compute an aggregate
risk score and derive the recommended :class:`~kyvvu_engine.schemas.Action`.
"""

from __future__ import annotations

import logging

from kyvvu_engine.schemas import Action, EvalResult, PolicyResult

logger = logging.getLogger(__name__)

# Normalised weight per severity level.  ``critical`` maps to the maximum
# score of 1.0 so that a single critical violation always triggers ``block``.
SEVERITY_WEIGHTS: dict[str, float] = {
    "low": 0.25,
    "medium": 0.50,
    "high": 0.75,
    "critical": 1.0,
}


def _score_to_action(score: float) -> Action:
    """Map a normalised risk score to a recommended :class:`Action`.

    Args:
        score: Risk score in ``[0.0, 1.0]``.

    Returns:
        :attr:`Action.allow` when score is ``0.0``,
        :attr:`Action.block` when score is ``>= 1.0``,
        :attr:`Action.warn` for any value in between.
    """
    if score == 0.0:
        return Action.allow
    if score >= 1.0:
        return Action.block
    return Action.warn


def severity_effect(severity: str) -> Action:
    """Return the default aggregator's action for one violated severity."""
    return _score_to_action(SEVERITY_WEIGHTS.get(severity, 0.0))


def aggregate_max(results: list[PolicyResult]) -> EvalResult:
    """Aggregate by taking the maximum severity among all violations.

    Action thresholds:
    - ``risk_score == 0.0`` → :attr:`Action.allow`
    - ``0.0 < risk_score < 1.0`` → :attr:`Action.warn`
    - ``risk_score == 1.0`` → :attr:`Action.block`

    Args:
        results: Per-policy evaluation outcomes.

    Returns:
        :class:`EvalResult` with ``risk_score`` and ``action`` from worst violation.
    """
    violations = [r for r in results if r.violated]
    if not violations:
        return EvalResult(risk_score=0.0, action=Action.allow, policies=results)
    max_score = max(SEVERITY_WEIGHTS.get(v.severity, 0.0) for v in violations)
    return EvalResult(risk_score=max_score, action=_score_to_action(max_score), policies=results)


def aggregate_mean(results: list[PolicyResult]) -> EvalResult:
    """Aggregate by computing the mean severity across all violations.

    Args:
        results: Per-policy evaluation outcomes.

    Returns:
        :class:`EvalResult` with mean risk score.
    """
    violations = [r for r in results if r.violated]
    if not violations:
        return EvalResult(risk_score=0.0, action=Action.allow, policies=results)
    mean_score = sum(SEVERITY_WEIGHTS.get(v.severity, 0.0) for v in violations) / len(violations)
    return EvalResult(risk_score=mean_score, action=_score_to_action(mean_score), policies=results)


def aggregate_weighted_sum(
    results: list[PolicyResult], weights: dict[int | None, float]
) -> EvalResult:
    """Aggregate using caller-supplied per-policy weights.

    Args:
        results: Per-policy evaluation outcomes.
        weights: Dict mapping policy_id to a numeric weight.

    Returns:
        :class:`EvalResult` with weighted sum capped at 1.0.
    """
    violations = [r for r in results if r.violated]
    if not violations:
        return EvalResult(risk_score=0.0, action=Action.allow, policies=results)
    total: float = sum(
        weights.get(v.policy_id, SEVERITY_WEIGHTS.get(v.severity, 0.0))
        for v in violations
    )
    score = min(total, 1.0)
    return EvalResult(risk_score=score, action=_score_to_action(score), policies=results)
