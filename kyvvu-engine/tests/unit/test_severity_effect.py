"""The published policy effect follows the default maximum-severity aggregator."""

import pytest

import kyvvu_engine
from kyvvu_engine import aggregation
from kyvvu_engine.schemas import Action, PolicyResult


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        ("low", Action.warn),
        ("medium", Action.warn),
        ("high", Action.warn),
        ("critical", Action.block),
    ],
)
def test_each_severity_effect_matches_a_single_violation_under_aggregate_max(
    severity: str, expected: Action
) -> None:
    violation = PolicyResult(
        policy_id=1, name="check", severity=severity, violated=True
    )

    effect = aggregation.severity_effect(severity)

    assert effect == expected
    assert effect == aggregation.aggregate_max([violation]).action
    assert effect == aggregation.aggregate_max([violation] * 20).action


def test_severity_effect_is_exported_from_the_engine_package() -> None:
    assert kyvvu_engine.severity_effect is aggregation.severity_effect
