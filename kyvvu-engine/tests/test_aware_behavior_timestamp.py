"""Behavior timestamps identify an instant at construction."""

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from kyvvu_engine.schemas import ActionKind, Behavior


def test_behavior_defaults_to_an_aware_emission_time() -> None:
    behavior = Behavior(
        agent_id="agent", task_id="task", kind=ActionKind.task_start, step_name="start",
    )
    assert behavior.timestamp.tzinfo is not None
    assert behavior.timestamp.utcoffset() is not None


@pytest.mark.parametrize(
    "timestamp",
    [datetime(2026, 10, 13, 10, 0), "2026-10-13T10:00:00"],
    ids=["datetime", "iso-string"],
)
def test_behavior_rejects_a_timestamp_without_an_offset(timestamp: datetime | str) -> None:
    with pytest.raises(ValidationError) as error:
        Behavior(
            agent_id="agent", task_id="task", kind=ActionKind.task_start,
            step_name="start", timestamp=timestamp,
        )
    assert error.value.errors()[0]["loc"] == ("timestamp",)


def test_behavior_accepts_an_explicit_offset() -> None:
    behavior = Behavior(
        agent_id="agent", task_id="task", kind=ActionKind.task_start,
        step_name="start", timestamp=datetime(2026, 10, 13, 10, 0, tzinfo=timezone.utc),
    )
    assert behavior.timestamp.utcoffset() is not None
