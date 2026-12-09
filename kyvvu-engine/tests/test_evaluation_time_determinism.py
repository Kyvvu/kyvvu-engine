"""Time-based rules evaluate against the behavior's own timestamp.

``Behavior.timestamp``, recorded by the client when it forms the intent, is the
one time a time-based rule reads. ``EvalContext`` has no ``now`` field, and
``PolicyEngine`` reads no wall clock, so a decision replays from the recorded
behavior alone. These tests freeze the wall clock of every engine module to a
value of their own to prove it is not what the verdict depends on.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from pydantic import ValidationError

from kyvvu_engine import PolicyEngine
from kyvvu_engine.rules._context import RuleContext
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext

_AMSTERDAM = "Europe/Amsterdam"
# 10:00 and 23:40 in Amsterdam on a winter day (CET, UTC+1).
_TEN_LOCAL = datetime(2026, 1, 15, 9, 0, tzinfo=timezone.utc)
_TWENTY_THREE_FORTY_LOCAL = datetime(2026, 1, 15, 22, 40, tzinfo=timezone.utc)
# A third wall-clock value: 03:00 in Amsterdam, outside the window, so a rule
# that read it would block the 10:00 behavior.
_WALL_CLOCK = datetime(2026, 1, 15, 2, 0, tzinfo=timezone.utc)

_BUSINESS_HOURS = {
    "id": 1,
    "name": "Business hours",
    "enforcement_point": "step_execution",
    "rule_type": "working_hours_only",
    "params": {"start_hour": 9, "end_hour": 17, "timezone": _AMSTERDAM},
    "severity": "critical",
}
_NAMED_STEP = {
    "id": 2,
    "name": "Named step",
    "enforcement_point": "step_execution",
    "rule_type": "field_not_empty",
    "params": {"field": "step_name"},
    "severity": "high",
}


def _engine_modules() -> list[Any]:
    """Return every loaded engine module that binds the ``datetime`` class.

    ``kyvvu_engine.logging`` is left out: its JSON formatter stamps log lines,
    which is output, not evaluation.
    """
    return [
        module for name, module in sorted(sys.modules.items())
        if (name == "kyvvu_engine" or name.startswith("kyvvu_engine."))
        and name != "kyvvu_engine.logging"
        and isinstance(getattr(module, "datetime", None), type)
        and issubclass(module.datetime, datetime)
    ]


def _install_clock(monkeypatch: pytest.MonkeyPatch, now: Callable[[], datetime]) -> None:
    """Replace the wall clock every engine module reads with *now*."""

    class _Clock(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:  # type: ignore[override]
            value = now()
            return value if tz is None else value.astimezone(tz)

        @classmethod
        def utcnow(cls) -> datetime:  # type: ignore[override]
            return now().replace(tzinfo=None)

    modules = _engine_modules()
    assert modules, "expected at least one engine module to bind datetime"
    for module in modules:
        monkeypatch.setattr(module, "datetime", _Clock)


@pytest.fixture
def frozen_wall_clock(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[datetime], None]]:
    """Freeze the engine's wall clock; call the fixture to set its value."""

    def _freeze(value: datetime) -> None:
        _install_clock(monkeypatch, lambda: value)

    _freeze(_WALL_CLOCK)
    yield _freeze


def _behavior(timestamp: datetime) -> Behavior:
    return Behavior(
        agent_id="agent-clock",
        task_id="task-clock",
        timestamp=timestamp,
        kind=ActionKind.step_model,
        step_name="summarize",
    )


def _context() -> EvalContext:
    return EvalContext(agent_id="agent-clock", task_id="task-clock")


def _engine() -> PolicyEngine:
    engine = PolicyEngine()
    engine.load_policies([_BUSINESS_HOURS, _NAMED_STEP])
    return engine


def test_eval_context_refuses_now() -> None:
    with pytest.raises(ValidationError, match="now"):
        EvalContext(agent_id="agent-clock", now=_WALL_CLOCK)  # type: ignore[call-arg]
    assert "now" not in EvalContext.model_fields


@pytest.mark.usefixtures("frozen_wall_clock")
def test_working_hours_reads_the_behaviour_timestamp_not_the_wall_clock() -> None:
    engine = _engine()

    inside = engine.evaluate(_behavior(_TEN_LOCAL), _context())
    outside = engine.evaluate(_behavior(_TWENTY_THREE_FORTY_LOCAL), _context())

    assert inside.action == Action.allow
    assert [(policy.name, policy.violated) for policy in inside.policies] == [
        ("Business hours", False),
        ("Named step", False),
    ]
    assert outside.action == Action.block
    assert [(policy.name, policy.violated) for policy in outside.policies] == [
        ("Business hours", True),
        ("Named step", False),
    ]


def test_verdict_is_unchanged_across_two_wall_clock_values(
    frozen_wall_clock: Callable[[datetime], None],
) -> None:
    results = []
    for wall in (_WALL_CLOCK, _WALL_CLOCK + timedelta(hours=12)):
        frozen_wall_clock(wall)
        engine = _engine()
        results.append((
            engine.evaluate(_behavior(_TEN_LOCAL), _context()),
            engine.evaluate(_behavior(_TWENTY_THREE_FORTY_LOCAL), _context()),
        ))

    assert results[0] == results[1]
    assert [result.action for result in results[0]] == [Action.allow, Action.block]


def test_policy_engine_evaluation_never_reads_the_wall_clock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine = _engine()
    intended = _behavior(_TEN_LOCAL)
    registration_policy = {
        "id": 3,
        "name": "Purpose",
        "enforcement_point": "agent_registration",
        "rule_type": "field_not_empty",
        "params": {"field": "purpose"},
        "severity": "high",
    }
    engine.load_policies([_BUSINESS_HOURS, _NAMED_STEP, registration_policy])

    def _refuse() -> datetime:
        raise AssertionError("PolicyEngine read the wall clock during evaluation")

    _install_clock(monkeypatch, _refuse)

    assert engine.evaluate(intended, _context()).action == Action.allow
    assert engine.evaluate_registration({"purpose": "summarise"}, _context()).action == Action.allow


def test_a_replay_of_recorded_behaviours_reaches_the_same_verdict(
    frozen_wall_clock: Callable[[datetime], None],
) -> None:
    recorded = [_behavior(_TEN_LOCAL), _behavior(_TWENTY_THREE_FORTY_LOCAL)]
    original = [_engine().evaluate(step, _context()) for step in recorded]

    # Replay much later, on a different clock, from the recorded behaviors.
    frozen_wall_clock(_WALL_CLOCK + timedelta(days=400))
    fresh = _engine()
    replayed = [fresh.evaluate(step, _context()) for step in recorded]

    assert replayed == original


def test_rule_context_takes_its_time_from_the_supplied_timestamp() -> None:
    offset = timezone(timedelta(hours=2))
    context = RuleContext(now=datetime(2026, 6, 1, 12, 30, tzinfo=offset))

    assert context.now == datetime(2026, 6, 1, 10, 30, tzinfo=timezone.utc)
    assert context.now.tzinfo == timezone.utc
    assert context.hour == 10


def test_rule_context_without_a_timestamp_has_no_time_and_reads_no_clock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _refuse() -> datetime:
        raise AssertionError("RuleContext read the wall clock")

    _install_clock(monkeypatch, _refuse)
    context = RuleContext(enforcement_point="agent_registration")

    assert context.now is None
    assert context.hour is None


def test_working_hours_without_an_evaluation_time_fails_closed() -> None:
    from kyvvu_engine.rules._registry import PolicyRule
    from kyvvu_engine.views import RuleView

    rule = PolicyRule.get_rule_function("working_hours_only")
    view = RuleView.from_behavior(_behavior(_TEN_LOCAL))

    with pytest.raises(ValueError, match="timestamp"):
        rule(view, {"start_hour": 0, "end_hour": 23}, RuleContext(enforcement_point="step_execution"))
