"""Bound rule work by counting history-element visits, without a clock."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any

import pytest

from kyvvu_engine import PolicyRule
from kyvvu_engine.rules import RuleContext
from kyvvu_engine.schemas import ActionKind, Behavior, EvalContext, Verb
from kyvvu_engine.views import RuleView

_NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
_HISTORY_RULES = frozenset({
    "execution_max_steps",
    "max_consecutive_same_type",
    "usage_budget",
    "step_directly_preceded_by",
    "step_requires_predecessor",
    "step_preceded_by_without_intervening",
    "step_requires_dedicated_predecessor",
    "step_requires_gate",
    "sequence_forbidden",
    "step_not_after",
    "history_contains",
    "conditional_successor_required",
    "tainted_path_block",
})


class _VisitCounter:
    def __init__(self) -> None:
        self.visits = 0


class _ObservedValue(str):
    """Count comparisons after a rule materializes kind values into a list."""

    def __new__(cls, value: str, counter: _VisitCounter) -> _ObservedValue:
        instance = str.__new__(cls, value)
        instance._counter = counter
        return instance

    def __eq__(self, other: object) -> bool:
        self._counter.visits += 1
        return str.__eq__(self, other)

    __hash__ = str.__hash__


class _ObservedEnum:
    def __init__(self, value: ActionKind | Verb, counter: _VisitCounter) -> None:
        self._enum = value
        self._counter = counter

    @property
    def value(self) -> _ObservedValue:
        self._counter.visits += 1
        return _ObservedValue(self._enum.value, self._counter)


class _ObservedStep:
    """Count reads of a history element after the context copies the list."""

    def __init__(self, step: Behavior, counter: _VisitCounter) -> None:
        self._step = step
        self._counter = counter

    def __getattr__(self, name: str) -> Any:
        self._counter.visits += 1
        value = getattr(self._step, name)
        if name in {"kind", "verb"} and value is not None:
            return _ObservedEnum(value, self._counter)
        return value

    def __eq__(self, other: object) -> bool:
        self._counter.visits += 1
        if isinstance(other, _ObservedStep):
            return self._step == other._step
        return False


class _ObservedHistory(list[_ObservedStep]):
    """Count scans, indexing, reversal, slices and native list scans."""

    def __init__(self, steps: list[_ObservedStep], counter: _VisitCounter) -> None:
        super().__init__(steps)
        self._counter = counter

    def __iter__(self) -> Iterator[_ObservedStep]:
        for step in super().__iter__():
            self._counter.visits += 1
            yield step

    def __reversed__(self) -> Iterator[_ObservedStep]:
        for step in super().__reversed__():
            self._counter.visits += 1
            yield step

    def __getitem__(self, index: int | slice) -> _ObservedStep | _ObservedHistory:
        selected = super().__getitem__(index)
        if isinstance(index, slice):
            self._counter.visits += len(selected)
            return _ObservedHistory(selected, self._counter)
        self._counter.visits += 1
        return selected

    def count(self, value: _ObservedStep) -> int:
        self._counter.visits += len(self)
        return super().count(value)


class _ObservedRuleContext(RuleContext):
    """Keep the context's copied history instrumented for later rule reads."""

    def __init__(self, *, counter: _VisitCounter, history: _ObservedHistory) -> None:
        super().__init__(
            context=EvalContext(agent_id="agent", task_id="task", project_root="/workspace"),
            enforcement_point="step_execution",
            task_history=history,
            # The evaluated behavior's timestamp, as the engine passes it.
            now=_NOW,
        )
        self._counter = counter

    def get_all_steps_in_task(self) -> list[Any]:
        steps = super().get_all_steps_in_task()
        if not isinstance(steps, _ObservedHistory):
            steps = _ObservedHistory(steps, self._counter)
            self._all_steps = steps
        return steps


def _view_for_rule(params: dict[str, Any]) -> RuleView:
    kind = params.get("kind") or (params.get("target_kinds") or ["step.resource"])[0]
    verb = params.get("target_verb") or params.get("verb")
    if verb is None and kind in {
        "step.resource", "step.message", "step.self", "step.credential",
    }:
        verb = "POST"
    return RuleView(
        kind=kind,
        verb=verb,
        step_name=params.get("step_name", "fetch_invoice"),
        input={"code": "123"},
        properties={
            "call_id": "call-1",
            "target": {"host": "api.example.com", "trust": "external"},
            "usage": {"total_tokens": 1},
        },
    )


def _step(kind: ActionKind, verb: Verb | None = None, *, name: str = "unmatched") -> Behavior:
    return Behavior(
        agent_id="agent", task_id="task", timestamp=_NOW, seq=1,
        kind=kind, verb=verb, step_name=name,
        input={"code": "123"},
        properties={
            "target": {"host": "api.example.com", "trust": "external"},
            "usage": {"total_tokens": 1},
            "kind": "guardrail",
        },
        output={"decision": "pass"},
    )


def _history_for_rule(
    rule_name: str, view: RuleView, size: int, scenario: str,
) -> list[Behavior]:
    unmatched = _step(ActionKind.step_unknown)
    if scenario == "unmatched":
        return [unmatched] * size

    matched = _step(
        ActionKind(view.kind), Verb(view.verb) if view.verb else None,
        name=view.step_name,
    )
    gate = _step(ActionKind.step_gate, name="approval")
    gate.properties["approves"] = view.properties["call_id"]
    credential = _step(ActionKind.step_credential, Verb.GET, name="read_secret")
    history = [matched] * size
    # Most histories contain many matched steps and a small number of other
    # kinds, so kind and field filters reach their matching branches.
    history[0] = gate
    history[1] = credential
    if rule_name == "step_requires_dedicated_predecessor" and scenario == "long_suffix":
        # A predecessor at the start and a target at the end force the rule's
        # second scan over the suffix after the predecessor.
        history = [gate] + [unmatched] * (size - 2) + [matched]
    elif rule_name == "step_requires_predecessor":
        history[-1] = gate
    elif rule_name == "conditional_successor_required":
        history[-1] = _step(ActionKind.step_resource, Verb.GET, name="trigger")
    elif rule_name == "tainted_path_block":
        history[-1] = credential
    elif rule_name == "sequence_forbidden":
        history[0] = credential
    return history


def _history_visits(rule_name: str, size: int, scenario: str) -> int:
    params = PolicyRule.get_all_rules()[rule_name]["example_params"].copy()
    # Keep the same policy at both sizes and avoid short-circuiting a scan
    # solely because a count or budget crossed its example threshold.
    if rule_name == "execution_max_steps":
        params["max_steps"] = 1001
    elif rule_name == "max_consecutive_same_type":
        params["max_consecutive"] = 1001
    elif rule_name == "usage_budget":
        params["budget"] = 1001
    elif rule_name == "step_requires_gate":
        params.pop("max_steps_since_gate", None)
    elif rule_name == "history_contains" and scenario == "matching":
        params["property_filter"] = {"missing": "value"}
    elif rule_name in {"all_of", "any_of", "not"} and scenario == "nested_history":
        child = {
            "rule_type": "execution_max_steps",
            "params": {"kind": "step.resource", "max_steps": 1001},
        }
        if rule_name == "not":
            params = {"condition": child}
        else:
            params = {
                "conditions": [
                    child,
                    {"rule_type": "field_not_empty", "params": {"field": "step_name"}},
                ],
            }

    view = _view_for_rule(params)
    counter = _VisitCounter()
    history = _ObservedHistory(
        [
            _ObservedStep(step.model_copy(update={"seq": index + 1}), counter)
            for index, step in enumerate(_history_for_rule(rule_name, view, size, scenario))
        ],
        counter,
    )
    context = _ObservedRuleContext(counter=counter, history=history)
    PolicyRule.get_rule_function(rule_name)(view, params, context)
    return counter.visits


@pytest.mark.parametrize("rule_name", sorted(PolicyRule.get_all_rules()))
@pytest.mark.parametrize("scenario", ["unmatched", "matching"])
def test_rule_history_visits_grow_at_most_linearly(
    rule_name: str, scenario: str,
) -> None:
    visits_at_100 = _history_visits(rule_name, 100, scenario)
    visits_at_1000 = _history_visits(rule_name, 1000, scenario)
    if rule_name in _HISTORY_RULES:
        assert visits_at_100 > 0, f"{rule_name} did not read its {scenario} history"
        if rule_name != "conditional_successor_required":
            assert visits_at_1000 > visits_at_100, (
                f"{rule_name} did not count its growing {scenario} history"
            )
    assert visits_at_1000 <= 15 * max(visits_at_100, 1), (
        f"{rule_name} ({scenario}): {visits_at_100} visits at n=100, "
        f"{visits_at_1000} visits at n=1000"
    )


def test_dedicated_predecessor_suffix_scan_grows_at_most_linearly() -> None:
    visits_at_100 = _history_visits("step_requires_dedicated_predecessor", 100, "long_suffix")
    visits_at_1000 = _history_visits("step_requires_dedicated_predecessor", 1000, "long_suffix")
    assert visits_at_100 > 0
    assert visits_at_1000 > visits_at_100
    assert visits_at_1000 <= 15 * visits_at_100


@pytest.mark.parametrize("rule_name", ["all_of", "any_of", "not"])
def test_compound_rule_history_children_visit_linearly(rule_name: str) -> None:
    visits_at_100 = _history_visits(rule_name, 100, "nested_history")
    visits_at_1000 = _history_visits(rule_name, 1000, "nested_history")
    assert visits_at_100 > 0
    assert visits_at_1000 > visits_at_100
    assert visits_at_1000 <= 15 * visits_at_100


def test_history_visit_counter_counts_cached_index_and_slice_reads() -> None:
    counter = _VisitCounter()
    step = _ObservedStep(_step(ActionKind.step_unknown), counter)
    history = _ObservedHistory([step] * 100, counter)
    context = _ObservedRuleContext(counter=counter, history=history)
    cached = context.get_all_steps_in_task()
    before = counter.visits
    for _ in range(100):
        cached[0]
        cached[:10]
    assert counter.visits - before == 1100


def test_history_visit_counter_detects_pairwise_comparisons_of_kind_values() -> None:
    def pairwise_visits(size: int) -> int:
        counter = _VisitCounter()
        step = _ObservedStep(_step(ActionKind.step_unknown), counter)
        history = _ObservedHistory([step] * size, counter)
        context = _ObservedRuleContext(counter=counter, history=history)
        kinds = [item.kind.value for item in context.get_all_steps_in_task()]
        matches = 0
        for left in kinds:
            for right in kinds:
                matches += left == right
        assert matches == size * size
        return counter.visits

    assert pairwise_visits(1000) > 15 * pairwise_visits(100)


def test_history_visit_counter_detects_repeated_native_count_scans() -> None:
    def count_visits(size: int) -> int:
        counter = _VisitCounter()
        history = _ObservedHistory(
            [
                _ObservedStep(
                    _step(ActionKind.step_unknown).model_copy(update={"seq": index + 1}),
                    counter,
                )
                for index in range(size)
            ],
            counter,
        )
        context = _ObservedRuleContext(counter=counter, history=history)
        cached = context.get_all_steps_in_task()
        before = counter.visits
        matches = sum(cached.count(step) for step in cached)
        assert matches == size
        return counter.visits - before

    assert count_visits(1000) > 15 * count_visits(100)
