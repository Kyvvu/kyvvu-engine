"""The rule-contract gaps closed before the engine 1.0 freeze.

Contract cases for policy rule boundary behavior.
Each section is one item of that decision:

1. Defaults that lived only in rule code are declared as ``default`` in
   ``params_schema``, and the rule reads the same constant, so the frozen
   contract covers them.
3. The kind and verb vocabularies are expressed as ``enum`` lists in
   ``params_schema`` and agree with ``_KIND_PARAM_KEYS`` / ``_VERB_PARAM_KEYS``.
   The load-time check and its messages are unchanged, and a bad value is
   reported once, not once per mechanism.
6. Bounds: ``start_hour`` 0-23, ``end_hour`` 0-24, and a ``minimum`` of 0 on
   ``max_steps``, ``max_consecutive`` and ``budget``. ``maximum`` is enforced.
7. ``agent_risk_classifications`` takes only the risk classes an agent can
   carry.
-. The sub-conditions of ``all_of`` / ``any_of`` / ``not`` refuse unknown keys
   at load, as ``trigger_condition`` does.

None of these changes what a valid policy does; only values that could never
have matched now fail to load.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pytest

from kyvvu_engine import PolicyEngine
from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.risk import AGENT_RISK_CLASSIFICATIONS
from kyvvu_engine.rules._registry import PolicyRule
from kyvvu_engine.schemas import (
    _KIND_ENUM,
    _KIND_PARAM_KEYS,
    _VERB_ENUM,
    _VERB_PARAM_KEYS,
    Action,
    ActionKind,
    Behavior,
    EvalContext,
    Verb,
)


def _policy(rule_type: str, params: Any, name: str = "p") -> dict[str, Any]:
    return {
        "name": name,
        "enforcement_point": "step_execution",
        "rule_type": rule_type,
        "params": params,
        "severity": "critical",
        "enabled": True,
    }


def _load_error(policy: dict[str, Any]) -> str:
    """Load *policy* into a fresh engine, which must refuse it; return the message."""
    with pytest.raises(PolicyLoadError) as caught:
        PolicyEngine().load_policies([policy])
    return str(caught.value)


def _loads(policy: dict[str, Any]) -> PolicyEngine:
    engine = PolicyEngine()
    engine.load_policies([policy])
    return engine


def _schema(rule_type: str) -> dict[str, dict[str, Any]]:
    schema: dict[str, dict[str, Any]] = PolicyRule.get_all_rules()[rule_type]["params_schema"]
    return schema


def _enum_of(spec: dict[str, Any]) -> list[Any] | None:
    """The enum a param declares on its value, or on a list param's items."""
    if "enum" in spec:
        enum: list[Any] = spec["enum"]
        return enum
    items = spec.get("items")
    if isinstance(items, dict) and "enum" in items:
        item_enum: list[Any] = items["enum"]
        return item_enum
    return None


# --- 1. defaults declared --------------------------------------------------


class TestDefaultsAreDeclared:
    """The three code defaults are in the schema, and the rule uses them."""

    @pytest.mark.parametrize(
        ("rule_type", "param", "default"),
        [
            ("working_hours_only", "timezone", "UTC"),
            ("step_requires_gate", "gate_decision", "pass"),
            ("path_within_root", "field", "properties.target.host"),
        ],
    )
    def test_the_default_is_declared(self, rule_type: str, param: str, default: str) -> None:
        assert _schema(rule_type)[param]["default"] == default

    def test_every_declared_default_satisfies_its_own_spec(self) -> None:
        """A default the validator would refuse could never be written down."""
        for rule_type, meta in PolicyRule.get_all_rules().items():
            for param, spec in meta["params_schema"].items():
                if "default" not in spec:
                    continue
                assert not spec.get("required", False), (rule_type, param)
                problems = [
                    p for p in PolicyRule.check_params(rule_type, {param: spec["default"]})
                    if repr(param) in p and "missing required" not in p
                ]
                assert problems == [], (rule_type, param, problems)

    @pytest.mark.parametrize("hour", [0, 8, 9, 16, 17, 23])
    def test_working_hours_without_timezone_is_working_hours_in_the_default(
        self, hour: int,
    ) -> None:
        default = _schema("working_hours_only")["timezone"]["default"]
        step = Behavior(
            agent_id="a", task_id="t", kind=ActionKind.step_model, step_name="m",
            timestamp=datetime(2026, 1, 1, hour, tzinfo=timezone.utc),
        )
        ctx = EvalContext(agent_id="a", task_id="t")
        omitted = _loads(_policy("working_hours_only", {"start_hour": 9, "end_hour": 17}))
        explicit = _loads(_policy(
            "working_hours_only", {"start_hour": 9, "end_hour": 17, "timezone": default},
        ))
        assert omitted.evaluate(step, ctx).action == explicit.evaluate(step, ctx).action

    @pytest.mark.parametrize("decision", ["pass", "deny"])
    def test_a_gate_requirement_without_a_decision_asks_for_the_default(
        self, decision: str,
    ) -> None:
        default = _schema("step_requires_gate")["gate_decision"]["default"]

        def verdict(params: dict[str, Any]) -> Action:
            engine = _loads(_policy("step_requires_gate", {"target_kinds": ["step.exec"], **params}))
            engine.record(Behavior(
                agent_id="a", task_id="t", kind=ActionKind.step_gate, step_name="review",
                properties={"kind": "human"}, output={"decision": decision, "status": "success"},
            ))
            target = Behavior(agent_id="a", task_id="t", kind=ActionKind.step_exec, step_name="x")
            return engine.evaluate(target, EvalContext(agent_id="a", task_id="t")).action

        assert verdict({}) == verdict({"gate_decision": default})

    @pytest.mark.parametrize("target", ["/proj/src/a.py", "/etc/passwd", "../outside"])
    def test_path_within_root_without_a_field_reads_the_default(self, target: str) -> None:
        default = _schema("path_within_root")["field"]["default"]
        step = Behavior(
            agent_id="a", task_id="t", kind=ActionKind.step_resource, verb=Verb.POST,
            step_name="write", properties={"target": {"host": target}},
        )
        ctx = EvalContext(agent_id="a", task_id="t", project_root="/proj")
        omitted = _loads(_policy("path_within_root", {}))
        explicit = _loads(_policy("path_within_root", {"field": default}))
        assert omitted.evaluate(step, ctx).action == explicit.evaluate(step, ctx).action


# --- 3. kind and verb vocabularies in the schema ----------------------------


class TestVocabularyEnumsAgreeWithTheKeySets:
    """``_KIND_PARAM_KEYS`` / ``_VERB_PARAM_KEYS`` and the declared enums are one fact."""

    def test_the_enums_are_the_whole_vocabularies(self) -> None:
        """Every kind is accepted today, ``task.*`` included; so is every verb."""
        assert set(_KIND_ENUM) == {kind.value for kind in ActionKind}
        assert set(_VERB_ENUM) == {verb.value for verb in Verb}

    def test_every_vocabulary_param_declares_its_enum(self) -> None:
        missing = []
        for rule_type, meta in PolicyRule.get_all_rules().items():
            for param, spec in meta["params_schema"].items():
                if param in _KIND_PARAM_KEYS and _enum_of(spec) != _KIND_ENUM:
                    missing.append((rule_type, param, "kind"))
                if param in _VERB_PARAM_KEYS and _enum_of(spec) != _VERB_ENUM:
                    missing.append((rule_type, param, "verb"))
        assert missing == []

    def test_every_param_with_a_vocabulary_enum_is_in_its_key_set(self) -> None:
        stray = []
        for rule_type, meta in PolicyRule.get_all_rules().items():
            for param, spec in meta["params_schema"].items():
                enum = _enum_of(spec)
                if enum is not None and set(enum) & set(_KIND_ENUM) and param not in _KIND_PARAM_KEYS:
                    stray.append((rule_type, param, "kind"))
                if enum is not None and set(enum) & set(_VERB_ENUM) and param not in _VERB_PARAM_KEYS:
                    stray.append((rule_type, param, "verb"))
        assert stray == []

    def test_a_list_param_declares_the_enum_on_its_items(self) -> None:
        for meta in PolicyRule.get_all_rules().values():
            for param, spec in meta["params_schema"].items():
                if param in _KIND_PARAM_KEYS | _VERB_PARAM_KEYS and spec.get("type") == "array":
                    assert "enum" not in spec, param
                    assert spec["items"]["type"] == "string", param

    @pytest.mark.parametrize(
        ("rule_type", "params", "fragment"),
        [
            ("current_is", {"kind": "step.mesage"}, "param 'kind' names unknown step type 'step.mesage'"),
            ("current_is", {"kind": "step.model", "verb": "PUT"}, "param 'verb' names unknown verb 'PUT'"),
            (
                "step_requires_gate", {"target_kinds": ["step.exec", "task.nope"]},
                "param 'target_kinds' names unknown step type 'task.nope'",
            ),
            (
                "path_within_root", {"target_verbs": ["POST", "Patch"]},
                "param 'target_verbs' names unknown verb 'Patch'",
            ),
        ],
    )
    def test_a_value_outside_the_vocabulary_is_reported_once_with_the_old_message(
        self, rule_type: str, params: dict[str, Any], fragment: str,
    ) -> None:
        problems = PolicyRule.check_params(rule_type, params, "step_execution")
        assert len(problems) == 1, problems
        assert fragment in problems[0]
        assert fragment in _load_error(_policy(rule_type, params))

    def test_a_non_string_kind_in_a_list_is_refused(self) -> None:
        """It was skipped by the vocabulary check and could never equal a kind."""
        message = _load_error(_policy("step_requires_gate", {"target_kinds": ["step.exec", 1]}))
        assert "param 'target_kinds[1]' must be string, got int" in message


# --- 6. bounds ---------------------------------------------------------------


class TestBounds:
    """``start_hour`` lies in 0-23, ``end_hour`` in 0-24; counts and budgets are not negative."""

    @pytest.mark.parametrize(
        ("param", "value", "fragment"),
        [
            ("start_hour", 24, "must be at most 23"),
            ("start_hour", -1, "must be at least 0"),
            ("end_hour", 25, "must be at most 24"),
            ("end_hour", -1, "must be at least 0"),
        ],
    )
    def test_an_hour_outside_the_day_is_refused(self, param: str, value: int, fragment: str) -> None:
        params = {"start_hour": 9, "end_hour": 17, param: value}
        assert f"param {param!r} {fragment}" in _load_error(_policy("working_hours_only", params))

    @pytest.mark.parametrize(("start", "end"), [(0, 23), (23, 0), (9, 0), (0, 0), (9, 24), (0, 24), (23, 24)])
    def test_the_whole_range_loads(self, start: int, end: int) -> None:
        _loads(_policy("working_hours_only", {"start_hour": start, "end_hour": end}))

    @pytest.mark.parametrize("start", [0, 9, 23])
    @pytest.mark.parametrize("end", [0, 24])
    def test_end_hour_24_and_0_both_mean_until_midnight(self, start: int, end: int) -> None:
        """``9 <= hour < 24`` and the overnight ``hour >= 9 or hour < 0`` are one window."""
        engine = _loads(_policy("working_hours_only", {"start_hour": start, "end_hour": end}))
        ctx = EvalContext(agent_id="a", task_id="t")

        def at(hour: int) -> Action:
            step = Behavior(
                agent_id="a", task_id="t", kind=ActionKind.step_model, step_name="m",
                timestamp=datetime(2026, 1, 1, hour, tzinfo=timezone.utc),
            )
            return engine.evaluate(step, ctx).action

        for hour in range(24):
            assert at(hour) == (Action.allow if hour >= start else Action.block), hour

    @pytest.mark.parametrize(
        ("rule_type", "params", "param"),
        [
            ("execution_max_steps", {"kind": "step.model", "max_steps": -1}, "max_steps"),
            ("max_consecutive_same_type", {"kind": "step.model", "max_consecutive": -1}, "max_consecutive"),
            (
                "usage_budget",
                {"kind": "step.model", "property_path": "usage.tokens", "budget": -0.5},
                "budget",
            ),
        ],
    )
    def test_a_negative_limit_is_refused(self, rule_type: str, params: dict[str, Any], param: str) -> None:
        assert f"param {param!r} must be at least 0" in _load_error(_policy(rule_type, params))

    @pytest.mark.parametrize(
        ("rule_type", "params"),
        [
            ("execution_max_steps", {"kind": "step.exec", "max_steps": 0}),
            ("max_consecutive_same_type", {"kind": "step.exec", "max_consecutive": 0}),
        ],
    )
    def test_zero_is_a_limit_that_forbids_the_kind(self, rule_type: str, params: dict[str, Any]) -> None:
        """0 is meaningful, which is why the minimum is 0 and not 1."""
        engine = _loads(_policy(rule_type, params))
        ctx = EvalContext(agent_id="a", task_id="t")
        exec_step = Behavior(agent_id="a", task_id="t", kind=ActionKind.step_exec, step_name="x")
        model_step = Behavior(agent_id="a", task_id="t", kind=ActionKind.step_model, step_name="m")
        assert engine.evaluate(exec_step, ctx).action == Action.block
        assert engine.evaluate(model_step, ctx).action == Action.allow

    def test_a_zero_budget_admits_only_steps_that_spend_nothing(self) -> None:
        engine = _loads(_policy(
            "usage_budget", {"kind": "step.model", "property_path": "usage.tokens", "budget": 0},
        ))
        ctx = EvalContext(agent_id="a", task_id="t")

        def spending(tokens: int) -> Behavior:
            return Behavior(
                agent_id="a", task_id="t", kind=ActionKind.step_model, step_name="m",
                properties={"usage": {"tokens": tokens}},
            )

        assert engine.evaluate(spending(0), ctx).action == Action.allow
        assert engine.evaluate(spending(1), ctx).action == Action.block

    def test_the_bounds_are_in_the_schema(self) -> None:
        hours = _schema("working_hours_only")
        assert (hours["start_hour"]["minimum"], hours["start_hour"]["maximum"]) == (0, 23)
        assert (hours["end_hour"]["minimum"], hours["end_hour"]["maximum"]) == (0, 24)
        assert _schema("execution_max_steps")["max_steps"]["minimum"] == 0
        assert _schema("max_consecutive_same_type")["max_consecutive"]["minimum"] == 0
        assert _schema("usage_budget")["budget"]["minimum"] == 0


# --- 7. agent_risk_classifications -------------------------------------------


class TestRiskClassifications:
    """The rule compares exactly, so only a class an agent can carry can match."""

    def test_the_enum_is_every_class_an_agent_can_carry(self) -> None:
        spec = _schema("step_forbidden_for_classification")["agent_risk_classifications"]
        assert set(spec["items"]["enum"]) == set(AGENT_RISK_CLASSIFICATIONS)
        assert set(AGENT_RISK_CLASSIFICATIONS) == {
            "minimal", "limited", "high", "unacceptable", "unclassified",
        }

    @pytest.mark.parametrize("value", ["HIGH", "critical", "medium"])
    def test_a_class_no_agent_carries_is_refused(self, value: str) -> None:
        message = _load_error(_policy(
            "step_forbidden_for_classification",
            {"forbidden_kind": "step.exec", "agent_risk_classifications": ["high", value]},
        ))
        assert "param 'agent_risk_classifications[1]' must be one of" in message
        assert repr(value) in message

    def test_every_class_loads(self) -> None:
        _loads(_policy(
            "step_forbidden_for_classification",
            {"forbidden_kind": "step.exec", "agent_risk_classifications": list(AGENT_RISK_CLASSIFICATIONS)},
        ))

    def test_values_stays_open(self) -> None:
        """``field_in_list.values`` compares against any field, so it takes anything."""
        assert "items" not in _schema("field_in_list")["values"]
        _loads(_policy("field_in_list", {"field": "input.n", "values": [1, "a", None, {"k": 1}]}))


# --- composite conditions ------------------------------------------------------


def _leaf(**extra: Any) -> dict[str, Any]:
    return {"rule_type": "field_not_empty", "params": {"field": "input.x"}, **extra}


class TestCompositeConditionsRefuseUnknownKeys:
    """A sub-condition holds ``rule_type`` and ``params`` and nothing else."""

    @pytest.mark.parametrize(
        ("rule_type", "params", "where"),
        [
            ("not", {"condition": _leaf(description="why")}, "condition.description"),
            ("all_of", {"conditions": [_leaf(), _leaf(paramz={})]}, "conditions[1].paramz"),
            ("any_of", {"conditions": [_leaf(severity="high")]}, "conditions[0].severity"),
        ],
    )
    def test_an_unknown_key_is_refused(self, rule_type: str, params: dict[str, Any], where: str) -> None:
        problems = PolicyRule.check_params(rule_type, params, "step_execution")
        assert len(problems) == 1, problems
        assert f"unknown param {where!r}" in problems[0]
        assert "Valid keys: rule_type (required), params." in problems[0]
        assert f"unknown param {where!r}" in _load_error(_policy(rule_type, params))

    def test_a_close_misspelling_is_named(self) -> None:
        problems = PolicyRule.check_params("all_of", {"conditions": [_leaf(paramz={})]})
        assert "Did you mean 'params'?" in problems[0]

    def test_an_unknown_key_deep_in_a_nested_compound_is_refused(self) -> None:
        params = {"conditions": [{"rule_type": "not", "params": {"condition": _leaf(note="x")}}]}
        problems = PolicyRule.check_params("all_of", params, "step_execution")
        assert len(problems) == 1, problems
        assert "in a condition of 'all_of'" in problems[0]
        assert "unknown param 'condition.note'" in problems[0]

    @pytest.mark.parametrize(
        ("params", "fragment"),
        [
            ({"conditions": [{"params": {}}]}, "missing required param 'conditions[0].rule_type'"),
            ({"conditions": ["field_not_empty"]}, "param 'conditions[0]' must be object, got str"),
            (
                {"conditions": [{"rule_type": "field_not_empty", "params": ["input.x"]}]},
                "param 'conditions[0].params' must be object, got list",
            ),
            ({"conditions": [{"rule_type": 7}]}, "param 'conditions[0].rule_type' must be string, got int"),
        ],
    )
    def test_a_malformed_condition_is_reported_once(self, params: dict[str, Any], fragment: str) -> None:
        problems = PolicyRule.check_params("any_of", params, "step_execution")
        assert len(problems) == 1, problems
        assert fragment in problems[0]

    def test_an_unknown_rule_type_is_still_named(self) -> None:
        problems = PolicyRule.check_params("not", {"condition": {"rule_type": "field_not_emtpy"}})
        assert len(problems) == 1, problems
        assert "condition names unknown rule_type 'field_not_emtpy'" in problems[0]
        assert "Did you mean 'field_not_empty'" in problems[0]

    def test_a_condition_without_params_still_loads(self) -> None:
        """``params`` is optional: the rule reads ``sub.get("params", {})``."""
        _loads(_policy("not", {"condition": {"rule_type": "current_is", "params": {"kind": "step.exec"}}}))
        assert PolicyRule.check_params("not", {"condition": {"rule_type": "all_of"}}) == [
            "in a condition of 'not', rule 'all_of': missing required param 'conditions'. "
            "Valid params: conditions (required)."
        ]

    def test_the_shape_is_in_the_schema(self) -> None:
        for rule_type, param in (("all_of", "conditions"), ("any_of", "conditions"), ("not", "condition")):
            spec = _schema(rule_type)[param]
            shape = spec["items"] if spec["type"] == "array" else spec
            assert shape["type"] == "object"
            assert set(shape["properties"]) == {"rule_type", "params"}
            assert shape["properties"]["rule_type"]["required"] is True
            assert shape["properties"]["params"]["required"] is False
