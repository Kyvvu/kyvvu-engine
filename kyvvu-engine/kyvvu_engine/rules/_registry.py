# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""PolicyRule — registry and decorator factory for policy rule functions."""
from __future__ import annotations

import difflib
import logging
from collections.abc import Callable
from functools import wraps
from typing import Any, TypeVar

from kyvvu_engine.rules._context import RuleContext
from kyvvu_engine.schemas import (
    _KIND_PARAM_KEYS,
    _VERB_PARAM_KEYS,
    STEP_FIELD_RULES,
    AgentRecord,
    field_path_problem,
    vocabulary_problems,
)
from kyvvu_engine.views import RegistrationView, RuleView

logger = logging.getLogger(__name__)

RuleData = RuleView | RegistrationView
_View = TypeVar("_View", bound=RuleData)

# Compound rules whose params hold nested ``{rule_type, params}`` conditions.
_COMPOUND_SINGLE = frozenset({"not"})
_COMPOUND_MULTI = frozenset({"all_of", "any_of"})

_RENAMED_KIND_PARAMS = {
    "gate_check_type": "gate_kind",
    "gate_result": "gate_decision",
    "step_type": "kind",
    "target_step_types": "target_kinds",
    "trigger_step_types": "trigger_kinds",
    "forbidden_step_type": "forbidden_kind",
    "forbidden_step_types": "forbidden_kinds",
    "required_step_type": "required_kind",
    "taint_step_type": "taint_kind",
    "forbidden_predecessor_step_types": "forbidden_predecessor_kinds",
}


def _valid_keys_hint(schema: dict[str, dict[str, Any]], nested: bool = False) -> str:
    """Name every key a schema accepts, required ones marked.

    Args:
        schema: A rule's ``params_schema``, or the ``properties`` of an
            object-typed param.
        nested: Whether *schema* is an object param's ``properties``; the
            sentence then says "keys" rather than "params".
    """
    if not schema:
        return "It takes no keys." if nested else "This rule takes no params."
    names = ", ".join(
        f"{key} (required)" if spec.get("required", False) else key
        for key, spec in schema.items()
    )
    return f"Valid keys: {names}." if nested else f"Valid params: {names}."


def _matches_type(value: Any, declared: str) -> bool:
    """Whether *value* has the JSON-schema-style *declared* type.

    ``bool`` is an ``int`` subclass in Python but not a number in YAML or JSON,
    so ``true`` for an integer param is refused. An unrecognised declared type
    accepts anything rather than refusing a schema this function predates.
    """
    if declared == "string":
        return isinstance(value, str)
    if declared == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if declared == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if declared == "boolean":
        return isinstance(value, bool)
    if declared == "array":
        return isinstance(value, (list, tuple))
    if declared == "object":
        return isinstance(value, dict)
    return True


# Params whose ``enum`` (on the value, or on a list's ``items``) is the kind or
# verb vocabulary. :func:`vocabulary_problems` already reports a value outside
# it, with a message naming the vocabulary, so the generic enum check skips
# them rather than reporting each one twice.
_VOCABULARY_PARAM_KEYS = _KIND_PARAM_KEYS | _VERB_PARAM_KEYS


def _without_enum(spec: dict[str, Any]) -> dict[str, Any]:
    """*spec* minus its ``enum`` and its ``items.enum``; every other check stays."""
    stripped = {key: value for key, value in spec.items() if key != "enum"}
    items = spec.get("items")
    if isinstance(items, dict) and "enum" in items:
        stripped["items"] = {key: value for key, value in items.items() if key != "enum"}
    return stripped


def _keys_problems(
    rule_type: str,
    prefix: str,
    supplied: dict[str, Any],
    schema: dict[str, dict[str, Any]],
) -> list[str]:
    """Check one mapping against the specs of the keys it may hold.

    The same three checks at every depth: a required key is present, no key
    falls outside the schema, and each value matches its spec
    (:func:`_value_problems`, which recurses into an object's ``properties``).
    ``None`` on an optional key counts as unset. A nested mapping therefore
    gets exactly the checks a rule's top-level params get.

    Args:
        rule_type: Registered rule name, for the message.
        prefix: ``""`` for the rule's own params, else the dotted path of the
            object param holding *supplied* followed by ``.``.
        supplied: The mapping to check.
        schema: The specs of the keys *supplied* may hold.

    Returns:
        One message per problem, naming the dotted param path.
    """
    nested = bool(prefix)
    problems: list[str] = []
    for key, spec in schema.items():
        if spec.get("required", False) and key not in supplied:
            problems.append(
                f"rule {rule_type!r}: missing required param {prefix + key!r}. "
                f"{_valid_keys_hint(schema, nested)}"
            )
    for key in supplied:
        if key not in schema:
            renamed = None if nested else _RENAMED_KIND_PARAMS.get(str(key))
            if renamed is not None:
                maybe = f" renamed to {renamed!r}."
            else:
                close = difflib.get_close_matches(str(key), schema.keys(), n=1)
                maybe = f" Did you mean {close[0]!r}?" if close else ""
            problems.append(
                f"rule {rule_type!r}: unknown param {prefix + str(key)!r}.{maybe} "
                f"{_valid_keys_hint(schema, nested)}"
            )
    for key, value in supplied.items():
        value_spec = schema.get(key)
        if value_spec is None:
            continue
        # ``None`` on an optional param is "not set" (an empty YAML value),
        # which is how a rule reading ``params.get(key)`` already sees it.
        if value is None and not value_spec.get("required", False):
            continue
        if not nested and key in _VOCABULARY_PARAM_KEYS:
            value_spec = _without_enum(value_spec)
        problems.extend(_value_problems(rule_type, prefix + str(key), value, value_spec))
    return problems


def _value_problems(rule_type: str, where: str, value: Any, spec: dict[str, Any]) -> list[str]:
    """Check one value against its spec.

    In order: ``type``, ``enum``, ``minimum`` and ``maximum`` (inclusive), then
    ``properties`` for an object and ``items`` for an array. An object whose
    spec declares ``properties`` is checked key by key with
    :func:`_keys_problems`, so unknown and missing inner keys are refused just
    as top-level ones are. Each element of an array whose spec declares
    ``items`` is checked against that spec, reported as ``where[i]``.
    """
    declared = spec.get("type")
    if declared and not _matches_type(value, declared):
        return [
            f"rule {rule_type!r}: param {where!r} must be {declared}, "
            f"got {type(value).__name__}."
        ]
    if "enum" in spec and value not in spec["enum"]:
        return [
            f"rule {rule_type!r}: param {where!r} must be one of "
            f"{', '.join(repr(option) for option in spec['enum'])}; got {value!r}."
        ]
    if (
        "minimum" in spec
        and isinstance(value, (int, float))
        and value < spec["minimum"]
    ):
        return [f"rule {rule_type!r}: param {where!r} must be at least {spec['minimum']}."]
    if (
        "maximum" in spec
        and isinstance(value, (int, float))
        and value > spec["maximum"]
    ):
        return [f"rule {rule_type!r}: param {where!r} must be at most {spec['maximum']}."]
    properties = spec.get("properties")
    if isinstance(value, dict) and isinstance(properties, dict):
        return _keys_problems(rule_type, f"{where}.", value, properties)
    items = spec.get("items")
    if isinstance(value, (list, tuple)) and isinstance(items, dict):
        problems: list[str] = []
        for index, item in enumerate(value):
            problems.extend(_value_problems(rule_type, f"{where}[{index}]", item, items))
        return problems
    return []


# ``trigger_condition`` ops that compare numerically. ``_evaluate_condition``
# coerces both sides with ``float()``, so a string threshold such as ``"5"``
# would work by accident and ``"high"`` would never fire; a number is required.
_NUMERIC_OPS = frozenset({"below", "above"})


def _trigger_condition_problems(rule_type: str, condition: dict[str, Any]) -> list[str]:
    """Cross-field checks on ``conditional_successor_required.trigger_condition``.

    The per-key checks (required keys, unknown keys, the ``op`` enum) come from
    the declared ``properties``; this adds the one constraint between keys
    that a per-key spec cannot say: ``below`` and ``above`` need a numeric
    ``value`` (``int`` or ``float``, not ``bool``, not a numeric string).
    """
    op = condition.get("op")
    if op not in _NUMERIC_OPS or "value" not in condition:
        return []
    value = condition["value"]
    if _matches_type(value, "number"):
        return []
    return [
        f"rule {rule_type!r}: param 'trigger_condition.value' must be a number "
        f"when op is {op!r}, got {type(value).__name__} {value!r}."
    ]


class PolicyRule:
    """Registry and decorator factory for policy rule functions.

    Rule functions are registered at module import time via the
    :meth:`register` class-method decorator. The registry is a module-level
    singleton so all functions defined here are available across all engine
    instances.

    Usage::

        @PolicyRule.register(
            name="my_rule",
            description="...",
            params_schema={"max": {"type": "integer", "required": True}},
            enforcement_points=["step_execution"],
        )
        def check_my_rule(data, params, context):
            return data.kind == params["kind"]
    """

    _registry: dict[str, dict[str, Any]] = {}

    @classmethod
    def register(
        cls,
        name: str,
        description: str,
        params_schema: dict[str, dict[str, Any]],
        enforcement_points: list[str],
        example_params: dict[str, Any] | None = None,
    ) -> Callable[
        [Callable[[_View, dict[str, Any], RuleContext], bool]],
        Callable[[_View, dict[str, Any], RuleContext], bool],
    ]:
        """Return a decorator that registers a rule function under *name*."""
        def decorator(
            func: Callable[[_View, dict[str, Any], RuleContext], bool],
        ) -> Callable[[_View, dict[str, Any], RuleContext], bool]:
            @wraps(func)
            def checked(data: _View, params: dict[str, Any], context: RuleContext) -> bool:
                if not isinstance(data, (RuleView, RegistrationView)):
                    raise TypeError("rule data must be a RuleView or RegistrationView")
                return func(data, params, context)

            display_name = name.replace("_", " ").title()
            final_example = (
                example_params
                if example_params is not None
                else cls._generate_example_params(params_schema)
            )
            cls._registry[name] = {
                "function": checked,
                "name": display_name,
                "description": description,
                "params_schema": params_schema,
                "example_params": final_example,
                "enforcement_points": enforcement_points,
            }
            logger.debug(
                "Registered policy rule: %s (enforcement_points=%s)",
                name,
                enforcement_points,
            )
            return checked
        return decorator

    @classmethod
    def get_all_rules(
        cls, enforcement_point: str | None = None
    ) -> dict[str, dict[str, Any]]:
        """Return metadata for all registered rules (without callables).

        Args:
            enforcement_point: When provided, only rules whose
                ``enforcement_points`` include this value are returned.

        Returns:
            Dict mapping rule name to metadata dict.
        """
        rules = cls._registry.copy()
        if enforcement_point:
            rules = {
                n: m
                for n, m in rules.items()
                if enforcement_point in m["enforcement_points"]
            }
        return {
            n: {k: v for k, v in m.items() if k != "function"}
            for n, m in rules.items()
        }

    @classmethod
    def get_rule_function(
        cls, rule_name: str,
    ) -> Callable[[RuleData, dict[str, Any], RuleContext], bool]:
        """Return the evaluation callable for *rule_name*.

        Raises:
            ValueError: When *rule_name* is not found in the registry.
        """
        if rule_name not in cls._registry:
            logger.warning("Unknown rule type requested: %s", rule_name)
            raise ValueError(f"Unknown rule: {rule_name!r}")
        fn: Callable[[RuleData, dict[str, Any], RuleContext], bool] = cls._registry[rule_name]["function"]
        return fn

    @classmethod
    def rule_exists(cls, rule_name: str) -> bool:
        """Return ``True`` if *rule_name* is present in the registry."""
        return rule_name in cls._registry

    @classmethod
    def unknown_rule_hint(cls, rule_name: Any) -> str:
        """Say what the caller probably meant by an unregistered *rule_name*.

        The closest registered names when there are any (``difflib``, so a
        transposed or dropped letter finds its rule), otherwise every valid
        name, so the message never leaves the author with nothing to try.

        Args:
            rule_name: The name that is not in the registry.

        Returns:
            A sentence to append to an "unknown rule_type" message.
        """
        close = difflib.get_close_matches(str(rule_name), cls._registry.keys(), n=3)
        if close:
            return "Did you mean " + " or ".join(repr(c) for c in close) + "?"
        return f"Valid rule types: {', '.join(sorted(cls._registry))}."

    @classmethod
    def check_params(
        cls,
        rule_type: str,
        params: Any,
        enforcement_point: str | None = None,
    ) -> list[str]:
        """Return every way *params* fails to match *rule_type*'s schema.

        Checks, in this order: a required key is present, no key falls outside
        the schema, each value has the declared ``type`` and lies within any
        ``enum``, ``minimum`` or ``maximum`` (``None`` on an optional param
        counts as unset). An object param that declares ``properties`` gets the same
        checks on its own keys, recursively, reported under a dotted path
        such as ``trigger_condition.op``; an array param that declares
        ``items`` has each element checked, reported as ``conditions[0]``.
        Keys starting with an underscore are engine-internal (``_policy_id`` is injected at
        evaluation) and are neither required nor checked. The compound rules
        ``all_of``, ``any_of`` and ``not`` carry nested ``{rule_type, params}``
        conditions, and each of those is checked the same way, recursively.

        An unregistered *rule_type* yields no finding: whether to refuse one is
        a separate decision (:meth:`rule_exists`).

        Args:
            rule_type: Registered rule name.
            params: The policy's ``params``; ``None`` is read as ``{}``.
            enforcement_point: View used to validate full field paths,
                including those in nested conditions.

        Returns:
            Messages without the policy's name, one per problem; empty when
            the params are valid.
        """
        if not isinstance(rule_type, str) or rule_type not in cls._registry:
            return []
        if params is None:
            params = {}
        schema: dict[str, dict[str, Any]] = cls._registry[rule_type]["params_schema"]
        if not isinstance(params, dict):
            return [
                f"rule {rule_type!r}: params must be a mapping, got "
                f"{type(params).__name__}. {_valid_keys_hint(schema)}"
            ]

        problems: list[str] = []
        for message in vocabulary_problems(params):
            problems.append(f"rule {rule_type!r}: {message}")
        if (
            enforcement_point is not None
            and rule_type in STEP_FIELD_RULES
            and isinstance(params.get("field"), str)
        ):
            problem = field_path_problem(params["field"], enforcement_point)
            if problem:
                problems.append(f"rule {rule_type!r}: {problem}")
        if (
            rule_type == "conditional_successor_required"
            and isinstance(params.get("trigger_condition"), dict)
            and isinstance(params["trigger_condition"].get("field"), str)
        ):
            problem = field_path_problem(
                params["trigger_condition"]["field"], "step_execution"
            )
            if problem:
                problems.append(f"rule {rule_type!r}: {problem}")
        supplied = {k: v for k, v in params.items() if not str(k).startswith("_")}

        for key, value in supplied.items():
            spec = schema.get(key, {})
            if spec.get("path") == "agent" and isinstance(value, str):
                if value not in AgentRecord.model_fields:
                    problems.append(
                        f"rule {rule_type!r}: param {key!r} must name an agent profile attribute."
                    )
        problems.extend(_keys_problems(rule_type, "", supplied, schema))
        if rule_type == "conditional_successor_required" and isinstance(
            supplied.get("trigger_condition"), dict
        ):
            problems.extend(
                _trigger_condition_problems(rule_type, supplied["trigger_condition"])
            )

        if rule_type in _COMPOUND_SINGLE and isinstance(supplied.get("condition"), dict):
            problems.extend(cls._check_condition(
                supplied["condition"], rule_type, enforcement_point
            ))
        if rule_type in _COMPOUND_MULTI and isinstance(supplied.get("conditions"), list):
            for child in supplied["conditions"]:
                problems.extend(cls._check_condition(
                    child, rule_type, enforcement_point
                ))
        return problems

    @classmethod
    def _check_condition(
        cls, child: Any, parent: str,
        enforcement_point: str | None = None,
    ) -> list[str]:
        """Check what one nested condition of a compound rule names.

        Its shape (a mapping with a string ``rule_type``, an optional mapping
        ``params`` and no other key) is declared in the compound rule's
        ``params_schema`` and checked with the rest of its params, so this
        reports only what a schema cannot: a ``rule_type`` that is not
        registered, and the condition's own params against *its* rule.
        """
        if not isinstance(child, dict):
            return []  # reported by the schema: the condition must be an object
        child_type = child.get("rule_type")
        if not isinstance(child_type, str):
            return []  # reported by the schema: missing, or not a string
        if not isinstance(child.get("params"), (dict, type(None))):
            return []  # reported by the schema: params must be an object
        if child_type not in cls._registry:
            close = difflib.get_close_matches(str(child_type), cls._registry.keys(), n=3)
            maybe = (
                " Did you mean " + " or ".join(repr(c) for c in close) + "?" if close else ""
            )
            return [
                f"rule {parent!r}: condition names unknown rule_type "
                f"{child_type!r}.{maybe} "
                f"Valid rule types: {', '.join(sorted(cls._registry))}."
            ]
        return [
            f"in a condition of {parent!r}, {message}"
            for message in cls.check_params(
                child_type, child.get("params"), enforcement_point
            )
        ]

    @staticmethod
    def _generate_example_params(params_schema: dict[str, dict[str, Any]]) -> dict[str, Any]:
        examples: dict[str, Any] = {}
        for name, spec in params_schema.items():
            t = spec.get("type", "string")
            if t == "string":
                examples[name] = "example_value"
            elif t == "integer":
                examples[name] = 10
            elif t == "number":
                examples[name] = 10.5
            elif t == "boolean":
                examples[name] = True
            elif t == "array":
                examples[name] = ["value1", "value2"]
            elif t == "object":
                examples[name] = {}
        return examples
