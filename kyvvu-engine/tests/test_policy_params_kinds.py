# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Policy params that name a step type must be validated at load.

Rule functions compare ``params`` step types against ``Behavior.kind.value``
as plain strings, with no coercion anywhere. A policy naming a misspelled or
retired type therefore loads cleanly, is indexed, is evaluated on every step —
and matches nothing. An installed policy that enforces nothing is the exact
failure mode ``_validate_enforcement_point`` already guards against.

Two halves:

1. ``PolicyDefinition`` rejects an unknown step type in any of the declared
   params keys, and ``PolicyStore`` drops just that policy rather than the batch.
2. ``_KIND_PARAM_KEYS`` stays in step with the rule registry. It is a
   hand-maintained set, and two of its members (``forbidden_intervening``,
   ``forbidden_sequence``) do not contain "step_type" in their names — so a
   name-based heuristic would silently skip them, and a hand-maintained set can
   silently fall behind a new rule. This walks the registry instead.
"""

from __future__ import annotations

import re

import pytest
from pydantic import ValidationError

from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.policy_store import PolicyStore
from kyvvu_engine.rules._registry import PolicyRule
from kyvvu_engine.schemas import (
    _KIND_PARAM_KEYS,
    _KNOWN_VERBS,
    _VERB_PARAM_KEYS,
    ActionKind,
    PolicyDefinition,
)

# A value that looks like a step type in either namespace.
_STEP_TYPE_SHAPED = re.compile(r"^(task|step)\.[a-z_]+$")


def _policy(**params) -> dict:
    """A minimal loadable step_execution policy carrying ``params``."""
    return {
        "name": "p1",
        "enforcement_point": "step_execution",
        "rule_type": "step_type_forbidden",
        "params": params,
    }


class TestUnknownStepTypeIsRejected:
    """A params step type outside the vocabulary fails construction."""

    def test_scalar_param_rejected(self):
        with pytest.raises(ValidationError, match="unknown step type"):
            PolicyDefinition(**_policy(kind="step.task_start"))

    def test_list_param_rejected(self):
        with pytest.raises(ValidationError, match="unknown step type"):
            PolicyDefinition(**_policy(target_kinds=["step.model", "task.nope"]))

    def test_the_two_non_obvious_keys_are_covered(self):
        """The keys a name-based heuristic would miss."""
        with pytest.raises(ValidationError, match="unknown step type"):
            PolicyDefinition(**_policy(forbidden_intervening=["step.task_start"]))
        with pytest.raises(ValidationError, match="unknown step type"):
            PolicyDefinition(**_policy(forbidden_sequence=["step.task_end"]))

    def test_the_error_names_the_offending_value(self):
        with pytest.raises(ValidationError, match=r"step\.task_start"):
            PolicyDefinition(**_policy(kind="step.task_start"))

    @pytest.mark.parametrize("st", list(ActionKind), ids=lambda s: s.value)
    def test_every_valid_step_type_is_accepted(self, st: ActionKind):
        assert PolicyDefinition(**_policy(kind=st.value)).params

    def test_non_string_values_are_left_alone(self):
        """Only strings are checked; a numeric param is some other rule's."""
        assert PolicyDefinition(**_policy(kind=None)).params == {"kind": None}


class TestOneBadPolicyRefusesTheLoad:
    """The load contract is raise, not drop-and-warn.

    ``PolicyStore.load`` refuses the whole set and names the policy: a set that
    loads fewer policies than it names enforces less than it claims.
    """

    def test_a_bad_sibling_refuses_the_load(self):
        store = PolicyStore()
        with pytest.raises(PolicyLoadError, match="bad"):
            store.load([
                _policy(kind="step.model") | {"name": "good"},
                _policy(kind="step.task_start") | {"name": "bad"},
            ])
        assert len(store) == 0

    def test_the_error_names_the_policy_and_the_reason(self):
        store = PolicyStore()
        with pytest.raises(PolicyLoadError) as info:
            store.load([_policy(kind="step.task_start") | {"name": "bad"}])
        assert "'bad'" in str(info.value)
        assert "unknown step type" in str(info.value)


class TestRegistryDriftGuard:
    """``_KIND_PARAM_KEYS`` must not fall behind the rule registry."""

    def test_every_step_type_shaped_example_param_is_declared(self):
        """Walk every registered rule's example params for step-type values.

        ``example_params`` is the registry's own statement of what a rule
        expects, so a key whose example holds ``step.model`` or ``task.start``
        holds step types by the registry's own account. If such a key is not in
        ``_KIND_PARAM_KEYS``, policies using it bypass validation entirely.
        """
        undeclared: dict[str, str] = {}
        for name, meta in PolicyRule.get_all_rules().items():
            for key, value in (meta.get("example_params") or {}).items():
                values = value if isinstance(value, (list, tuple)) else [value]
                for v in values:
                    if isinstance(v, str) and _STEP_TYPE_SHAPED.match(v):
                        if key not in _KIND_PARAM_KEYS:
                            undeclared[key] = f"{name}: {key}={value!r}"

        assert not undeclared, (
            "these params carry step-type values but are not in "
            f"_KIND_PARAM_KEYS, so policies using them are unvalidated: "
            f"{sorted(undeclared.values())}"
        )

    def test_every_verb_valued_example_param_is_declared(self):
        """The same walk for verbs, against ``_VERB_PARAM_KEYS``.

        A name-based check (``*_verb``) missed ``target_verbs``, whose example
        is ``["POST", "PATCH"]``; reading the values does not depend on the name.
        """
        undeclared: dict[str, str] = {}
        for name, meta in PolicyRule.get_all_rules().items():
            for key, value in (meta.get("example_params") or {}).items():
                values = value if isinstance(value, (list, tuple)) else [value]
                if any(isinstance(v, str) and v in _KNOWN_VERBS for v in values):
                    if key not in _VERB_PARAM_KEYS:
                        undeclared[key] = f"{name}: {key}={value!r}"

        assert not undeclared, (
            "these params carry verb values but are not in _VERB_PARAM_KEYS, "
            f"so policies using them are unvalidated: {sorted(undeclared.values())}"
        )

    def test_declared_keys_are_not_stale(self):
        """Every declared key is still a param of some registered rule."""
        known: set[str] = set()
        for meta in PolicyRule.get_all_rules().values():
            known |= set(meta.get("params_schema") or {})
        stale = (_KIND_PARAM_KEYS | _VERB_PARAM_KEYS) - known
        assert not stale, f"declared but no rule accepts them: {sorted(stale)}"
