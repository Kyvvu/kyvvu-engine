# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Step types and verbs inside compound conditions are validated.

A misspelled step type or verb used to be refused at the top level of a policy's
params but accepted inside ``not`` / ``all_of`` / ``any_of``, where it loaded,
was evaluated on every step and matched nothing. Verbs were not validated at any
level. The validation now descends into every nested condition, in both the
load path (``PolicyDefinition``) and manifest validation
(``PolicyRule.check_params``).
"""
from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.manifests import load_manifest_policies
from kyvvu_engine.policy_store import PolicyStore
from kyvvu_engine.rules._registry import PolicyRule
from kyvvu_engine.schemas import _VERB_PARAM_KEYS, PolicyDefinition, vocabulary_problems


def _policy(rule_type: str, params: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": "p",
        "enforcement_point": "step_execution",
        "rule_type": rule_type,
        "params": params,
        "severity": "critical",
    }


def _cond(step_type: str, verb: str | None = None) -> dict[str, Any]:
    params: dict[str, Any] = {"kind": step_type, "count_attempts": True}
    if verb is not None:
        params["verb"] = verb
    return {"rule_type": "history_contains", "params": params}


NESTED = {
    "not": lambda c: {"condition": c},
    "all_of": lambda c: {"conditions": [_cond("step.model"), c]},
    "any_of": lambda c: {"conditions": [c, _cond("step.model")]},
}


class TestNestedStepTypes:
    @pytest.mark.parametrize("compound", sorted(NESTED))
    def test_a_misspelled_step_type_in_a_condition_is_refused(self, compound: str) -> None:
        params = NESTED[compound](_cond("step.mesage", "POST"))
        with pytest.raises(ValidationError, match=r"nested condition.*step\.mesage"):
            PolicyDefinition(**_policy(compound, params))

    def test_two_levels_down_is_refused(self) -> None:
        inner = {"rule_type": "not", "params": {"condition": _cond("step.mesage")}}
        params = {"conditions": [_cond("step.model"), inner]}
        with pytest.raises(ValidationError, match=r"step\.mesage"):
            PolicyDefinition(**_policy("all_of", params))

    def test_list_valued_nested_param_is_refused(self) -> None:
        cond = {
            "rule_type": "step_requires_gate",
            "params": {"target_kinds": ["step.message", "step.nope"]},
        }
        with pytest.raises(ValidationError, match=r"step\.nope"):
            PolicyDefinition(**_policy("not", {"condition": cond}))

    @pytest.mark.parametrize("compound", sorted(NESTED))
    def test_valid_nested_policies_still_load(self, compound: str) -> None:
        params = NESTED[compound](_cond("step.message", "POST"))
        assert PolicyDefinition(**_policy(compound, params)).params

    def test_the_policy_store_refuses_the_whole_load(self) -> None:
        params = NESTED["not"](_cond("step.mesage"))
        with pytest.raises(PolicyLoadError, match=r"step\.mesage"):
            PolicyStore().load([_policy("not", params)])


class TestVerbs:
    @pytest.mark.parametrize("bad", ["post", "PUT", "Get", ""])
    def test_a_bad_verb_is_refused_at_top_level(self, bad: str) -> None:
        with pytest.raises(ValidationError, match="unknown verb"):
            PolicyDefinition(
                **_policy(
                    "tainted_path_block",
                    {"taint_kind": "step.resource", "target_kinds": ["step.message"], "target_verb": bad},
                )
            )

    def test_a_bad_verb_in_a_condition_is_refused(self) -> None:
        params = NESTED["not"](_cond("step.message", "PUT"))
        with pytest.raises(ValidationError, match=r"nested condition.*unknown verb 'PUT'"):
            PolicyDefinition(**_policy("not", params))

    def test_none_means_unset(self) -> None:
        assert vocabulary_problems({"kind": "step.gate", "verb": None}) == []

    def test_every_verb_param_of_every_rule_is_declared(self) -> None:
        """A rule that adds a verb-valued param must be added to the set."""
        verb_like = {
            key
            for meta in PolicyRule.get_all_rules().values()
            for key in (meta.get("params_schema") or {})
            # ``_verbs`` too: ``target_verbs`` was missed by a ``_verb``-only
            # match and loaded unchecked until the rule-contract freeze.
            if key in {"verb", "verbs"} or key.endswith(("_verb", "_verbs"))
        }
        assert verb_like <= _VERB_PARAM_KEYS, sorted(verb_like - _VERB_PARAM_KEYS)


class TestManifestValidation:
    """``check_params`` reports nested findings too (manifests, the API)."""

    def test_check_params_names_the_nested_value(self) -> None:
        params = NESTED["not"](_cond("step.mesage", "POST"))
        problems = PolicyRule.check_params("not", params)
        assert any("step.mesage" in p and "unknown step type" in p for p in problems), problems

    def test_check_params_reports_a_nested_verb(self) -> None:
        params = NESTED["any_of"](_cond("step.message", "SEND"))
        problems = PolicyRule.check_params("any_of", params)
        assert any("unknown verb 'SEND'" in p for p in problems), problems

    def test_a_manifest_with_a_nested_typo_is_refused(self, tmp_path: Any) -> None:
        manifest = tmp_path / "m.yml"
        manifest.write_text(
            "name: t\npolicies:\n"
            "  - name: typo\n    rule_type: not\n    enforcement_point: step_execution\n"
            "    severity: critical\n    params:\n      condition:\n"
            "        rule_type: history_contains\n"
            "        params: {kind: step.mesage, count_attempts: true, verb: POST}\n"
        )
        with pytest.raises(Exception, match=r"step\.mesage"):
            load_manifest_policies([str(manifest)])
