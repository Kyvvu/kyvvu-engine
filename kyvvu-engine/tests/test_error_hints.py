# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Errors that say what to do instead of only what is wrong."""
from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from kyvvu_engine.engine import policy_load_problems
from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.manifests import load_manifest_policies
from kyvvu_engine.rules._registry import PolicyRule
from kyvvu_engine.schemas import VALID_COMBINATIONS, ActionKind, Behavior, Verb


class TestUnknownRuleTypeSuggests:
    def test_a_typo_names_the_closest_rule(self) -> None:
        assert "Did you mean 'tainted_path_block'" in PolicyRule.unknown_rule_hint(
            "tainted_path_blokc"
        )

    def test_nothing_close_lists_every_rule(self) -> None:
        hint = PolicyRule.unknown_rule_hint("zzzzzz")
        assert hint.startswith("Valid rule types: ")
        assert all(name in hint for name in PolicyRule.get_all_rules())

    def test_load_problems_carry_the_suggestion(self) -> None:
        problems = policy_load_problems(
            [{"name": "p", "rule_type": "tainted_path_blokc", "enforcement_point": "step_execution"}]
        )
        assert any("Did you mean 'tainted_path_block'" in p for p in problems), problems

    def test_a_manifest_carries_the_suggestion(self, tmp_path: Any) -> None:
        manifest = tmp_path / "m.yml"
        manifest.write_text(
            "name: t\npolicies:\n  - name: typo\n    rule_type: tainted_path_blokc\n"
            "    enforcement_point: step_execution\n    severity: critical\n    params: {}\n"
        )
        with pytest.raises(PolicyLoadError, match="Did you mean 'tainted_path_block'"):
            load_manifest_policies(str(manifest))

    def test_a_nested_typo_suggests_and_still_lists(self) -> None:
        problems = PolicyRule.check_params(
            "not", {"condition": {"rule_type": "history_containz", "params": {}}}
        )
        assert "Did you mean 'history_contains'" in problems[0]
        assert "Valid rule types:" in problems[0]


class TestInvalidCombinationListsTheValidVerbs:
    @pytest.mark.parametrize(
        ("step_type", "verb", "expected"),
        [
            (ActionKind.step_model, Verb.GET, "step.model takes no verb (omit it)."),
            (ActionKind.step_message, Verb.DELETE, "step.message takes: GET, POST."),
            (ActionKind.step_resource, None, "step.resource takes: DELETE, GET, PATCH, POST."),
            (ActionKind.step_exec, Verb.POST, "step.exec takes no verb (omit it)."),
            (ActionKind.task_start, Verb.GET, "task.start takes no verb (omit it)."),
        ],
    )
    def test_message(self, step_type: ActionKind, verb: Verb | None, expected: str) -> None:
        with pytest.raises(ValidationError) as info:
            Behavior(agent_id="a", task_id="t", kind=step_type, verb=verb, step_name="x")
        assert expected in str(info.value)
        assert "VALID_COMBINATIONS" not in str(info.value)

    def test_every_hint_agrees_with_the_table(self) -> None:
        for step_type in ActionKind:
            allowed = {v for t, v in VALID_COMBINATIONS if t is step_type}
            bad = next((v for v in (*Verb, None) if v not in allowed), None)
            if bad is None and None in allowed:
                continue
            if bad is None:
                continue
            with pytest.raises(ValidationError) as info:
                Behavior(agent_id="a", task_id="t", kind=step_type, verb=bad, step_name="x")
            for v in allowed:
                if v is not None:
                    assert v.value in str(info.value)
