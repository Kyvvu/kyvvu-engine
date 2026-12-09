# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""A policy whose ``params`` do not match its rule's schema raises at load.

Every load path reaches one check, ``PolicyRule.check_params``, and every one
raises :class:`PolicyLoadError` rather than dropping the policy: a required key
missing, a key the rule does not know, a value of the wrong type. Before this,
a policy missing ``taint_kind`` loaded, logged "Loaded 1 policies", and
raised ``KeyError`` on the first step; one naming ``blocked_step_types`` (not a
param of anything) loaded as ``enforcing`` and ignored the key.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from kyvvu_engine import PolicyEngine, PolicyLoadError, PolicyRule
from kyvvu_engine.manifests import (
    ManifestError,
    load_manifest_policies,
    parse_manifest,
)

REPO = Path(__file__).resolve().parents[2]

# Every directory that ships manifests. The API library copies files under
# kyvvu-manifests-public; the baseline package holds the only copy of its own.
_SHIPPED = [
    REPO / "kyvvu-engine" / "tests" / "fixtures" / "manifests",
    REPO / "kyvvu-engine" / "tests" / "fixtures" / "manifests",
    REPO / "kyvvu-engine" / "tests" / "fixtures" / "manifests",
]


def _policy(rule_type: str, params: dict[str, Any], name: str = "p") -> dict[str, Any]:
    return {
        "id": 1,
        "name": name,
        "enforcement_point": "step_execution",
        "rule_type": rule_type,
        "params": params,
        "severity": "high",
    }


def _manifest(rule_type: str, params_yaml: str) -> str:
    return (
        "name: M\npolicies:\n"
        f"  - name: P\n    rule_type: {rule_type}\n    severity: low\n"
        "    enforcement_point: step_execution\n"
        f"    params:\n{params_yaml}"
    )


class TestCheckParams:
    def test_the_documented_example_params_are_valid_for_every_rule(self) -> None:
        for name, meta in PolicyRule.get_all_rules().items():
            assert PolicyRule.check_params(name, meta["example_params"]) == [], name

    def test_missing_required_key_names_the_rule_key_and_valid_keys(self) -> None:
        problems = PolicyRule.check_params(
            "tainted_path_block", {"target_kinds": ["step.exec"]}
        )
        assert len(problems) == 1
        assert "missing required param 'taint_kind'" in problems[0]
        assert "rule 'tainted_path_block'" in problems[0]
        assert "taint_kind (required)" in problems[0]
        assert "target_verb" in problems[0]

    def test_unknown_key_is_reported_with_a_suggestion(self) -> None:
        problems = PolicyRule.check_params(
            "tainted_path_block",
            {
                "taint_kind": "step.credential",
                "target_kinds": ["step.exec"],
                "blocked_step_types": ["step.exec"],
            },
        )
        assert len(problems) == 1
        assert "unknown param 'blocked_step_types'" in problems[0]
        assert "Valid params:" in problems[0]

    def test_the_blocked_step_types_example_also_misses_the_required_key(self) -> None:
        """The June-deck spelling: unknown key AND the required key it replaced."""
        problems = PolicyRule.check_params(
            "tainted_path_block",
            {"taint_kind": "step.credential", "blocked_step_types": ["step.exec"]},
        )
        assert any("unknown param 'blocked_step_types'" in p for p in problems)
        assert any("missing required param 'target_kinds'" in p for p in problems)

    def test_wrong_type_is_reported(self) -> None:
        problems = PolicyRule.check_params(
            "tainted_path_block",
            {"taint_kind": "step.credential", "target_kinds": "step.exec"},
        )
        assert problems == [
            "rule 'tainted_path_block': param 'target_kinds' must be array, got str."
        ]

    def test_a_boolean_is_not_an_integer(self) -> None:
        problems = PolicyRule.check_params(
            "execution_max_steps", {"kind": "step.exec", "max_steps": True}
        )
        assert problems == [
            "rule 'execution_max_steps': param 'max_steps' must be integer, got bool."
        ]

    def test_none_on_an_optional_param_is_unset_but_not_on_a_required_one(self) -> None:
        assert PolicyRule.check_params(
            "field_not_empty", {"field": "input.x", "nothing": None}
        ) != []  # unknown key still reported
        problems = PolicyRule.check_params("field_not_empty", {"field": None})
        assert problems == [
            "rule 'field_not_empty': param 'field' must be string, got NoneType."
        ]

    def test_engine_internal_underscore_keys_are_allowed(self) -> None:
        assert (
            PolicyRule.check_params(
                "field_not_empty", {"field": "step_name", "_policy_id": 7}
            )
            == []
        )

    def test_nested_compound_conditions_are_checked(self) -> None:
        problems = PolicyRule.check_params(
            "all_of",
            {
                "conditions": [
                    {"rule_type": "field_not_empty", "params": {"field": "a"}},
                    {"rule_type": "not", "params": {"condition": {
                        "rule_type": "field_not_empty", "params": {}}}},
                ]
            },
        )
        assert len(problems) == 1
        assert "missing required param 'field'" in problems[0]
        assert "in a condition of" in problems[0]

    def test_an_unknown_nested_rule_type_is_reported(self) -> None:
        problems = PolicyRule.check_params(
            "any_of", {"conditions": [{"rule_type": "nope", "params": {}}]}
        )
        assert "unknown rule_type 'nope'" in problems[0]

    def test_an_unregistered_rule_type_is_not_this_checks_business(self) -> None:
        assert PolicyRule.check_params("nope", {"anything": 1}) == []

    def test_validate_rule_params_returns_the_same_findings(self) -> None:
        ok, message = PolicyEngine.validate_rule_params("field_not_empty", {})
        assert ok is False
        assert message is not None and "missing required param 'field'" in message
        assert PolicyEngine.validate_rule_params("field_not_empty", {"field": "input.x"}) == (
            True,
            None,
        )
        assert PolicyEngine.validate_rule_params("nope", {}) == (
            False,
            "Unknown rule type: 'nope'",
        )


class TestEngineLoadRaises:
    def test_load_policies_raises_and_names_the_policy(self) -> None:
        engine = PolicyEngine()
        with pytest.raises(PolicyLoadError) as info:
            engine.load_policies(
                [_policy("tainted_path_block", {"target_kinds": ["step.exec"]}, "t1")]
            )
        assert "Policy 't1'" in str(info.value)
        assert "taint_kind" in str(info.value)
        assert len(info.value.errors) == 1

    def test_every_problem_in_the_set_is_reported_at_once(self) -> None:
        engine = PolicyEngine()
        with pytest.raises(PolicyLoadError) as info:
            engine.load_policies(
                [
                    _policy("field_not_empty", {}, "a"),
                    _policy("field_not_empty", {"field": "input.x", "bogus": 1}, "b"),
                ]
            )
        assert len(info.value.errors) == 2

    def test_a_refused_load_leaves_the_previous_set_untouched(self) -> None:
        engine = PolicyEngine()
        engine.load_policies([_policy("field_not_empty", {"field": "input.x"}, "good")])
        with pytest.raises(PolicyLoadError):
            engine.load_policies(
                [_policy("field_not_empty", {"field": "input.x"}, "also-good"),
                 _policy("field_not_empty", {}, "bad")]
            )
        assert engine.policy_count() == 1

    def test_an_unknown_rule_type_raises(self) -> None:
        engine = PolicyEngine()
        with pytest.raises(PolicyLoadError, match="no_such_rule"):
            engine.load_policies([_policy("no_such_rule", {"x": 1})])
        assert engine.policy_count() == 0


class TestManifestPaths:
    def test_parse_manifest_reports_params_as_load_errors(self) -> None:
        result = parse_manifest(_manifest("field_not_empty", "      bogus: 1\n"))
        assert result.valid is False
        assert len(result.load_errors) == 2  # missing 'field' and unknown 'bogus'
        assert all("(P)" in e for e in result.load_errors)

    def test_loading_a_bad_manifest_raises_policy_load_error_not_manifest_error(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "bad.yaml"
        path.write_text(_manifest("field_not_empty", "      bogus: 1\n"), encoding="utf-8")
        with pytest.raises(PolicyLoadError) as info:
            load_manifest_policies(path)
        assert not isinstance(info.value, ManifestError)
        assert "unknown param 'bogus'" in str(info.value)

    def test_manifest_error_is_a_policy_load_error(self) -> None:
        assert issubclass(ManifestError, PolicyLoadError)

    def test_a_runner_with_a_bad_sole_policy_file_raises_rather_than_degrading(
        self, tmp_path: Path
    ) -> None:
        from kyvvu_engine import KyvvuRunner, KyvvuSettings

        path = tmp_path / "bad.yaml"
        path.write_text(_manifest("field_not_empty", "      bogus: 1\n"), encoding="utf-8")
        settings = KyvvuSettings(
            api_url="",
            api_key=None,
            agent_key=None,
            policy_cache_path="",
            log_location="none",
            incident_location="none",
            sweep_enabled=False,
            policy_file=str(path),
        )
        with pytest.raises(PolicyLoadError):
            KyvvuRunner(settings=settings).ensure_policies()


class TestShippedManifestsAreValid:
    @pytest.mark.parametrize(
        "path",
        sorted(p for root in _SHIPPED for p in root.rglob("*.yaml")),
        ids=lambda p: p.name,
    )
    def test_manifest_loads(self, path: Path) -> None:
        policies = load_manifest_policies(path)
        PolicyEngine().load_policies(policies)
