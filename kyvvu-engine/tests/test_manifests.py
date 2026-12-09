# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Tests for the canonical manifest parser.

Manifest-YAML-to-policy conversion used to live only in
``kyvvu-api/app/repos/manifest_validator.py``, which is why the manifests in
``kyvvu-manifests-public`` could not be run without the platform. These tests
pin the parser that replaced it: the message contract the API adapter depends
on, the refusal to load an invalid manifest, and — the part that matters most —
that every manifest in the repository's own corpus parses **and** loads into a
real :class:`~kyvvu_engine.engine.PolicyEngine` in full.

A parser that accepts a file establishes nothing on its own; the corpus test
asserts against the engine, because "loadable" is the only property a user
cares about.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.manifests import (
    ManifestError,
    load_manifest,
    load_manifest_policies,
    parse_manifest,
    split_path_list,
)
from kyvvu_engine.schemas import PolicyLoadState

_VALID = """\
name: OWASP-ish
description: A description
version: "1.0"
policies:
  - name: Code execution requires a preceding gate
    description: ASI05
    rule_type: step_requires_gate
    params:
      target_kinds: ["step.exec"]
    severity: critical
    enforcement_point: step_execution
  - name: High-risk only
    rule_type: field_not_empty
    params:
      field: purpose
    severity: high
    enforcement_point: agent_registration
    risk_classification: high
"""

# Engine-owned contract fixtures, independent of all published manifests.
_CORPUS = Path(__file__).parent / "fixtures" / "manifests"


def _corpus_files() -> list[Path]:
    return sorted(_CORPUS.rglob("*.yaml"))


class TestParseManifest:
    def test_a_full_manifest_parses_into_policy_dicts(self) -> None:
        result = parse_manifest(_VALID)

        assert result.valid is True
        assert result.name == "OWASP-ish"
        assert result.description == "A description"
        assert result.version == "1.0"
        assert result.policy_count == 2

        first = result.policy_dicts()[0]
        assert first == {
            "name": "Code execution requires a preceding gate",
            "rule_type": "step_requires_gate",
            "severity": "critical",
            "enforcement_point": "step_execution",
            "params": {"target_kinds": ["step.exec"]},
            "description": "ASI05",
            "manifest_name": "OWASP-ish",
        }
        # manifest_id means "Assignment row id" to the platform, and a file on
        # disk has no assignment behind it. Inventing one would fabricate
        # provenance rather than report it.
        assert "manifest_id" not in first

    def test_risk_classification_survives_onto_the_policy(self) -> None:
        second = parse_manifest(_VALID).policy_dicts()[1]
        assert second["risk_classification"] == "high"

    def test_the_retired_scope_key_is_refused_with_its_replacement(self) -> None:
        """``scope`` was renamed to ``enforcement_point``; it is no longer read."""
        result = parse_manifest(
            "name: Legacy\npolicies:\n"
            "  - name: P\n    rule_type: field_not_empty\n"
            "    params:\n      field: step_name\n"
            "    severity: low\n    scope: step_execution\n"
        )
        assert result.valid is False
        assert result.policies == []
        assert len(result.load_errors) == 1
        assert "`scope` was renamed to `enforcement_point`" in result.errors[0]

    def test_a_policy_with_both_scope_and_enforcement_point_is_refused(self) -> None:
        result = parse_manifest(
            "name: Half\npolicies:\n"
            "  - name: P\n    rule_type: field_not_empty\n"
            "    params:\n      field: step_name\n"
            "    severity: low\n    enforcement_point: step_execution\n"
            "    scope: agent_registration\n"
        )
        assert result.valid is False
        assert "`scope` was renamed to `enforcement_point`" in result.errors[0]

    def test_loading_a_manifest_with_scope_raises_policy_load_error(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "legacy.yaml"
        path.write_text(
            "name: Legacy\npolicies:\n"
            "  - name: P\n    rule_type: field_not_empty\n"
            "    params:\n      field: step_name\n"
            "    severity: low\n    scope: step_execution\n",
            encoding="utf-8",
        )
        with pytest.raises(PolicyLoadError, match="renamed to `enforcement_point`") as info:
            load_manifest_policies(path)
        # Refusing to load must not look like an unusable *file*, which
        # callers degrade around.
        assert not isinstance(info.value, ManifestError)

    def test_every_error_is_collected_not_just_the_first(self) -> None:
        result = parse_manifest(
            "name: Bad\npolicies:\n"
            "  - name: A\n    rule_type: field_not_empty\n    params: {field: input.x}\n"
            "    severity: extreme\n    enforcement_point: step_execution\n"
            "  - name: B\n    rule_type: field_not_empty\n    params: {field: input.x}\n"
            "    severity: low\n    enforcement_point: nowhere\n"
        )
        assert result.valid is False
        assert len(result.errors) == 2
        assert "invalid severity" in result.errors[0]
        assert "invalid enforcement_point" in result.errors[1]

    @pytest.mark.parametrize(
        ("content", "fragment"),
        [
            ("name: [unterminated", "parse error"),
            ("- one\n- two\n", "mapping"),
            ("", "mapping"),
            ("policies: []\n", "'name'"),
            ("name: 5\npolicies: []\n", "must be a string"),
            ("name: T\n", "'policies'"),
            ("name: T\npolicies: nope\n", "must be a list"),
            ("name: T\npolicies:\n  - name: P\n", "missing required"),
            ("name: T\npolicies:\n  - just a string\n", "must be a mapping"),
        ],
    )
    def test_structural_problems_are_errors(self, content: str, fragment: str) -> None:
        result = parse_manifest(content)
        assert result.valid is False
        assert any(fragment in error for error in result.errors), result.errors

    def test_an_empty_policy_list_warns_but_is_valid(self) -> None:
        result = parse_manifest("name: Empty\npolicies: []\n")
        assert result.valid is True
        assert any("no policies" in warning.lower() for warning in result.warnings)

    def test_an_unknown_risk_classification_only_warns(self) -> None:
        result = parse_manifest(
            "name: T\npolicies:\n  - name: P\n    rule_type: field_not_empty\n"
            "    params:\n      field: step_name\n"
            "    severity: low\n    enforcement_point: step_execution\n"
            "    risk_classification: martian\n"
        )
        assert result.valid is True
        assert any("risk_classification" in warning for warning in result.warnings)

    def test_an_unknown_rule_type_is_a_load_error(self) -> None:
        """The parser and the engine give the same verdict on the same file."""
        result = parse_manifest(
            "name: T\npolicies:\n  - name: P\n    rule_type: no_such_rule\n"
            "    severity: low\n    enforcement_point: step_execution\n"
        )
        assert result.valid is False
        assert any("unknown rule_type 'no_such_rule'" in e for e in result.errors)
        assert result.load_errors

        with pytest.raises(PolicyLoadError, match="no_such_rule"):
            PolicyEngine().load_policies(result.policy_dicts())

    def test_a_duplicate_policy_name_is_a_load_error(self) -> None:
        body = (
            "  - name: P\n    rule_type: field_not_empty\n    params: {field: input.x}\n"
            "    severity: low\n    enforcement_point: step_execution\n"
        )
        result = parse_manifest("name: T\npolicies:\n" + body + body)
        assert result.valid is False
        assert any("duplicate policy name" in e for e in result.errors)
        assert result.load_errors

    def test_non_mapping_params_are_a_load_error(self) -> None:
        result = parse_manifest(
            "name: T\npolicies:\n  - name: P\n    rule_type: field_not_empty\n"
            "    params: [1, 2]\n    severity: low\n    enforcement_point: step_execution\n"
        )
        assert result.valid is False
        assert any("params must be a mapping" in e for e in result.errors)


class TestLoadFromDisk:
    def test_a_missing_file_raises_manifest_error(self, tmp_path: Path) -> None:
        with pytest.raises(ManifestError, match="not found"):
            load_manifest(tmp_path / "nope.yaml")

    def test_load_manifest_policies_refuses_an_invalid_manifest(self, tmp_path: Path) -> None:
        """Loading the entries that happened to parse is the local policy support failure mode.

        A partially loaded set is a configuration that looks populated and
        enforces less than it claims.
        """
        path = tmp_path / "bad.yaml"
        path.write_text(
            "name: Bad\npolicies:\n  - name: A\n    rule_type: field_not_empty\n"
            "    params: {field: input.x}\n"
            "    severity: extreme\n    enforcement_point: step_execution\n",
            encoding="utf-8",
        )
        with pytest.raises(ManifestError) as exc_info:
            load_manifest_policies(path)
        assert "invalid severity" in str(exc_info.value)
        assert exc_info.value.errors

    def test_several_manifests_load_in_the_order_given(self, tmp_path: Path) -> None:
        first = tmp_path / "one.yaml"
        second = tmp_path / "two.yaml"
        for path, name, policy in (
            (first, "One", "A"),
            (second, "Two", "B"),
        ):
            path.write_text(
                f"name: {name}\npolicies:\n  - name: {policy}\n"
                "    rule_type: field_not_empty\n    params:\n      field: step_name\n"
                "    severity: low\n    enforcement_point: step_execution\n",
                encoding="utf-8",
            )

        policies = load_manifest_policies(f"{first},{second}")
        assert [p["name"] for p in policies] == ["A", "B"]
        assert [p["manifest_name"] for p in policies] == ["One", "Two"]

    def test_a_comma_separated_value_is_split_in_a_list_too(
        self, tmp_path: Path
    ) -> None:
        """``["a.yaml,b.yaml"]`` and ``"a.yaml,b.yaml"`` must agree.

        Splitting only the bare-string branch made ``kyvvu try -m
        "a,b"`` (which arrives as a one-element list) fail on a path spelled
        ``a.yaml,b.yaml`` while the same value through ``kyvvu serve
        --policy-file`` worked.
        """
        first = tmp_path / "one.yaml"
        second = tmp_path / "two.yaml"
        for path, name, policy in ((first, "One", "A"), (second, "Two", "B")):
            path.write_text(
                f"name: {name}\npolicies:\n  - name: {policy}\n"
                "    rule_type: field_not_empty\n    params:\n      field: step_name\n"
                "    severity: low\n    enforcement_point: step_execution\n",
                encoding="utf-8",
            )

        joined = f"{first},{second}"
        assert [p["name"] for p in load_manifest_policies([joined])] == ["A", "B"]
        assert load_manifest_policies([joined]) == load_manifest_policies(joined)

    def test_no_path_at_all_is_an_error(self) -> None:
        with pytest.raises(ManifestError, match="No manifest path"):
            load_manifest_policies("  ,  ")

    def test_split_path_list_drops_blanks_and_keeps_order(self) -> None:
        assert split_path_list(" a.yaml , ,b.yaml ") == ["a.yaml", "b.yaml"]


class TestTheRepositoryCorpus:
    """Every manifest we ship must load and enforce from disk."""

    def test_the_corpus_is_where_the_test_thinks_it_is(self) -> None:
        """Guard the guard: a moved corpus must fail, not silently pass."""
        assert _CORPUS.is_dir(), _CORPUS
        assert len(_corpus_files()) >= 10

    @pytest.mark.parametrize("path", _corpus_files(), ids=lambda p: p.stem)
    def test_each_manifest_loads_and_enforces_in_full(self, path: Path) -> None:
        result = load_manifest(path)
        assert result.valid is True, result.errors

        engine = PolicyEngine()
        engine.load_policies(result.policy_dicts())
        report = engine.load_report()

        assert report.offered == result.policy_count
        assert report.enforcing == result.policy_count
        assert report.state is PolicyLoadState.enforcing
