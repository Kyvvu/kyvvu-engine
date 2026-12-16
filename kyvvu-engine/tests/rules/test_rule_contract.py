# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Freeze the built-in rules' manifest contract for 1.0.

Rule names, enforcement points and params are what a manifest is written
against; after 1.0 a rename or a param change breaks every manifest using it.
``rule_contract.v1.json`` is the reviewed snapshot. Any difference from the
live registry fails here, labelled breaking or additive, and the snapshot is
regenerated only by hand: ``uv run python scripts/update-rule-contract.py``.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.rules import _rule_contract as contract
from tests.rules._rule_contract import ADDITIVE, BREAKING, Change


def _live_registry() -> dict[str, dict[str, Any]]:
    # Other tests register temporary rules in the process-wide singleton, so
    # read the registry the package ships from a fresh interpreter.
    registry: dict[str, dict[str, Any]] = json.loads(subprocess.check_output(
        [
            sys.executable,
            "-c",
            "import json; from kyvvu_engine import PolicyRule; "
            "print(json.dumps(PolicyRule.get_all_rules()))",
        ],
        text=True,
    ))
    return registry


def test_rule_registry_matches_the_frozen_contract() -> None:
    frozen = contract.load_snapshot()
    live = contract.project(_live_registry())
    changes = contract.classify(frozen, live)
    if changes:
        pytest.fail(contract.report(changes), pytrace=False)
    assert live == frozen


def test_snapshot_is_in_canonical_form() -> None:
    """The committed file is exactly what the regeneration script writes."""
    text = contract.SNAPSHOT.read_text(encoding="utf-8")
    assert text == contract.render(json.loads(text)), (
        f"{contract.SNAPSHOT.name} is not canonical; run {contract.REGENERATE}"
    )


@pytest.mark.monorepo
def test_regeneration_script_writes_the_committed_snapshot(tmp_path: Path) -> None:
    script = Path(__file__).resolve().parents[3] / "scripts" / "update-rule-contract.py"
    output = tmp_path / "rule_contract.json"
    subprocess.run(  # noqa: S603 - test invokes a fixed local command with no shell
        [sys.executable, str(script), "--output", str(output)], check=True, capture_output=True,
    )
    assert output.read_text(encoding="utf-8") == contract.SNAPSHOT.read_text(encoding="utf-8")
    check = subprocess.run(  # noqa: S603 - test invokes a fixed local command with no shell
        [sys.executable, str(script), "--check", "--output", str(output)], capture_output=True, text=True,
    )
    assert check.returncode == 0, check.stdout


def test_snapshot_holds_no_documentation() -> None:
    def walk(node: Any, at: str) -> None:
        if isinstance(node, dict):
            assert "description" not in node, f"description frozen at {at}"
            assert "example_params" not in node, f"example_params frozen at {at}"
            for key, value in node.items():
                walk(value, f"{at}.{key}")

    walk(contract.load_snapshot(), "$")


def test_projection_strips_descriptions_at_every_depth_but_keeps_data() -> None:
    registry = {
        "r": {
            "name": "R",
            "description": "doc",
            "example_params": {"p": 1},
            "enforcement_points": ["step_execution", "agent_registration"],
            "params_schema": {
                "p": {
                    "type": "object",
                    "description": "doc",
                    "default": {"description": "data, kept"},
                    "properties": {"q": {"type": "string", "description": "doc"}},
                    "items": {"type": "string", "description": "doc"},
                    "enum": ["b", "a"],
                },
            },
        },
    }
    assert contract.project(registry) == {
        "contract_version": contract.CONTRACT_VERSION,
        "rules": {
            "r": {
                "enforcement_points": ["agent_registration", "step_execution"],
                "params": {
                    "p": {
                        "type": "object",
                        "default": {"description": "data, kept"},
                        "properties": {"q": {"type": "string"}},
                        "items": {"type": "string"},
                        "enum": ["a", "b"],
                    },
                },
            },
        },
    }


# --- the classifier, on synthetic contracts ------------------------------

_BASE: dict[str, Any] = {
    "contract_version": 1,
    "rules": {
        "r": {
            "enforcement_points": ["step_execution"],
            "params": {
                "req": {"type": "string", "required": True},
                "opt": {"type": "string", "required": False},
                "choice": {"type": "string", "required": False, "enum": ["a", "b"]},
                "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": 10},
                "dflt": {"type": "string", "required": False, "default": "x"},
                "where": {"type": "string", "required": True, "path": "full"},
                "obj": {
                    "type": "object",
                    "required": False,
                    "properties": {"inner": {"type": "string", "required": True}},
                },
                "arr": {"type": "array", "required": False, "items": {"type": "string"}},
            },
        },
    },
}


def _edit(change: Any) -> dict[str, Any]:
    after = copy.deepcopy(_BASE)
    change(after["rules"])
    return after


def _params(rules: dict[str, Any]) -> dict[str, Any]:
    params: dict[str, Any] = rules["r"]["params"]
    return params


def _rename_rule(rules: dict[str, Any]) -> None:
    rules["r2"] = rules.pop("r")


CASES: list[tuple[str, Any, set[tuple[str, str]]]] = [
    ("rule removed", lambda rules: rules.pop("r"), {(BREAKING, "rule removed (or renamed)")}),
    ("rule renamed", _rename_rule, {(BREAKING, "rule removed (or renamed)"), (ADDITIVE, "new rule")}),
    ("new rule", lambda rules: rules.update(s={"enforcement_points": ["step_execution"], "params": {}}),
     {(ADDITIVE, "new rule")}),
    ("enforcement point removed", lambda rules: rules["r"].update(enforcement_points=[]),
     {(BREAKING, "enforcement point step_execution removed")}),
    ("enforcement point added",
     lambda rules: rules["r"]["enforcement_points"].append("agent_registration"),
     {(ADDITIVE, "enforcement point agent_registration added")}),
    ("param removed", lambda rules: _params(rules).pop("opt"),
     {(BREAKING, "param opt removed (or renamed)")}),
    ("param renamed", lambda rules: _params(rules).update(opt2=_params(rules).pop("opt")),
     {(BREAKING, "param opt removed (or renamed)"), (ADDITIVE, "new optional param opt2")}),
    ("new required param", lambda rules: _params(rules).update(new={"type": "string", "required": True}),
     {(BREAKING, "new required param new")}),
    ("new optional param", lambda rules: _params(rules).update(new={"type": "string", "required": False}),
     {(ADDITIVE, "new optional param new")}),
    ("new param without a required flag is optional",
     lambda rules: _params(rules).update(new={"type": "string"}),
     {(ADDITIVE, "new optional param new")}),
    ("type changed", lambda rules: _params(rules)["opt"].update(type="array"),
     {(BREAKING, "param opt: type changed from 'string' to 'array'")}),
    ("optional became required", lambda rules: _params(rules)["opt"].update(required=True),
     {(BREAKING, "param opt: optional param became required")}),
    ("required became optional", lambda rules: _params(rules)["req"].update(required=False),
     {(ADDITIVE, "param req: required param became optional")}),
    ("enum value removed", lambda rules: _params(rules)["choice"].update(enum=["a"]),
     {(BREAKING, "param choice: enum value(s) removed: ['b']")}),
    ("enum value added", lambda rules: _params(rules)["choice"].update(enum=["a", "b", "c"]),
     {(ADDITIVE, "param choice: enum value(s) added: ['c']")}),
    ("enum constraint added", lambda rules: _params(rules)["opt"].update(enum=["a"]),
     {(BREAKING, "param opt: enum constraint added: ['a']")}),
    ("enum constraint removed", lambda rules: _params(rules)["choice"].pop("enum"),
     {(ADDITIVE, "param choice: enum constraint removed (any value accepted)")}),
    ("default changed", lambda rules: _params(rules)["dflt"].update(default="y"),
     {(BREAKING, "param dflt: default changed from 'x' to 'y'")}),
    ("default added", lambda rules: _params(rules)["opt"].update(default="z"),
     {(BREAKING, "param opt: default changed from None to 'z'")}),
    ("minimum raised", lambda rules: _params(rules)["limit"].update(minimum=2),
     {(BREAKING, "param limit: minimum raised from 1 to 2")}),
    ("minimum lowered", lambda rules: _params(rules)["limit"].update(minimum=0),
     {(ADDITIVE, "param limit: minimum lowered from 1 to 0")}),
    ("maximum lowered", lambda rules: _params(rules)["limit"].update(maximum=9),
     {(BREAKING, "param limit: maximum lowered from 10 to 9")}),
    ("maximum removed", lambda rules: _params(rules)["limit"].pop("maximum"),
     {(ADDITIVE, "param limit: maximum 10 removed")}),
    ("path grammar changed", lambda rules: _params(rules)["where"].update(path="property"),
     {(BREAKING, "param where: path grammar changed from 'full' to 'property'")}),
    ("nested property removed", lambda rules: _params(rules)["obj"]["properties"].pop("inner"),
     {(BREAKING, "param obj.inner removed (or renamed)")}),
    ("nested optional property added",
     lambda rules: _params(rules)["obj"]["properties"].update(more={"type": "string"}),
     {(ADDITIVE, "new optional param obj.more")}),
    ("nested property type changed",
     lambda rules: _params(rules)["obj"]["properties"]["inner"].update(type="integer"),
     {(BREAKING, "param obj.inner: type changed from 'string' to 'integer'")}),
    ("array item type changed", lambda rules: _params(rules)["arr"]["items"].update(type="integer"),
     {(BREAKING, "param arr[]: type changed from 'string' to 'integer'")}),
    ("items constraint added", lambda rules: _params(rules)["opt"].update(items={"type": "string"}),
     {(BREAKING, "param opt: items constraint added: {'type': 'string'}")}),
    ("items constraint removed", lambda rules: _params(rules)["arr"].pop("items"),
     {(ADDITIVE, "param arr: items constraint removed (any element accepted)")}),
    ("properties constraint added",
     lambda rules: _params(rules)["opt"].update(properties={"k": {"type": "string"}}),
     {(BREAKING, "param opt: properties constraint added: {'k': {'type': 'string'}}")}),
    ("properties constraint removed", lambda rules: _params(rules)["obj"].pop("properties"),
     {(ADDITIVE, "param obj: properties constraint removed (any keys accepted)")}),
    ("unknown spec key", lambda rules: _params(rules)["opt"].update(pattern="^a$"),
     {(BREAKING, "param opt: spec key 'pattern' changed from None to '^a$' "
                 "(unclassified contract key, treated as breaking)")}),
]


@pytest.mark.parametrize("name,edit,expected", CASES, ids=[case[0] for case in CASES])
def test_classifier_labels_each_kind_of_change(
    name: str, edit: Any, expected: set[tuple[str, str]],
) -> None:
    changes = contract.classify(_BASE, _edit(edit))
    assert {(change.severity, change.message) for change in changes} == expected, name


def test_classifier_reports_nothing_for_an_identical_contract() -> None:
    assert contract.classify(_BASE, copy.deepcopy(_BASE)) == []


def test_report_lists_breaking_first_and_says_how_to_proceed() -> None:
    changes = contract.classify(_BASE, _edit(lambda rules: (
        _params(rules).pop("opt"),
        _params(rules).update(new={"type": "string"}),
    )))
    assert changes == [
        Change(BREAKING, "r", "param opt removed (or renamed)"),
        Change(ADDITIVE, "r", "new optional param new"),
    ]
    message = contract.report(changes)
    assert "1 breaking, 1 additive" in message
    assert message.index("[BREAKING]") < message.index("[ADDITIVE]")
    assert "major version" in message
    assert contract.REGENERATE in message


def test_report_for_additive_only_does_not_demand_a_major_version() -> None:
    changes = contract.classify(_BASE, _edit(lambda rules: _params(rules).update(new={"type": "string"})))
    message = contract.report(changes)
    assert "0 breaking, 1 additive" in message
    assert "major version" not in message
    assert contract.REGENERATE in message
