"""Every checked-in case is executable; every built-in rule has both outcomes."""

import json

import yaml

from tests.test_policy_conformance import ROOT, run


def test_repository_suite():
    result = run(ROOT / "conformance/policies")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "SKIP" not in result.stdout


def test_every_builtin_rule_has_both_decisions():
    contract = json.loads((ROOT / "kyvvu-engine/tests/rules/rule_contract.v1.json").read_text())
    decisions = {}
    for path in (ROOT / "conformance/policies").rglob("*.yaml"):
        data = yaml.safe_load(path.read_text())
        if data.get("source", "available") == "available":
            decisions.setdefault(data["policy"]["rule_type"], set()).update(
                step["expect"] for step in data["action_sequence"] if "expect" in step
            )
    assert set(decisions) == set(contract["rules"])
    assert all({"allow", "block"} <= outcomes for outcomes in decisions.values()), decisions
