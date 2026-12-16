"""The retired PII rule is unavailable in policies and shipped guidance."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from kyvvu_engine import PolicyEngine, PolicyLoadError
from kyvvu_engine.manifests import load_manifest_policies
from kyvvu_engine.rules import content

_ROOT = Path(__file__).resolve().parents[2]
# The file each manifest is edited in, and the API library's copy of it, if any:
# kyvvu-baseline holds the only copy of the manifests it ships.
_MANIFESTS = {
    "kyvvu-engine/tests/fixtures/manifests/claude-code-safety.yaml": (None, "1.0.3"),
    "kyvvu-engine/tests/fixtures/manifests/data-exfiltration-guard.yaml": (
        "data-exfiltration-guard.yaml", "1.0.2",
    ),
    "kyvvu-engine/tests/fixtures/manifests/healthcare-nen7510-hipaa.yaml": (
        "healthcare-nen7510-hipaa.yaml", "1.0.2",
    ),
}
_GUIDES = (
    "docs/policies/creating.md",
    "docs/policies/templates.md",
    "docs/concepts/behaviors.md",
    "kyvvu-engine/README.md",
)
_ENGINE_MODULES = (
    "kyvvu-engine/kyvvu_engine/rules/content.py",
    "kyvvu-engine/kyvvu_engine/policy_store.py",
    "kyvvu-engine/kyvvu_engine/engine.py",
)


def test_retired_pii_rule_has_no_engine_implementation_or_references() -> None:
    assert not hasattr(content, "check_pii_in_request")
    for module in _ENGINE_MODULES:
        assert "pii_in_request" not in (_ROOT / module).read_text(), module


@pytest.mark.parametrize("wrapper", ["direct", "all_of", "any_of", "not"])
def test_pii_rule_is_unknown_at_every_condition_depth(wrapper: str) -> None:
    condition = {"rule_type": "pii_in_request", "params": {"patterns": [r"\d{3}"]}}
    if wrapper == "direct":
        policy = condition
    elif wrapper == "not":
        policy = {"rule_type": "not", "params": {"condition": condition}}
    else:
        policy = {
            "rule_type": wrapper,
            "params": {"conditions": [
                {"rule_type": "field_not_empty", "params": {"field": "input.reason"}},
                {"rule_type": "not", "params": {"condition": condition}},
            ]},
        }

    with pytest.raises(PolicyLoadError, match="unknown rule_type 'pii_in_request'"):
        PolicyEngine().load_policies([{
            "name": "Old PII policy",
            "enforcement_point": "step_execution",
            "severity": "high",
            **policy,
        }])


@pytest.mark.monorepo
def test_rule_reference_lists_the_26_available_rules() -> None:
    reference = (_ROOT / "docs/policies/rules-reference.md").read_text()
    assert "All 26 built-in rule functions" in reference
    assert "The engine ships with 26 built-in rules" in reference
    documented = re.findall(r"^\| `([a-z_]+)` \|", reference, re.MULTILINE)
    registry = json.loads(subprocess.check_output([
        sys.executable, "-c",
        "import json; from kyvvu_engine import PolicyRule; "
        "print(json.dumps(PolicyRule.get_all_rules()))",
    ], text=True))
    assert len(documented) == len(set(documented)) == len(registry) == 26
    assert set(documented) == set(registry)
    assert "pii_in_request" not in registry


@pytest.mark.parametrize("public_path,bundle_name,old_version", [
    (public_path, bundle_name, old_version)
    for public_path, (bundle_name, old_version) in _MANIFESTS.items()
])
def test_updated_public_manifest_is_mirrored_and_loadable(
    public_path: str, bundle_name: str | None, old_version: str,
) -> None:
    public = _ROOT / public_path
    manifest = yaml.safe_load(public.read_text())
    assert tuple(map(int, manifest["version"].split("."))) > tuple(map(int, old_version.split(".")))
    assert all(policy["rule_type"] != "pii_in_request" for policy in manifest["policies"])
    PolicyEngine().load_policies(load_manifest_policies(public))


@pytest.mark.monorepo
@pytest.mark.parametrize("guide", _GUIDES)
def test_current_guidance_does_not_offer_the_pii_rule(guide: str) -> None:
    assert "pii_in_request" not in (_ROOT / guide).read_text()


@pytest.mark.monorepo
def test_rule_reference_explains_pii_rule_retirement() -> None:
    reference = (_ROOT / "docs/policies/rules-reference.md").read_text()
    assert "The `pii_in_request` rule is retired" in reference
    assert "unknown `rule_type`" in reference
    assert "`field_matches_regex`" in reference
    assert "`tainted_path_block`" in reference
