"""``PolicyStore`` refuses a set containing an unloadable policy.

The policy set *is* the enforcement set. There used to be two ways to get this
wrong, and both were chosen at one time or another:

- Raising on the whole batch stops enforcing everything over one bad entry.
- Dropping a policy leaves an operator believing it is installed when it is not.

The decision is to raise, everywhere, and to make the load all or
nothing: the error names the policy, and the store is left exactly as it was,
so a refused *refresh* keeps enforcing the previous, already validated set.
"""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.policy_store import PolicyStore
from kyvvu_engine.schemas import PolicyDefinition


def _policy(name: str, **over):
    base = {
        "id": 1,
        "name": name,
        "enforcement_point": "step_execution",
        "rule_type": "field_not_empty",
        "params": {"field": "kind"},
        "severity": "high",
        "enabled": True,
    }
    base.update(over)
    return base


class TestRefusedLoad:
    """One unloadable policy refuses the load, naming the policy."""

    def test_a_bad_sibling_refuses_the_whole_set(self):
        store = PolicyStore()
        with pytest.raises(PolicyLoadError, match="junk") as info:
            store.load([
                _policy("keeper"),
                _policy("junk", id=2, enforcement_point="task_execution"),
            ])
        assert "task_execution" in str(info.value)
        assert len(store) == 0

    def test_a_disabled_bad_policy_is_still_refused(self):
        """``enabled: false`` does not excuse a policy that cannot be loaded."""
        store = PolicyStore()
        with pytest.raises(PolicyLoadError, match="junk"):
            store.load([
                _policy("keeper"),
                _policy("junk", id=2, enforcement_point="task_execution", enabled=False),
            ])

    def test_a_refused_load_leaves_the_previous_set_untouched(self):
        store = PolicyStore()
        store.load([_policy("keeper")])
        with pytest.raises(PolicyLoadError):
            store.load([_policy("junk", enforcement_point="task_execution")])
        assert [p.name for p in store._policies] == ["keeper"]
        assert len(store.get_applicable("step_execution", "agent-1", None)) == 1

    def test_every_problem_is_listed_in_one_error(self):
        store = PolicyStore()
        with pytest.raises(PolicyLoadError) as info:
            store.load([
                _policy("a", enforcement_point="nowhere"),
                _policy("b", id=2, enforcement_point="also_nowhere"),
            ])
        assert len(info.value.errors) == 2

    def test_an_invalid_regex_is_refused(self):
        store = PolicyStore()
        with pytest.raises(PolicyLoadError, match="invalid regex"):
            store.load([_policy(
                "rx", rule_type="field_matches_regex",
                params={"field": "input.x", "pattern": "[bad"},
            )])

    def test_the_store_no_longer_has_a_dropped_list(self):
        assert not hasattr(PolicyStore(), "dropped")


class TestRetiredScopeKeyIsRefused:
    """``scope`` was renamed to ``enforcement_point``; it is no longer an alias."""

    def test_the_engine_raises_rather_than_dropping(self):
        legacy = _policy("cached-by-old-release")
        legacy["scope"] = legacy.pop("enforcement_point")
        with pytest.raises(PolicyLoadError, match="`scope` was renamed to `enforcement_point`"):
            PolicyEngine().load_policies([legacy])

    def test_both_keys_present_raises_even_when_they_agree(self):
        both = _policy("half-migrated")
        both["scope"] = both["enforcement_point"]
        with pytest.raises(PolicyLoadError, match="half-migrated"):
            PolicyEngine().load_policies([both])

    def test_a_policy_definition_names_the_replacement(self):
        legacy = _policy("direct")
        legacy["scope"] = legacy.pop("enforcement_point")
        with pytest.raises(ValidationError, match="renamed to `enforcement_point`"):
            PolicyDefinition(**legacy)
