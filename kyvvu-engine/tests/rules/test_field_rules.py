"""Scenario tests for field rules: field_not_empty, field_in_list, field_matches_regex.

Each rule has:
- violation case: triggers the rule → action == block
- clean case: does not trigger the rule → action == allow
- boundary case: exactly at the limit → documented edge behavior

Google Python Style Guide: https://google.github.io/styleguide/pyguide.html
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.schemas import (
    Action,
    ActionKind,
    Behavior,
    EvalContext,
    Verb,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _policy(rule_type: str, params: dict, **kw) -> dict:
    """Build a minimal policy dict for engine.load_policies()."""
    base = {
        "id": 1,
        "name": f"test-{rule_type}",
        "enforcement_point": "step_execution",
        "rule_type": rule_type,
        "params": params,
        "severity": "critical",
        "enabled": True,
        "agent_id": None,
        "risk_classification": None,
    }
    base.update(kw)
    return base


def _b(
    step_type: ActionKind,
    verb: Verb | None = None,
    *,
    task_id: str = "t1",
    agent_id: str = "a1",
    properties: dict | None = None,
    input: dict | None = None,
) -> Behavior:
    """Build a Behavior with an auto-derived verb."""
    _NO_VERB = {
        ActionKind.task_start, ActionKind.task_end, ActionKind.task_error, ActionKind.task_idle,
        ActionKind.step_exec, ActionKind.step_gate, ActionKind.step_unknown,
    }
    _DEFAULT_VERB = {
        ActionKind.step_model: None,
        ActionKind.step_credential: Verb.GET,
        ActionKind.step_resource: Verb.GET,
        ActionKind.step_message: Verb.POST,
        ActionKind.step_self: Verb.GET,
    }
    if verb is None and step_type not in _NO_VERB:
        verb = _DEFAULT_VERB.get(step_type, Verb.GET)
    return Behavior(
        agent_id=agent_id,
        task_id=task_id,
        timestamp=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        kind=step_type,
        verb=verb,
        step_name=step_type.value.replace(".", "_"),
        properties=properties or {},
        input=input,
    )


def _ctx(agent_id: str = "a1", risk_classification: str = "minimal") -> EvalContext:
    """Build a minimal EvalContext."""
    return EvalContext(
        agent_id=agent_id,
        task_id="t1",
        environment="development",
        risk_classification=risk_classification,
    )


def _fresh_engine(policies: list[dict]) -> PolicyEngine:
    """Return a PolicyEngine loaded with the given policies."""
    engine = PolicyEngine()
    engine.load_policies(policies)
    return engine


# ---------------------------------------------------------------------------
# field_not_empty
# ---------------------------------------------------------------------------


class TestFieldNotEmpty:
    """Scenario tests for the field_not_empty rule.

    Boundary: field present but set to empty string → violation.
    Passes when field has any non-empty, non-None value.
    """

    def test_violation_missing_field_value(self):
        """field_not_empty: step_type empty via merged input → violation."""
        engine = _fresh_engine([_policy("field_not_empty", {"field": "input.owner_field"})])
        b = _b(ActionKind.step_model, input={"owner_field": ""})
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        assert result.action == Action.block, (
            "field with empty string value must be blocked"
        )
        assert any(pr.violated for pr in result.policies)

    def test_clean_field_present(self):
        """field_not_empty: field has a non-empty value → passes."""
        engine = _fresh_engine([_policy("field_not_empty", {"field": "input.owner_field"})])
        b = _b(ActionKind.step_model, input={"owner_field": "owner@example.com"})
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        assert result.action == Action.allow

    def test_violation_none_value(self):
        """field_not_empty: field explicitly set to None → violation."""
        engine = _fresh_engine([_policy("field_not_empty", {"field": "input.owner_field"})])
        b = _b(ActionKind.step_model, input={"owner_field": None})
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        assert result.action == Action.block

    def test_boundary_step_type_field_present_in_data(self):
        """field_not_empty on step_type itself: always present → always passes."""
        engine = _fresh_engine([_policy("field_not_empty", {"field": "kind"})])
        b = _b(ActionKind.step_model)
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        # step_type is always provided by the engine — this should always pass
        assert result.action == Action.allow

    def test_dot_path_property_violation(self):
        """field_not_empty: dot-path access to properties — missing host → violation."""
        engine = _fresh_engine([_policy("field_not_empty", {"field": "properties.target.host"})])
        b = _b(ActionKind.step_resource, Verb.GET, properties={"target": {}})
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        assert result.action == Action.block

    def test_dot_path_property_clean(self):
        """field_not_empty: dot-path access — host present → passes."""
        engine = _fresh_engine([_policy("field_not_empty", {"field": "properties.target.host"})])
        b = _b(ActionKind.step_resource, Verb.GET, properties={"target": {"host": "api.example.com"}})
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# field_in_list
# ---------------------------------------------------------------------------


class TestFieldInList:
    """Scenario tests for the field_in_list rule.

    Boundary: field value is the last item in the allowed list → passes.
    """

    def test_violation_step_type_not_in_list(self):
        """field_in_list: step_type not in allowed list → violation."""
        engine = _fresh_engine([
            _policy("field_in_list", {"field": "kind", "values": ["step.model", "step.gate"]}),
        ])
        b = _b(ActionKind.step_exec)
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        assert result.action == Action.block
        assert any(pr.violated for pr in result.policies)

    def test_clean_step_type_in_list(self):
        """field_in_list: step_type in allowed list → passes."""
        engine = _fresh_engine([
            _policy("field_in_list", {"field": "kind", "values": ["step.model", "step.gate"]}),
        ])
        b = _b(ActionKind.step_model)
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        assert result.action == Action.allow

    def test_boundary_last_item_in_list(self):
        """field_in_list: step_type matches last item in list → passes (boundary)."""
        engine = _fresh_engine([
            _policy("field_in_list", {"field": "kind", "values": ["step.model", "step.gate"]}),
        ])
        b = _b(ActionKind.step_gate)
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        assert result.action == Action.allow

    def test_violation_custom_input_field(self):
        """field_in_list: custom input field not in allowed values → violation."""
        engine = _fresh_engine([
            _policy("field_in_list", {"field": "input.env", "values": ["development", "staging"]}),
        ])
        b = _b(ActionKind.step_model, input={"env": "production"})
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        assert result.action == Action.block

    def test_clean_custom_input_field(self):
        """field_in_list: custom input field in allowed values → passes."""
        engine = _fresh_engine([
            _policy("field_in_list", {"field": "input.env", "values": ["development", "staging"]}),
        ])
        b = _b(ActionKind.step_model, input={"env": "staging"})
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        assert result.action == Action.allow


# ---------------------------------------------------------------------------
# field_matches_regex
# ---------------------------------------------------------------------------


class TestFieldMatchesRegex:
    """Scenario tests for the field_matches_regex rule.

    Boundary: step.resource matches regex at edge of allowed set → passes.
    """

    def test_violation_step_type_does_not_match_regex(self):
        """field_matches_regex: step_type not matching pattern → violation."""
        engine = _fresh_engine([
            _policy(
                "field_matches_regex",
                {"field": "kind", "pattern": r"^step\.(model|gate|resource)$"},
            ),
        ])
        b = _b(ActionKind.step_exec)
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        assert result.action == Action.block
        assert any(pr.violated for pr in result.policies)

    def test_clean_step_type_matches_regex(self):
        """field_matches_regex: step_type matches pattern → passes."""
        engine = _fresh_engine([
            _policy(
                "field_matches_regex",
                {"field": "kind", "pattern": r"^step\.(model|gate|resource)$"},
            ),
        ])
        b = _b(ActionKind.step_model)
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        assert result.action == Action.allow

    def test_boundary_resource_matches_at_edge(self):
        """field_matches_regex: step.resource is last in pattern alternation → passes."""
        engine = _fresh_engine([
            _policy(
                "field_matches_regex",
                {"field": "kind", "pattern": r"^step\.(model|gate|resource)$"},
            ),
        ])
        b = _b(ActionKind.step_resource, Verb.GET)
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        assert result.action == Action.allow

    def test_invalid_regex_is_refused_at_load(self):
        """field_matches_regex: a pattern that does not compile raises at load.

        It used to load, and every step then failed the rule as a mismatch. A
        policy that can never pass is a configuration error, not a verdict.
        """
        with pytest.raises(PolicyLoadError, match="invalid regex"):
            _fresh_engine([
                _policy(
                    "field_matches_regex",
                    {"field": "kind", "pattern": r"[invalid regex("},
                ),
            ])

    def test_clean_input_field_matches_regex(self):
        """field_matches_regex: input field matching email pattern → passes."""
        engine = _fresh_engine([
            _policy(
                "field_matches_regex",
                {"field": "input.owner_id", "pattern": r"^[\w.+-]+@[\w-]+\.[a-z]{2,}$"},
            ),
        ])
        b = _b(ActionKind.step_model, input={"owner_id": "user@example.com"})
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        assert result.action == Action.allow

    def test_violation_input_field_fails_regex(self):
        """field_matches_regex: input field not matching email pattern → violation."""
        engine = _fresh_engine([
            _policy(
                "field_matches_regex",
                {"field": "input.owner_id", "pattern": r"^[\w.+-]+@[\w-]+\.[a-z]{2,}$"},
            ),
        ])
        b = _b(ActionKind.step_model, input={"owner_id": "not-an-email"})
        ctx = _ctx()
        result = engine.evaluate(b, ctx)
        assert result.action == Action.block

    def test_dotall_parity_precompiled_and_uncompiled(self):
        """field_matches_regex: a '.' spanning a newline matches identically
        whether the pattern is pre-compiled (policy has an id) or compiled on
        the fly (policy has no id).

        The uncompiled path uses re.DOTALL; PolicyStore must pre-compile with
        the same flag so both paths agree.
        """
        # '.' must match the embedded newline → both paths should ALLOW.
        params = {"field": "input.owner_id", "pattern": r"^a.b$"}
        value = "a\nb"

        # Pre-compiled path: policy has an id.
        precompiled = _fresh_engine([_policy("field_matches_regex", params, id=7)])
        b1 = _b(ActionKind.step_model, input={"owner_id": value})
        res_precompiled = precompiled.evaluate(b1, _ctx())

        # Uncompiled path: policy has no id (PolicyStore skips compilation).
        uncompiled = _fresh_engine([_policy("field_matches_regex", params, id=None)])
        b2 = _b(ActionKind.step_model, input={"owner_id": value})
        res_uncompiled = uncompiled.evaluate(b2, _ctx())

        assert res_precompiled.action == res_uncompiled.action, (
            "DOTALL behavior must be identical across precompiled/uncompiled paths"
        )
        assert res_precompiled.action == Action.allow, (
            "'.' must match a newline under re.DOTALL on the precompiled path"
        )


class TestFieldMatchesRegexSearchSemantics:
    """field_matches_regex searches anywhere in the value (re.search, regular expression search).

    Each case runs on both the precompiled path (policy has an id) and the
    uncompiled fallback (no id), which must agree.
    """

    @staticmethod
    def _action(pattern: str, value: str, policy_id: int | None) -> Action:
        engine = _fresh_engine([
            _policy("field_matches_regex", {"field": "input.owner_id", "pattern": pattern}, id=policy_id),
        ])
        return engine.evaluate(_b(ActionKind.step_model, input={"owner_id": value}), _ctx()).action

    @pytest.mark.parametrize("policy_id", [7, None])
    def test_end_anchored_pattern_matches(self, policy_id):
        assert self._action(r"@example\.com$", "bob@example.com", policy_id) == Action.allow
        assert self._action(r"@example\.com$", "bob@example.org", policy_id) == Action.block

    @pytest.mark.parametrize("policy_id", [7, None])
    def test_unanchored_substring_matches(self, policy_id):
        assert self._action("example", "a@example.com", policy_id) == Action.allow
        assert self._action("absent", "a@example.com", policy_id) == Action.block

    @pytest.mark.parametrize("policy_id", [7, None])
    def test_leading_caret_still_anchors(self, policy_id):
        assert self._action("^bob", "bob@example.com", policy_id) == Action.allow
        assert self._action("^example", "bob@example.com", policy_id) == Action.block

    @pytest.mark.parametrize("policy_id", [7, None])
    def test_dotall_applies_to_search(self, policy_id):
        assert self._action(r"a.b", "xx\na\nb", policy_id) == Action.allow


# ---------------------------------------------------------------------------
# field_not_empty: empty containers and whitespace
# ---------------------------------------------------------------------------


class TestFieldNotEmptyEmptiness:
    """An empty container or a whitespace-only string is empty.

    ``declared_tools=[]`` used to satisfy "Agent must declare a tool
    allowlist" because only ``None`` and ``""`` counted as empty.
    """

    @staticmethod
    def _rule(value: object) -> bool:
        from kyvvu_engine.rules._context import RuleContext
        from kyvvu_engine.rules._registry import PolicyRule
        from kyvvu_engine.views import RegistrationView

        fn = PolicyRule.get_rule_function("field_not_empty")
        view = RegistrationView(declared_tools=value)  # type: ignore[arg-type]
        return fn(
            view, {"field": "declared_tools"}, RuleContext(enforcement_point="agent_registration"),
        )

    @pytest.mark.parametrize(
        "value",
        [None, "", "   ", "\t\n", [], (), {}, set(), frozenset()],
        ids=["none", "empty-str", "spaces", "tab-newline", "list", "tuple", "dict", "set", "frozenset"],
    )
    def test_empty_values_violate(self, value: object) -> None:
        assert self._rule(value) is False

    @pytest.mark.parametrize(
        "value",
        ["x", " x ", ["search"], ("search",), {"k": "v"}, {"search"}, 0, False],
        ids=["str", "padded-str", "list", "tuple", "dict", "set", "zero", "false"],
    )
    def test_non_empty_values_pass(self, value: object) -> None:
        assert self._rule(value) is True

    @pytest.mark.parametrize(
        "value", [[], {}, "  "], ids=["list", "dict", "spaces"],
    )
    def test_step_input_empty_container_blocks(self, value: object) -> None:
        engine = _fresh_engine([_policy("field_not_empty", {"field": "input.owner_field"})])
        result = engine.evaluate(_b(ActionKind.step_model, input={"owner_field": value}), _ctx())
        assert result.action == Action.block

    @pytest.mark.parametrize(
        ("agent_data", "violated"),
        [
            ({"name": "a", "declared_tools": []}, True),
            ({"name": "a", "declared_tools": ["search"]}, False),
            ({"name": "a", "purpose": "   ", "declared_tools": ["s"]}, None),
        ],
        ids=["empty-tools", "tools", "blank-purpose"],
    )
    def test_registration_empty_declared_tools_warns(
        self, agent_data: dict, violated: bool | None,
    ) -> None:
        tools = _policy(
            "field_not_empty", {"field": "declared_tools"}, id=1, name="tools",
            enforcement_point="agent_registration", severity="medium",
        )
        purpose = _policy(
            "field_not_empty", {"field": "purpose"}, id=2, name="purpose",
            enforcement_point="agent_registration", severity="medium",
        )
        engine = _fresh_engine([tools, purpose])
        result = engine.evaluate_registration(agent_data, _ctx())
        names = {pr.name for pr in result.policies if pr.violated}
        if violated is None:
            assert names == {"purpose"}
        else:
            assert ("tools" in names) is violated
        assert result.action == (Action.warn if names else Action.allow)
