"""Scenario tests for content-based rules: domain_allowlist.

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


_SCOPE = {"target_kinds": ["step.resource"]}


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


def _b(
    step_type: ActionKind,
    verb: Verb | None = None,
    *,
    task_id: str = "t1",
    agent_id: str = "a1",
    properties: dict | None = None,
    input: dict | None = None,
) -> Behavior:
    """Build a Behavior with auto-derived verb."""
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
# domain_allowlist
# ---------------------------------------------------------------------------


class TestDomainAllowlist:
    """Scenario tests for domain_allowlist.

    Boundary: exact domain match passes; subdomain of allowed domain also passes;
    unlisted domain → violation.
    """

    def test_violation_unlisted_domain(self):
        """domain_allowlist: target host not in allowed_domains → violation."""
        engine = _fresh_engine([
            _policy("domain_allowlist", {"allowed_domains": ["api.trusted.com"], **_SCOPE}),
        ])
        b = _b(
            ActionKind.step_resource,
            Verb.POST,
            properties={"target": {"host": "evil.attacker.com"}},
        )
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block
        assert any(pr.violated for pr in result.policies)

    def test_clean_exact_domain_match(self):
        """domain_allowlist: target host exactly matches allowed domain → passes."""
        engine = _fresh_engine([
            _policy("domain_allowlist", {"allowed_domains": ["api.trusted.com"], **_SCOPE}),
        ])
        b = _b(
            ActionKind.step_resource,
            Verb.POST,
            properties={"target": {"host": "api.trusted.com"}},
        )
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_clean_subdomain_of_allowed_domain(self):
        """domain_allowlist: subdomain of allowed domain → passes (endswith match)."""
        engine = _fresh_engine([
            _policy("domain_allowlist", {"allowed_domains": ["trusted.com"], **_SCOPE}),
        ])
        b = _b(
            ActionKind.step_resource,
            Verb.POST,
            properties={"target": {"host": "api.trusted.com"}},
        )
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_violation_no_host_in_properties(self):
        """domain_allowlist: in-scope step with no target.host is a violation."""
        engine = _fresh_engine([
            _policy("domain_allowlist", {"allowed_domains": ["api.trusted.com"], **_SCOPE}),
        ])
        b = _b(ActionKind.step_resource, Verb.POST, properties={})
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    @pytest.mark.parametrize("host", ["", "   ", "\t\n"])
    def test_violation_empty_or_blank_host(self, host):
        """domain_allowlist: in-scope empty or whitespace host is a violation."""
        engine = _fresh_engine([
            _policy("domain_allowlist", {"allowed_domains": ["api.trusted.com"], **_SCOPE}),
        ])
        b = _b(ActionKind.step_resource, Verb.GET, properties={"target": {"host": host}})
        assert engine.evaluate(b, _ctx()).action == Action.block

    def test_clean_out_of_scope_step_with_empty_host(self):
        """domain_allowlist: a step type not in target_kinds is not evaluated."""
        engine = _fresh_engine([
            _policy("domain_allowlist", {"allowed_domains": ["api.trusted.com"], **_SCOPE}),
        ])
        b = _b(ActionKind.step_model, None, properties={"target": {"host": ""}})
        assert engine.evaluate(b, _ctx()).action == Action.allow

    def test_non_string_host_does_not_crash(self):
        """domain_allowlist: a non-string host is coerced with str(), not an AttributeError."""
        engine = _fresh_engine([
            _policy("domain_allowlist", {"allowed_domains": ["api.trusted.com"], **_SCOPE}),
        ])
        b = _b(ActionKind.step_resource, Verb.GET, properties={"target": {"host": 12345}})
        assert engine.evaluate(b, _ctx()).action == Action.block

    @pytest.mark.parametrize(
        ("host", "expected"),
        [
            ("https://api.trusted.com/x", Action.allow),
            ("HTTPS://API.TRUSTED.COM:8443/x?q=1", Action.allow),
            ("https://evil.io/api.trusted.com", Action.block),
            ("https://api.trusted.com@evil.io/x", Action.block),
            ("https://trusted.com.evil.io/x", Action.block),
            ("trusted.com.evil.io", Action.block),
            ("evil.io", Action.block),
            ("https://", Action.block),
        ],
    )
    def test_url_and_lookalike_hosts(self, host, expected):
        """domain_allowlist: URLs reduce to their hostname; lookalikes stay blocked."""
        engine = _fresh_engine([
            _policy("domain_allowlist", {"allowed_domains": ["trusted.com"], **_SCOPE}),
        ])
        b = _b(ActionKind.step_resource, Verb.GET, properties={"target": {"host": host}})
        assert engine.evaluate(b, _ctx()).action == expected

    @pytest.mark.parametrize(
        "host",
        [
            "https://evil.com\\.company.com/",
            "https://evil.com\\@api.company.com/",
            "https://api.company.com\\.evil.io/",
            "https://api company.com/",
            "https://api.company.com;evil.io/",
            "api.company.com;x",
            "https://api.company.com.evil.io/",
            "https://evil.io/api.company.com",
            "https://api.company.com@evil.io/",
            "https://a@b@api.company.com/",
            "https://api.company.com\t.evil.io/",
            "https://api.company.com\x00.evil.io/",
            "https://api\u3002company\u3002com/",
            "https://\u0430pi.company.com/",
            "https://api.company.com:abc/",
            "https:///x",
            "https://",
            "https://[::1]/",
            "https://1.2.3.4/",
            "1.2.3.4",
            "company.com.evil.io",
            ".company.com",
            "api..company.com",
        ],
    )
    def test_bypass_and_malformed_hosts_blocked(self, host):
        """domain_allowlist: parser-differential bypasses and malformed hosts fail closed."""
        engine = _fresh_engine([
            _policy("domain_allowlist", {"allowed_domains": ["company.com"], **_SCOPE}),
        ])
        b = _b(ActionKind.step_resource, Verb.GET, properties={"target": {"host": host}})
        assert engine.evaluate(b, _ctx()).action == Action.block

    @pytest.mark.parametrize(
        "host",
        [
            "API.COMPANY.COM",
            "api.company.com:8443",
            "api.company.com/path",
            "api.company.com.",
            "api.company.com:8443/x?q=1",
            "company.com",
            "https://API.Company.Com/x",
            "https://api.company.com./x",
            "https://user:pw@api.company.com/",
            "https://api.company.com:443",
            "https://xn--bcher-kva.company.com/",
            "http://api.company.com?x=1",
            "api.company.com#frag",
        ],
    )
    def test_benign_variants_allowed(self, host):
        """domain_allowlist: bare and URL forms of an allowed host normalise the same way."""
        engine = _fresh_engine([
            _policy("domain_allowlist", {"allowed_domains": ["Company.com."], **_SCOPE}),
        ])
        b = _b(ActionKind.step_resource, Verb.GET, properties={"target": {"host": host}})
        assert engine.evaluate(b, _ctx()).action == Action.allow

    @pytest.mark.parametrize(
        ("host", "expected"),
        [
            ("10.0.0.5", Action.allow),
            ("http://10.0.0.5:8080/x", Action.allow),
            ("10.0.0.6", Action.block),
            ("1.10.0.0.5", Action.block),
            ("[::1]", Action.allow),
            ("http://[::1]:8080/", Action.allow),
            ("[::2]", Action.block),
        ],
    )
    def test_raw_ip_allowed_only_when_listed_exactly(self, host, expected):
        """domain_allowlist: a raw IP is never a subdomain match; it must be listed verbatim."""
        engine = _fresh_engine([
            _policy("domain_allowlist", {"allowed_domains": ["10.0.0.5", "[::1]"], **_SCOPE}),
        ])
        b = _b(ActionKind.step_resource, Verb.GET, properties={"target": {"host": host}})
        assert engine.evaluate(b, _ctx()).action == expected

    def test_value_without_scheme_is_left_alone(self):
        """domain_allowlist: a file path (kyvvu-claude) is compared as given, not parsed."""
        engine = _fresh_engine([
            _policy("domain_allowlist", {"allowed_domains": ["trusted.com"], **_SCOPE}),
        ])
        b = _b(ActionKind.step_resource, Verb.GET, properties={"target": {"host": "/home/u/trusted.com"}})
        assert engine.evaluate(b, _ctx()).action == Action.block

    def test_missing_target_kinds_raises_at_load(self):
        """domain_allowlist: target_kinds is required; its absence fails the load."""
        with pytest.raises(Exception, match="target_kinds"):
            _fresh_engine([_policy("domain_allowlist", {"allowed_domains": ["trusted.com"]})])

    def test_violation_similar_domain_prefix(self):
        """domain_allowlist: domain that starts like an allowed domain but is different → violation."""
        engine = _fresh_engine([
            _policy("domain_allowlist", {"allowed_domains": ["trusted.com"], **_SCOPE}),
        ])
        b = _b(
            ActionKind.step_resource,
            Verb.POST,
            properties={"target": {"host": "evil-trusted.com"}},
        )
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_clean_multiple_allowed_domains(self):
        """domain_allowlist: host in second of multiple allowed domains → passes."""
        engine = _fresh_engine([
            _policy(
                "domain_allowlist",
                {"allowed_domains": ["api.first.com", "api.second.com", "api.third.com"], **_SCOPE},
            ),
        ])
        b = _b(
            ActionKind.step_resource,
            Verb.POST,
            properties={"target": {"host": "api.second.com"}},
        )
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.allow

    def test_violation_multiple_domains_none_match(self):
        """domain_allowlist: host matches none of multiple allowed domains → violation."""
        engine = _fresh_engine([
            _policy(
                "domain_allowlist",
                {"allowed_domains": ["api.first.com", "api.second.com"], **_SCOPE},
            ),
        ])
        b = _b(
            ActionKind.step_resource,
            Verb.POST,
            properties={"target": {"host": "api.third.com"}},
        )
        result = engine.evaluate(b, _ctx())
        assert result.action == Action.block

    def test_boundary_empty_allowed_domains(self):
        """domain_allowlist: empty allowed_domains list → rule does not apply → passes."""
        engine = _fresh_engine([
            _policy("domain_allowlist", {"allowed_domains": [], **_SCOPE}),
        ])
        b = _b(
            ActionKind.step_resource,
            Verb.POST,
            properties={"target": {"host": "absolutely.any.domain.com"}},
        )
        result = engine.evaluate(b, _ctx())
        # Empty allowed_domains → return True (rule does not apply)
        assert result.action == Action.allow
