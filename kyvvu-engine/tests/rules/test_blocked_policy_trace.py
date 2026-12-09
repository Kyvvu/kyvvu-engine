"""A policy violation carries the evaluated input into the engine result."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import pytest

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.rules._context import RuleContext
from kyvvu_engine.rules._registry import PolicyRule
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext, Verb
from kyvvu_engine.views import RuleView


class TestBlockedPolicyTraceNamesEvaluatedValue:
    @pytest.mark.parametrize(
        ("rule_type", "params", "properties", "expected_fragments", "excluded_fragments"),
        [
            (
                "domain_allowlist",
                {"allowed_domains": ["trusted.example"], "target_kinds": ["step.resource"]},
                {"target": {"host": "blocked.partner.example"}},
                ("blocked.partner.example",),
                (),
            ),
            (
                "domain_allowlist",
                {"allowed_domains": ["trusted.example"], "target_kinds": ["step.resource"]},
                {"target": {"host": "https://blocked.partner.example:8443/orders"}},
                ("blocked.partner.example",),
                ("https://blocked.partner.example:8443/orders",),
            ),
            (
                "field_in_list",
                {"field": "properties.request.region", "values": ["eu-west-1"]},
                {"request": {"region": "forbidden-zone"}},
                ("request.region", "forbidden-zone"),
                (),
            ),
            (
                "field_matches_regex",
                {"field": "properties.request.region", "pattern": "^approved-"},
                {"request": {"region": "rejected-zone"}},
                ("request.region", "rejected-zone"),
                (),
            ),
            (
                "field_not_empty",
                {"field": "properties.request.region"},
                {"request": {"region": ""}},
                ("request.region", '""'),
                (),
            ),
            (
                "current_is",
                {"kind": "step.model"},
                {},
                ("step.resource",),
                (),
            ),
        ],
        ids=[
            "domain-allowlist-host",
            "domain-allowlist-url-host",
            "field-in-list-path-and-value",
            "field-matches-regex-path-and-value",
            "field-not-empty-path-and-empty-value",
            "current-step-type",
        ],
    )
    def test_violation_detail_identifies_the_input_that_was_compared(
        self,
        rule_type: str,
        params: dict[str, Any],
        properties: dict[str, Any],
        expected_fragments: tuple[str, ...],
        excluded_fragments: tuple[str, ...],
    ) -> None:
        engine = PolicyEngine()
        engine.load_policies(
            [
                {
                    "id": 1,
                    "name": "Check intended action",
                    "enforcement_point": "step_execution",
                    "rule_type": rule_type,
                    "params": params,
                    "severity": "critical",
                    "enabled": True,
                    "agent_id": None,
                    "risk_classification": None,
                }
            ]
        )
        behavior = Behavior(
            agent_id="agent-1",
            task_id="task-1",
            timestamp=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
            kind=ActionKind.step_resource,
            verb=Verb.GET,
            step_name="request_data",
            properties=properties,
        )
        context = EvalContext(
            agent_id="agent-1",
            task_id="task-1",
            environment="development",
            risk_classification="minimal",
        )

        passing_properties = {
            "domain_allowlist": {"target": {"host": "https://api.trusted.example:443/orders"}},
            "field_in_list": {"request": {"region": "eu-west-1"}},
            "field_matches_regex": {"request": {"region": "approved-eu"}},
            "field_not_empty": {"request": {"region": "eu-west-1"}},
            "current_is": {},
        }
        passing_step_type = params["kind"] if rule_type == "current_is" else "step.resource"
        passing_data = RuleView(
            kind=passing_step_type,
            verb=None if passing_step_type == "step.model" else "GET",
            step_name="request_data",
            input=None,
            properties=passing_properties[rule_type],
        )
        passed = PolicyRule.get_rule_function(rule_type)(passing_data, params, RuleContext())
        assert type(passed) is bool
        assert passed is True

        result = engine.evaluate(behavior, context)

        assert result.action == Action.block
        violation = next(policy for policy in result.policies if policy.violated)
        assert violation.violation_details is not None
        trace = json.dumps(violation.violation_details, ensure_ascii=False)
        for fragment in expected_fragments:
            assert fragment in trace
        for fragment in excluded_fragments:
            assert fragment not in trace
