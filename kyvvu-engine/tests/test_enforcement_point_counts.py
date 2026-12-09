# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Tests for the per-enforcement-point policy counts.

A total policy count cannot tell a set that gates every step from one that was
checked once when the agent registered. Both report the same number, both read
as "enforcing", and only the first governs a running agent — which is how a
diagnostic ends up printing "1 policy in effect (enforcing)" about an agent
that allows everything it does.
"""
from __future__ import annotations

from typing import Any

import pytest

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.io.runner import KyvvuRunner


def _policy(name: str, enforcement_point: str) -> dict[str, Any]:
    """Return a loadable policy at *enforcement_point*."""
    return {
        "id": abs(hash(name)) % 100000,
        "name": name,
        "description": "d",
        "enforcement_point": enforcement_point,
        "rule_type": "field_not_empty",
        "params": {
            "field": "purpose" if enforcement_point == "agent_registration" else "input.purpose"
        },
        "severity": "high",
        "enabled": True,
    }


class TestPolicyEngineCounts:
    """``PolicyEngine.counts_by_enforcement_point``."""

    def test_an_empty_engine_reports_no_points(self) -> None:
        """Nothing loaded means nothing to report, not a zero for every point."""
        assert PolicyEngine().counts_by_enforcement_point() == {}

    def test_the_split_distinguishes_two_sets_with_the_same_total(self) -> None:
        """The whole point: equal ``policy_count``, different runtime coverage."""
        registration_only = PolicyEngine()
        registration_only.load_policies([
            _policy("reg-a", "agent_registration"),
            _policy("reg-b", "agent_registration"),
        ])
        runtime = PolicyEngine()
        runtime.load_policies([
            _policy("step-a", "step_execution"),
            _policy("step-b", "step_execution"),
        ])

        assert registration_only.policy_count() == runtime.policy_count() == 2
        assert registration_only.counts_by_enforcement_point() == {
            "agent_registration": 2
        }
        assert runtime.counts_by_enforcement_point() == {"step_execution": 2}

    def test_a_mixed_set_counts_each_point_separately(self) -> None:
        """Both points appear with their own counts."""
        engine = PolicyEngine()
        engine.load_policies([
            _policy("reg", "agent_registration"),
            _policy("step-a", "step_execution"),
            _policy("step-b", "step_execution"),
        ])

        assert engine.counts_by_enforcement_point() == {
            "agent_registration": 1,
            "step_execution": 2,
        }

    def test_a_reload_replaces_the_counts(self) -> None:
        """The index follows the loaded set, it does not accumulate."""
        engine = PolicyEngine()
        engine.load_policies([_policy("step", "step_execution")])
        engine.load_policies([_policy("reg", "agent_registration")])

        assert engine.counts_by_enforcement_point() == {"agent_registration": 1}

    def test_a_refused_policy_is_not_counted(self) -> None:
        """An unloadable policy raises and appears nowhere."""
        engine = PolicyEngine()
        bad = _policy("bad", "step_execution")
        bad["rule_type"] = "no_such_rule_function"
        with pytest.raises(PolicyLoadError):
            engine.load_policies([bad])

        assert engine.policy_count() == 0
        assert engine.counts_by_enforcement_point() == {}


class TestRunnerCounts:
    """``KyvvuRunner.counts_by_enforcement_point`` — the public accessor."""

    def test_the_runner_reports_the_engines_split(self) -> None:
        """Consumers get this without reaching into ``runner._engine._store``."""
        runner = KyvvuRunner(
            policies=[
                _policy("reg", "agent_registration"),
                _policy("step", "step_execution"),
            ],
            log_location="none",
        )
        runner.ensure_policies()

        assert runner.policy_count() == 2
        assert runner.counts_by_enforcement_point() == {
            "agent_registration": 1,
            "step_execution": 1,
        }

    def test_the_returned_mapping_is_a_fresh_object_every_call(self) -> None:
        """A caller mutating the result must not corrupt the engine's index.

        The natural optimisation here is to build the mapping once and hand
        the same object out, which turns a caller's scratch edit into silent
        corruption of what every later caller reads.
        """
        runner = KyvvuRunner(
            policies=[_policy("step", "step_execution")], log_location="none"
        )
        runner.ensure_policies()

        first = runner.counts_by_enforcement_point()
        second = runner.counts_by_enforcement_point()
        assert first is not second

        first["step_execution"] = 999
        first["injected"] = 1
        assert runner.counts_by_enforcement_point() == {"step_execution": 1}

    def test_the_engine_and_the_store_agree_with_the_total(self) -> None:
        """The split must sum to ``policy_count``; a lost point is a lost policy."""
        runner = KyvvuRunner(
            policies=[
                _policy("reg", "agent_registration"),
                _policy("step-a", "step_execution"),
                _policy("step-b", "step_execution"),
            ],
            log_location="none",
        )
        runner.ensure_policies()

        assert sum(runner.counts_by_enforcement_point().values()) == runner.policy_count()
