# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Local policy decisions for shell scripts and CI."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import typer
from kyvvu_engine import EvalContext, KyvvuRunner, KyvvuSettings, PolicyLoadError, load_manifest_policies
from kyvvu_engine import placeholder_warnings
from kyvvu_engine import (
    OfflineDecision, offline_decision_report, evaluate_offline_step, make_offline_behavior,
    open_offline_task, parse_offline_scenario,
)

from kyvvu_cli import exit_codes
from kyvvu_cli.project_environment import project_settings_env


def check(manifests: list[str], steps: str, as_json: bool) -> None:
    """Replay a local path without credentials, exporters or platform traffic."""
    try:
        raw = sys.stdin.read() if steps == "-" else Path(steps).read_text(encoding="utf-8")
        scenario = parse_offline_scenario(raw, steps)
        policies = load_manifest_policies([Path(path) for path in manifests])
        # An offline replay defaults to development, as kyvvu try does.
        settings = KyvvuSettings._from_environment(
            {"KV_ENVIRONMENT": "development", **project_settings_env(Path.cwd())},
        )
        environment = settings.environment
        runner = KyvvuRunner(
            settings=settings, policies=policies, policy_file="", api_url="", api_key=None, agent_key=None,
            policy_cache_path="", log_location="none", incident_location="none",
            sweep_enabled=False, environment=environment,
        )
        status = runner.ensure_policies()
        context = EvalContext(
            agent_id=scenario.agent_id, task_id=scenario.task_id, environment=environment,
            risk_classification=scenario.risk_classification, agent_allowed_tools=scenario.allowed_tools,
        )
        behaviors = [make_offline_behavior(scenario, step) for step in scenario.steps]
        open_offline_task(runner, scenario, context)
        decisions = [evaluate_offline_step(runner, behavior, context) for behavior in behaviors]
    except (OSError, ValueError, PolicyLoadError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(exit_codes.ERROR) from exc

    notices = placeholder_warnings((str(policy["name"]), policy.get("params")) for policy in policies)
    payload = offline_decision_report(
        decisions, status, scenario, source_kind="manifest", description=", ".join(manifests),
        environment=environment, notices=notices,
    )
    if as_json:
        typer.echo(json.dumps(payload, indent=2, default=str))
    else:
        for decision in decisions:
            typer.echo(f"{decision.step_name}: {decision.action}")
    for notice in notices:
        typer.echo(f"Warning: {notice}", err=True)
    for decision in decisions:
        if decision.action == "warn":
            typer.echo(f"Warning: {decision.step_name}: " + "; ".join(n for n, _ in decision.violated), err=True)
    raise typer.Exit(decision_exit_code(decisions, policies))


def decision_exit_code(decisions: list[OfflineDecision], policies: list[dict[str, Any]]) -> int:
    """3 if any step is denied, else 4 if any step needs a human's approval, else 0.

    The answer per step is the one every harness integration gives
    (``kyvvu_engine.harness_decision``): a block that only a human passing gate
    would lift asks; any other block denies.
    """
    del policies  # the decision carries what the rule needs
    answers = {decision.agent_answer for decision in decisions}
    if "deny" in answers:
        return exit_codes.BLOCKED
    if any(decision.agent_answer == "ask" and decision.action == "block" for decision in decisions):
        return exit_codes.APPROVAL_REQUIRED
    return exit_codes.SUCCESS
