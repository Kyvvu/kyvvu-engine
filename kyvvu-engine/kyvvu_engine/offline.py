# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Shared parsing and replay of offline behavior paths."""
from __future__ import annotations

import warnings
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, NoReturn

import yaml

if TYPE_CHECKING:
    from kyvvu_engine.io.runner import KyvvuRunner
    from kyvvu_engine.schemas import Behavior, EvalContext, PolicyStatus


@dataclass
class OfflineDecision:
    """One evaluated step and what the engine decided about it."""

    step_name: str
    kind: str
    verb: str | None
    action: str
    risk_score: float
    violated: list[tuple[str, str]]
    details: dict[str, Any]
    # The answer an harness integration would give (allow / warn / ask / deny),
    # by the one rule in kyvvu_engine.harness_decision.
    agent_answer: str = "allow"


@dataclass
class OfflineScenario:
    """The agent identity and behavior path to evaluate."""

    agent_id: str
    task_id: str
    risk_classification: str
    allowed_tools: list[str]
    steps: list[dict[str, Any]]
    origin: str


def _fail(message: str) -> NoReturn:
    raise ValueError(message)


def parse_offline_scenario(raw: str, origin: str) -> OfflineScenario:
    """Parse the YAML/JSON behavior path shared by offline commands."""
    try:
        document = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ValueError(f"Steps file is not valid YAML: {origin}\n{exc}") from exc
    if not isinstance(document, dict):
        _fail(f"Steps file must be a YAML mapping with a 'steps' list: {origin}")
    steps = document.get("steps")
    if not isinstance(steps, list) or not steps:
        _fail(f"Steps file must contain a non-empty 'steps' list: {origin}")
    for index, step in enumerate(steps):
        if not isinstance(step, dict):
            _fail(f"steps[{index}] must be a mapping, got {type(step).__name__}.")
        if "step_type" in step:
            _fail(f"steps[{index}] uses step_type; rename it to kind.")
        if not step.get("step_name") or not step.get("kind"):
            _fail(f"steps[{index}] needs both 'step_name' and 'kind'.")

    agent = document.get("agent")
    if not isinstance(agent, dict):
        agent = {}
    tools = agent.get("allowed_tools")
    if not isinstance(tools, list):
        # Default to every step name in the path. Without an allowlist the
        # OWASP allowlist policy fails closed and blocks every tool call, so a
        # user pointing this command at their own path would see three blocks
        # attributed to a policy they never thought about. Defaulting to "the
        # tools this path actually calls" reproduces what registration would
        # have declared.
        tools = [str(step["step_name"]) for step in steps]

    return OfflineScenario(
        agent_id=str(agent.get("agent_id") or "local-agent"),
        task_id=str(agent.get("task_id") or "kyvvu-try"),
        risk_classification=str(agent.get("risk_classification") or "minimal"),
        allowed_tools=[str(tool) for tool in tools],
        steps=[dict(step) for step in steps],
        origin=str(origin),
    )


def make_offline_behavior(scenario: OfflineScenario, step: dict[str, Any]) -> Behavior:
    """Build a :class:`~kyvvu_engine.schemas.Behavior` from a scenario step."""
    from kyvvu_engine import Behavior

    try:
        return Behavior(
            agent_id=scenario.agent_id,
            task_id=scenario.task_id,
            kind=step["kind"],
            verb=step.get("verb"),
            step_name=str(step["step_name"]),
            input=step.get("input"),
            output=step.get("output"),
            properties=step.get("properties") or {},
        )
    except Exception as exc:  # noqa: BLE001 - any pydantic failure is a user error here
        return _fail(f"Step {step.get('step_name')!r} is not a valid behavior: {exc}")


def open_offline_task(runner: KyvvuRunner, scenario: OfflineScenario, context: EvalContext) -> None:
    """Record the trial task's ``task.start`` before its first step.

    A task's first recorded step is its ``task.start``, as in a real run and
    as ``kyvvu-serve`` requires. Skipped when the scenario itself begins with
    one. A block of the start is not shown: this command reports the
    scenario's steps, and a start the policies refuse still opens the trial.
    """
    from kyvvu_engine import (
        AAG_TASK_START_VERSION,
        ActionKind,
        Behavior,
        KyvvuBlockedError,
    )

    if scenario.steps and scenario.steps[0].get("kind") == ActionKind.task_start.value:
        return
    start = Behavior(
        agent_id=scenario.agent_id,
        task_id=scenario.task_id,
        kind=ActionKind.task_start,
        aag_version=AAG_TASK_START_VERSION,
        step_name=ActionKind.task_start.value,
        properties={"agent": {
            "risk_classification": scenario.risk_classification,
            "environment": context.environment,
        }},
    )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            runner.evaluate(start, context)
        except KyvvuBlockedError:
            pass
    runner.record(start)


def evaluate_offline_step(runner: KyvvuRunner, behavior: Behavior, context: EvalContext) -> OfflineDecision:
    """Evaluate one behavior and record it, as a real run would.

    A step joins task history only once it is **recorded**. A blocked step is
    recorded by the engine itself, inside ``evaluate()``
    (``output.status == "blocked"``), exactly as in a real run: a block is a
    recorded step, so a rule that counts attempts sees the same history in a
    trial. A blocked task boundary is not recorded, as it carries no output.
    """
    from kyvvu_engine import TASK_BOUNDARY_KINDS, Action, KyvvuBlockedError
    from kyvvu_engine.harness_decision import harness_decision

    blocked = False
    with warnings.catch_warnings():
        # A ``warn`` verdict emits ``warnings.warn`` from the runner. This
        # command renders the same verdict in its own table, and a
        # ``UserWarning`` traceback interleaved with it is noise, not signal.
        warnings.simplefilter("ignore")
        try:
            result = runner.evaluate(behavior, context)
        except KyvvuBlockedError as exc:
            result = exc.result
            blocked = True

    if not blocked and result.action is not Action.block and behavior.kind in TASK_BOUNDARY_KINDS:
        # A task boundary carries no output.
        runner.record(behavior)
    elif not blocked and result.action is not Action.block:
        output = behavior.output if behavior.output is not None else {"status": "success"}
        if behavior.output is None and behavior.kind.value == "step.gate":
            output["decision"] = "deny"
        runner.record(behavior.model_copy(update={
            "action_id": result.action_id,
            "output": output,
        }))

    violated = [(policy.name, policy.severity) for policy in result.policies if policy.violated]
    details = {
        policy.name: policy.violation_details
        for policy in result.policies
        if policy.violated and policy.violation_details
    }
    return OfflineDecision(
        step_name=behavior.step_name,
        kind=behavior.kind.value,
        verb=behavior.verb.value if behavior.verb else None,
        action=result.action.value,
        risk_score=round(result.risk_score, 2),
        violated=violated,
        details=details,
        agent_answer=harness_decision(result.action, result.policies, can_show_warning=True),
    )



def offline_decision_report(
    decisions: list[OfflineDecision], status: PolicyStatus, scenario: OfflineScenario, *, source_kind: str,
    description: str, environment: str, notices: list[str],
) -> dict[str, Any]:
    """Return the common JSON report for offline commands."""
    counts = {action: sum(d.action == action for d in decisions) for action in ("allow", "warn", "block")}
    return {
        "policy_source": source_kind, "policy_source_detail": description,
        "policies_offered": status.policies_offered, "policies_enforcing": status.policy_count,
        "load_state": status.load_state.value, "warnings": notices,
        "agent_id": scenario.agent_id, "environment": environment,
        "decisions": [
            {"step_name": d.step_name, "kind": d.kind, "verb": d.verb, "action": d.action,
             "risk_score": d.risk_score, "violated": [{"name": n, "severity": s} for n, s in d.violated]}
            for d in decisions
        ],
        "counts": counts, "blocked": counts["block"] > 0,
    }
