# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.
"""File-based policy conformance, independent of other Kyvvu packages."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

import yaml

try:
    from jsonschema import Draft202012Validator, FormatChecker
    from jsonschema.exceptions import ValidationError
    from packaging.specifiers import SpecifierSet
except ModuleNotFoundError as error:  # pragma: no cover - exercised from a bare wheel install
    raise ModuleNotFoundError(
        f"kyvvu_engine.conformance needs {error.name!r}; install it with: pip install 'kyvvu-engine[conformance]'",
        name=error.name,
    ) from error
from pydantic import BaseModel, ConfigDict, Field

from kyvvu_engine import PolicyEngine, __version__
from kyvvu_engine._decision import blocked_step, eval_record
from kyvvu_engine.schemas import TASK_BOUNDARY_KINDS, Action, ActionKind, Behavior, EvalContext


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ActionStep(_Model):
    action: dict[str, Any]
    expect: Literal["allow", "warn", "block"]
    pending: bool = False
    context: dict[str, Any] = Field(default_factory=dict)


class RegistrationStep(_Model):
    registration: dict[str, Any]
    expect: Literal["allow", "warn", "block"]
    context: dict[str, Any] = Field(default_factory=dict)


class EndTask(_Model):
    end_task: str


class Case(_Model):
    description: str = Field(min_length=1)
    aag_version: str
    engine: str
    policy: dict[str, Any]
    context: dict[str, Any] = Field(default_factory=dict)
    source: Literal["available", "unavailable"] = "available"
    fail_mode: Literal["open", "closed"] = "closed"
    action_sequence: list[ActionStep | RegistrationStep | EndTask] = Field(min_length=1)


def _validator(version: str) -> Draft202012Validator:
    directory = Path(__file__).parent
    pin = json.loads((directory / "pin.json").read_text())
    if version != pin["version"]:
        raise ValueError(f"unsupported AAG version {version!r}; pinned version is {pin['version']}")
    return Draft202012Validator(json.loads((directory / "action.schema.json").read_text()), format_checker=FormatChecker())


def _context(case: Case, overrides: dict[str, Any], agent_id: str = "agent") -> EvalContext:
    return EvalContext.model_validate({"agent_id": agent_id, **case.context, **overrides})


def _behavior(action: dict[str, Any]) -> Behavior:
    """Translate AAG's parent link to the engine's internal metadata location."""
    data = dict(action)
    if "parent_task_id" in data:
        data["meta"] = {**data.get("meta", {}), "parent_task_id": data.pop("parent_task_id")}
    return Behavior.model_validate(data)


def _validate(case: Case) -> PolicyEngine:
    """Validate the entire input before executing or considering a version skip."""
    if case.source == "unavailable" and (
        len(case.action_sequence) != 1 or not isinstance(case.action_sequence[0], ActionStep) or case.action_sequence[0].pending
    ):
        raise ValueError("unavailable source requires exactly one non-pending action")
    validator = _validator(case.aag_version)
    SpecifierSet(case.engine)
    engine = PolicyEngine()
    engine.load_policies([case.policy])
    for number, step in enumerate(case.action_sequence, 1):
        try:
            if isinstance(step, ActionStep):
                validator.validate(step.action)
                behavior = _behavior(step.action)
                _context(case, step.context, behavior.agent_id)
                if step.pending and not behavior.kind.value.startswith("step."):
                    raise ValueError("only step actions can be pending")
                if step.pending and not behavior.action_id:
                    raise ValueError("a pending action requires action_id")
                if behavior.kind is ActionKind.step_gate and not step.pending and behavior.output is None:
                    raise ValueError("a gate requires output.decision or pending: true")
                if step.pending and "output" in step.action:
                    raise ValueError("a pending action cannot have output")
                if behavior.aag_version is not None and behavior.aag_version != case.aag_version:
                    raise ValueError("action AAG version differs from case")
            elif isinstance(step, RegistrationStep):
                _context(case, step.context)
        except (ValueError, ValidationError) as exc:
            raise ValueError(f"step {number}: {exc}") from exc
    return engine


def _evaluate(engine: PolicyEngine, case: Case, step: ActionStep | RegistrationStep) -> str:
    if isinstance(step, RegistrationStep):
        return engine.evaluate_registration(step.registration, _context(case, step.context)).action.value
    behavior = _behavior(step.action)
    intent = behavior.model_copy(update={"output": None, "seq": None})
    context = _context(case, step.context, behavior.agent_id)
    if step.pending:
        result = engine.evaluate(intent, context)
        if result.action is not Action.block:
            engine.register_intent(intent)
        else:
            blocked = blocked_step(intent, result)
            engine.record(blocked.model_copy(update={"meta": {**(blocked.meta or {}), "kyvvu.eval": eval_record(result)}}))
    else:
        result = engine.evaluate_and_record(intent, context, output=None if behavior.kind in TASK_BOUNDARY_KINDS else behavior.output or {})
    return result.action.value


def _unavailable(case: Case, step: ActionStep) -> str:
    """Exercise the runner's real missing-cache path without a remote service."""
    from tempfile import TemporaryDirectory

    from kyvvu_engine.io.exceptions import KyvvuBlockedError
    from kyvvu_engine.io.runner import KyvvuRunner
    from kyvvu_engine.io.settings import KyvvuSettings

    behavior = _behavior(step.action)
    with TemporaryDirectory(prefix="kyvvu-conformance-") as directory:
        runner = KyvvuRunner(
            settings=KyvvuSettings(
                api_url="",
                api_key=None,
                agent_key=None,
                policy_file="",
                policies=None,
                policy_cache_path=str(Path(directory) / "absent.json"),
                log_location="none",
                incident_location="none",
                fail_mode=case.fail_mode,
                max_clock_skew_seconds=10**12,
            ),
            sweep_enabled=False,
        )
        try:
            runner.record(
                Behavior(
                    agent_id=behavior.agent_id,
                    task_id=behavior.task_id,
                    kind=ActionKind.task_start,
                    step_name="start",
                    timestamp=behavior.timestamp,
                )
            )
            try:
                return runner.evaluate(behavior, _context(case, step.context, behavior.agent_id)).action.value
            except KyvvuBlockedError as exc:
                if "no_policies_available" not in str(exc):
                    raise
                return "block"
        finally:
            runner.end_task(behavior.task_id)
            runner.stop()


def run_case(path: Path) -> list[str]:
    """Return human-readable outcomes; malformed cases and mismatches fail."""
    case = Case.model_validate(yaml.safe_load(path.read_text()))
    engine = _validate(case)
    if __version__ not in SpecifierSet(case.engine):
        return [f"SKIP {path.name}: engine {__version__} outside {case.engine}"]
    failures = []
    for number, step in enumerate(case.action_sequence, 1):
        if isinstance(step, EndTask):
            engine.end_task(step.end_task)
            continue
        if case.source == "unavailable":
            if not isinstance(step, ActionStep):
                raise ValueError("unavailable source supports action steps only")
            actual = _unavailable(case, step)
        else:
            actual = _evaluate(engine, case, step)
        if actual != step.expect:
            failures.append(f"FAIL {path.name}: step {number}: expected {step.expect}, actual {actual}")
    return failures or [f"PASS {path.name}"]


def run_suite(directory: Path) -> int:
    """Discover YAML cases recursively, report all failures, and return a CLI status."""
    paths = sorted(path for path in directory.rglob("*") if path.suffix in {".yaml", ".yml"} and path.is_file())
    if not paths:
        print(f"FAIL {directory}: no YAML cases found")
        return 1
    failed = False
    applied = False
    for path in paths:
        try:
            messages = run_case(path)
        except Exception as exc:
            messages = [f"FAIL {path.name}: {exc}"]
        for message in messages:
            print(message.replace(path.name, str(path.relative_to(directory)), 1))
            failed |= message.startswith("FAIL ")
        applied |= not all(message.startswith("SKIP ") for message in messages)
    if not applied:
        print(f"FAIL {directory}: no case applies to engine {__version__}")
        return 1
    return int(failed)
