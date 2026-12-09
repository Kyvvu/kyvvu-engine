"""AAG version declarations belong only to task.start behaviors."""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import ActionKind, Behavior

PIN = Path(__file__).resolve().parents[2] / "conformance/aag/pin.json"


def _behavior(step_type: ActionKind, **extra: str) -> Behavior:
    return Behavior(agent_id="agent", task_id="task", step_name="operation", kind=step_type, **extra)


def test_task_start_accepts_and_serializes_the_pinned_version() -> None:
    version = json.loads(PIN.read_text())["version"]
    start = _behavior(ActionKind.task_start, aag_version=version)

    assert start.aag_version == version
    assert start.model_dump(mode="json")["aag_version"] == version

    runner = KyvvuRunner(settings=KyvvuSettings(policies=[], log_location="none", sweep_enabled=False))
    assert runner._build_step_dicts([start])[0]["aag_version"] == version


def test_task_start_accepts_an_omitted_aag_version() -> None:
    start = _behavior(ActionKind.task_start)
    assert start.kind == ActionKind.task_start
    assert start.model_dump(mode="json").get("aag_version") is None


@pytest.mark.parametrize("step_type", [step_type for step_type in ActionKind if step_type != ActionKind.task_start])
def test_other_step_types_reject_aag_version(step_type: ActionKind) -> None:
    kwargs = {"verb": "GET"} if step_type in {
        ActionKind.step_resource, ActionKind.step_message, ActionKind.step_self, ActionKind.step_credential,
    } else {}
    with pytest.raises(ValidationError):
        _behavior(step_type, aag_version=json.loads(PIN.read_text())["version"], **kwargs)
