"""Validate the model Behavior examples readers can copy from the docs."""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

import pytest

from kyvvu_engine.schemas import ActionKind, Behavior

pytestmark = pytest.mark.monorepo

_ROOT = Path(__file__).resolve().parents[2]
_SAMPLES = _ROOT / "docs-site/samples"
_OUTPUT_GUIDE = _ROOT / "docs/getting-started/understanding-output.md"


def _first_fence_after(path: Path, heading: str) -> str:
    section = path.read_text(encoding="utf-8").split(heading, 1)[1]
    match = re.search(r"```[^\n]*\n(.*?)\n```", section, re.DOTALL)
    assert match is not None, f"no fenced example after {heading!r} in {path}"
    return match.group(1)


def _curl_payload(relative_path: str) -> dict:
    arguments = shlex.split((_SAMPLES / relative_path).read_text())
    return json.loads(arguments[arguments.index("-d") + 1])


def test_platform_batch_example_contains_a_valid_model_behavior() -> None:
    payload = _curl_payload("platform-http/batch.sh")
    models = [step for step in payload["steps"] if step["kind"] == "step.model"]
    assert len(models) == 1
    behavior = Behavior.model_validate({
        "agent_id": payload["agent_id"], "task_id": payload["task_id"], **models[0],
    })
    assert behavior.kind == ActionKind.step_model
    assert behavior.verb is None


@pytest.mark.parametrize("sample,field", [("evaluate", "intended"), ("record-model", "step")])
def test_local_http_examples_contain_a_valid_model_behavior(sample: str, field: str) -> None:
    payload = _curl_payload(f"rest-http/{sample}.sh")
    behavior = Behavior.model_validate(payload[field])
    assert behavior.kind == ActionKind.step_model
    assert behavior.verb is None


def test_output_guide_contains_a_valid_model_behavior() -> None:
    block = _first_fence_after(_OUTPUT_GUIDE, "A single Behavior looks like:")
    behavior = Behavior.model_validate(json.loads(block))
    assert behavior.kind == ActionKind.step_model
    assert behavior.verb is None
