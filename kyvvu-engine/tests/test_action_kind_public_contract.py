"""The action vocabulary has one public Python name and stable wire values."""

from __future__ import annotations

import importlib
from datetime import datetime, timezone
from pathlib import Path

import pytest

_KIND_VALUES = {
    "task.start",
    "task.end",
    "task.error",
    "task.idle",
    "step.resource",
    "step.message",
    "step.self",
    "step.model",
    "step.credential",
    "step.exec",
    "step.gate",
    "step.unknown",
}
_BOUNDARY_VALUES = {"task.start", "task.end", "task.error", "task.idle"}


class TestActionKindPublicContract:
    def test_engine_root_reexports_the_schema_action_kind(self) -> None:
        schemas = importlib.import_module("kyvvu_engine.schemas")
        engine = importlib.import_module("kyvvu_engine")
        assert engine.ActionKind is schemas.ActionKind

    @pytest.mark.parametrize("module_name", ["kyvvu_engine.schemas", "kyvvu_engine"])
    def test_action_kind_is_importable_with_unchanged_values(self, module_name: str) -> None:
        module = importlib.import_module(module_name)
        kind = module.ActionKind
        assert {member.value for member in kind} == _KIND_VALUES
        assert len(kind) == 12
        assert kind.__name__ == "ActionKind"

    @pytest.mark.parametrize("module_name", ["kyvvu_engine.schemas", "kyvvu_engine"])
    def test_task_boundary_kinds_are_exactly_the_four_task_events(self, module_name: str) -> None:
        module = importlib.import_module(module_name)
        assert {member.value for member in module.TASK_BOUNDARY_KINDS} == _BOUNDARY_VALUES
        assert all(isinstance(member, module.ActionKind) for member in module.TASK_BOUNDARY_KINDS)

    @pytest.mark.parametrize("module_name", ["kyvvu_engine.schemas", "kyvvu_engine"])
    @pytest.mark.parametrize("old_name", ["StepType", "TASK_BOUNDARY_STEP_TYPES"])
    def test_old_vocabulary_names_are_absent(self, module_name: str, old_name: str) -> None:
        module = importlib.import_module(module_name)
        assert not hasattr(module, old_name)

    def test_behavior_keeps_kind_as_its_wire_field(self) -> None:
        schemas = importlib.import_module("kyvvu_engine.schemas")
        behavior = schemas.Behavior(
            agent_id="agent",
            task_id="task",
            timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
            kind=schemas.ActionKind.step_model,
            step_name="model call",
        )
        payload = behavior.model_dump(mode="json")
        assert payload["kind"] == "step.model"
        assert "step_type" not in payload


class TestKindValidationNames:
    def test_kind_parameter_keys_keep_their_wire_spellings(self) -> None:
        schemas = importlib.import_module("kyvvu_engine.schemas")
        assert schemas._KIND_PARAM_KEYS == {
            "forbidden_intervening",
            "forbidden_predecessor_kinds",
            "forbidden_sequence",
            "forbidden_kind",
            "forbidden_kinds",
            "required_kind",
            "kind",
            "taint_kind",
            "target_kinds",
            "trigger_kinds",
        }
        assert schemas._KNOWN_KINDS == _KIND_VALUES
        assert not hasattr(schemas, "_STEP_TYPE_PARAM_KEYS")
        assert not hasattr(schemas, "_KNOWN_STEP_TYPES")

    def test_policy_parameter_tests_use_the_kind_filename(self) -> None:
        test_dir = Path(__file__).parent
        assert (test_dir / "test_policy_params_kinds.py").is_file()
        assert not (test_dir / "test_policy_params_step_types.py").exists()
