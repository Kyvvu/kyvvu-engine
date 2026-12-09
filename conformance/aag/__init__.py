"""Validate exported action batches against the pinned AAG contract."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator, FormatChecker

FIXTURES = Path(__file__).resolve().parent
DIFFERENCE_FIELDS = {
    "missing_action_id": "action_id",
    "credential_verb_set": "step.credential + verb",
    "property_key_conventions": "properties.model",
}


def check_batches(
    batches: list[Any],
    schema_path: Path = FIXTURES / "action.schema.json",
    vocabulary_path: Path = FIXTURES / "vocabulary.yaml",
    allowed_path: Path = FIXTURES / "allowed_differences.yaml",
) -> None:
    """Raise when a batch violates the pinned schema or reviewed differences.

    Each batch supplies ``agent_id``, ``task_id`` and exported ``steps``.
    These fields may be attributes of an object or keys of a mapping.
    """
    schema = json.loads(schema_path.read_text())
    vocabulary = yaml.safe_load(vocabulary_path.read_text())
    entries = yaml.safe_load(allowed_path.read_text())
    assert isinstance(entries, list), "Allowed differences must be a list"
    allowed: set[str] = set()
    for entry in entries:
        assert isinstance(entry, dict)
        name = entry.get("id")
        assert name in DIFFERENCE_FIELDS, f"Unknown allowed difference: {name}"
        assert entry.get("field") == DIFFERENCE_FIELDS[name]
        assert re.fullmatch(r"#\d+", str(entry.get("issue", "")))
        assert name not in allowed, f"Duplicate allowed difference: {name}"
        allowed.add(name)

    format_checker = FormatChecker()
    # jsonschema only checks `date-time` when rfc3339-validator is installed;
    # without it every timestamp string passes. Fail loudly instead.
    assert "date-time" in format_checker.checkers, (
        "install rfc3339-validator: the AAG timestamp format is not being checked"
    )
    validator = Draft202012Validator(schema, format_checker=format_checker)
    expected_version = vocabulary["version"] + ("-partial" if allowed else "")
    observed: set[str] = set()
    starts: list[bool] = []
    assert batches and all(_field(batch, "steps") for batch in batches)
    for batch in batches:
        for wire in _field(batch, "steps"):
            assert "type" not in wire, "AAG action field 'type' was renamed to 'kind'"
            assert all(value is not None for value in wire.values()), (
                "Absent wire fields must be omitted"
            )
            action = {**wire, "agent_id": _field(batch, "agent_id"),
                      "task_id": _field(batch, "task_id")}
            if action.get("kind") == "task.start":
                has_version = "aag_version" in action
                starts.append(has_version)
                if not has_version:
                    observed.add("missing_aag_version")
                else:
                    assert action["aag_version"] == expected_version
            if action.get("kind") == "step.model" and isinstance(
                action.get("properties", {}).get("model"), dict
            ):
                observed.add("property_key_conventions")
            validator.validate(action)

    assert starts and len(set(starts)) == 1, "Task starts must agree on aag_version"
    assert not (observed - allowed), f"Unlisted AAG differences: {sorted(observed - allowed)}"
    assert not (allowed - observed), f"Allowed AAG differences no longer needed: {sorted(allowed - observed)}"


def _field(batch: Any, name: str) -> Any:
    return batch[name] if isinstance(batch, dict) else getattr(batch, name)
