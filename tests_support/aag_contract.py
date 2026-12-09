"""Test helpers for the documented, shared AAG checker interface."""

from __future__ import annotations

import importlib
import json
import re
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import yaml

PACKAGE_DIRS = {
    "kyvvu-acs", "kyvvu-api", "kyvvu-claude", "kyvvu-crewai", "kyvvu-demos",
    "kyvvu-engine", "kyvvu-manifests-public", "kyvvu-sdk", "kyvvu-web",
}
FIXTURE_NAMES = (
    "action.schema.json", "vocabulary.yaml", "otlp-mapping.md",
    "pin.json", "allowed_differences.yaml",
)


def fixture_paths(root: Path) -> dict[str, Path]:
    """Find each repo-level fixture once, including layouts with subdirectories."""
    locations: dict[str, Path] = {}
    for name in FIXTURE_NAMES:
        matches = [
            path
            for top in root.iterdir()
            if top.is_dir() and top.name not in PACKAGE_DIRS and not top.name.startswith(".")
            for path in top.rglob(name)
        ]
        assert len(matches) == 1, f"Expected one repo-level {name}, found {matches}"
        locations[name] = matches[0]
    return locations


def checker_module_name(root: Path) -> str:
    """The public import is declared in the conformance guide."""
    guide = (root / "docs" / "AAG-CONFORMANCE.md").read_text()
    imports = re.findall(r"^from ([A-Za-z_][\w.]*) import check_batches\s*$", guide, re.MULTILINE)
    assert len(imports) == 1, "Document one `from <module> import check_batches` interface"
    assert "check_batches(" in guide, "Show how to call the shared checker"
    return imports[0]


def load_checker(root: Path) -> Any:
    module = importlib.import_module(checker_module_name(root))
    checker = module.check_batches
    assert callable(checker)
    return checker


def sample_batches(root: Path) -> list[Any]:
    """A complete, schema-valid task emitted as one batch."""
    fixtures = fixture_paths(root)
    version = json.loads(fixtures["pin.json"].read_text())["version"]
    allowed = yaml.safe_load(fixtures["allowed_differences.yaml"].read_text())
    if allowed:
        version += "-partial"
    steps = [
        {"kind": "task.start", "step_name": "start", "timestamp": "2026-10-13T10:00:00Z",
         "aag_version": version},
        {"kind": "task.end", "step_name": "end", "timestamp": "2026-10-13T10:00:01Z"},
    ]
    return [SimpleNamespace(agent_id="agent", task_id="task", steps=steps, source_steps=[])]


def checker_accepts(checker: Any, batches: list[Any], root: Path) -> bool:
    """Call the documented function; errors, False and error lists mean rejection."""
    import inspect

    fixtures = fixture_paths(root)
    paths = (
        fixtures["action.schema.json"], fixtures["vocabulary.yaml"],
        fixtures["allowed_differences.yaml"],
    )
    signature = inspect.signature(checker)
    if _can_bind(signature, batches):
        args: tuple[Any, ...] = (batches,)
    else:
        assert _can_bind(signature, batches, *paths), (
            "check_batches must accept batches or batches plus schema, vocabulary, and allowed-difference paths"
        )
        args = (batches, *paths)
    try:
        result = checker(*args)
    except Exception:  # noqa: BLE001 - checker may raise its own validation error
        return False
    if result is None:
        return True
    if isinstance(result, bool):
        return result
    if isinstance(result, (list, tuple, set)):
        return not result
    if isinstance(getattr(result, "valid", None), bool):
        return result.valid
    raise AssertionError(f"Undocumented check_batches return shape: {type(result).__name__}")


def invalid_kind_batches(root: Path) -> list[Any]:
    batches = deepcopy(sample_batches(root))
    batches[0].steps[1]["kind"] = "step.not_in_aag"
    return batches


def _can_bind(signature: Any, *args: Any) -> bool:
    try:
        signature.bind(*args)
    except TypeError:
        return False
    return True
