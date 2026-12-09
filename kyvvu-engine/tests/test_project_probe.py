"""The installed engine reports its Python environment as JSON."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from importlib import metadata
from pathlib import Path

from jsonschema import Draft202012Validator

import kyvvu_engine

_ENGINE_ROOT = Path(__file__).resolve().parents[1]
_REPO_ROOT = _ENGINE_ROOT.parent


def _project_probe() -> dict[str, object]:
    result = subprocess.run(
        [sys.executable, "-m", "kyvvu_engine.info"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    output = json.loads(result.stdout)
    assert isinstance(output, dict)
    return output


def test_project_probe_reports_installed_distributions_and_templates() -> None:
    output = _project_probe()

    assert output["probe_version"] == 1
    assert output["interpreter"] == sys.executable

    distributions = output["distributions"]
    assert isinstance(distributions, list)
    installed = {
        (distribution.metadata["Name"], distribution.version)
        for distribution in metadata.distributions()
        if distribution.metadata["Name"].lower().startswith("kyvvu")
    }
    reported = {(item["name"], item["version"]) for item in distributions}
    assert reported == installed
    assert ("kyvvu-engine", metadata.version("kyvvu-engine")) in reported

    templates = output["templates"]
    assert isinstance(templates, list)
    declared = {
        (entry.name, entry.dist.name, str(entry.load()))
        for entry in metadata.entry_points(group="kyvvu.templates")
    }
    reported_templates = {
        (item["name"], item["distribution"], item["path"])
        for item in templates
    }
    assert reported_templates == declared
    assert all(Path(item["path"]).is_file() for item in templates)


def test_project_probe_output_obeys_its_published_schema() -> None:
    output = _project_probe()
    invalid_outputs = (
        {**output, "probe_version": "1"},
        {**output, "probe_version": 2},
        *(
            {key: value for key, value in output.items() if key != missing}
            for missing in ("probe_version", "interpreter", "distributions", "templates")
        ),
        {**output, "distributions": [{"name": "kyvvu-engine"}]},
        {**output, "templates": [{"name": "langchain"}]},
    )

    schema_paths = []
    for directory, subdirectories, filenames in os.walk(_ENGINE_ROOT):
        subdirectories[:] = [
            name for name in subdirectories
            if name not in {"build", "tests", "__pycache__", ".mypy_cache", ".pytest_cache"}
        ]
        schema_paths.extend(Path(directory) / name for name in filenames if name.endswith(".json"))
    matching_schemas = []
    for path in schema_paths:
        schema = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(schema, dict):
            continue
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        if validator.is_valid(output) and all(not validator.is_valid(invalid) for invalid in invalid_outputs):
            matching_schemas.append(path)
    assert matching_schemas, "the engine must publish a schema for the complete version-1 probe output"


def test_public_engine_documentation_explains_the_project_probe() -> None:
    public_docs = [
        _ENGINE_ROOT / "README.md",
        *((_ENGINE_ROOT / "docs").rglob("*.md")),
        *((_REPO_ROOT / "docs" / "reference").rglob("*.md")),
        *((_REPO_ROOT / "docs-site" / "content").rglob("*.md")),
    ]
    published_texts = [kyvvu_engine.__doc__ or ""]
    published_texts.extend(path.read_text(encoding="utf-8") for path in public_docs)
    assert any(
        "python -m kyvvu_engine.info" in content
        and all(field in content for field in ("probe_version", "interpreter", "distributions", "templates"))
        for content in published_texts
    ), "public engine documentation must describe the command and its JSON fields"
