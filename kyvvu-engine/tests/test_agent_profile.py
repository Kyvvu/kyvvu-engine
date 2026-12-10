"""The public agent profile describes registration metadata and ships its schema."""

from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any
from zipfile import ZipFile

import pytest
from jsonschema import Draft202012Validator

import kyvvu_engine


def _public_profile() -> Any:
    assert "AgentProfile" in kyvvu_engine.__all__, "AgentProfile must be public in kyvvu_engine"
    return kyvvu_engine.AgentProfile


def test_agent_profile_defaults_maintainer_metadata_and_optional_classification() -> None:
    profile_type = _public_profile()
    profile = profile_type(owner_id="owner@example.test")

    assert profile.model_dump() == {
        "name": None,
        "purpose": None,
        "owner_id": "owner@example.test",
        "maintainer_id": "owner@example.test",
        "description": None,
        "declared_tools": None,
        "risk_classification": None,
        "metadata": {},
        "store_metadata": False,
    }
    assert "environment" not in profile_type.model_fields
    assert "risk_classification" in profile_type.model_fields
    assert "agent_key" not in profile_type.model_fields


@pytest.mark.parametrize(
    ("metadata", "store_metadata"),
    [
        ({"score": float("nan")}, True),
        ({"big": 2**60}, True),
        ({"tool": ("read", "write")}, True),
        ({"name": "\udc80"}, True),
        ({"started": datetime(2026, 1, 1, tzinfo=timezone.utc)}, True),
        ({1: "non-string key"}, True),
        ({"audit": {"measurements": [{"score": float("nan")}]}}, True),
        ({"audit": {"measurements": [{"score": float("nan")}]}}, False),
    ],
    ids=["nan", "unsafe-integer", "tuple", "lone-surrogate", "datetime", "non-string-key", "nested-nan", "nested-nan-not-stored"],
)
def test_agent_profile_refuses_metadata_that_is_not_ijson(metadata: dict[Any, Any], store_metadata: bool) -> None:
    profile_type = _public_profile()

    with pytest.raises(ValueError, match="I-JSON"):
        profile_type(
            name="Research assistant",
            purpose="Find cited answers",
            owner_id="owner@example.test",
            description="Reads public documents",
            declared_tools=["search"],
            metadata=metadata,
            store_metadata=store_metadata,
        )


def test_installed_engine_includes_the_committed_agent_profile_schema(tmp_path: Path) -> None:
    profile_type = _public_profile()
    expected_schema = profile_type.model_json_schema()
    engine_resources = resources.files("kyvvu_engine")
    candidates = [item for item in engine_resources.iterdir() if item.name.endswith(".json")]
    matching = [item for item in candidates if json.loads(item.read_text(encoding="utf-8")) == expected_schema]
    assert len(matching) == 1, "one committed profile schema must live in the engine package"
    Draft202012Validator.check_schema(expected_schema)

    project = Path(__file__).resolve().parents[1]
    source = tmp_path / "kyvvu-engine"
    shutil.copytree(
        project, source,
        ignore=shutil.ignore_patterns("tests", "build", "dist", "*.egg-info", "__pycache__", ".pytest_cache", ".mypy_cache"),
    )
    wheels = tmp_path / "wheels"
    uv_executable = shutil.which("uv")
    assert uv_executable is not None
    result = subprocess.run(  # noqa: S603 - fixed local build command
        [uv_executable, "build", "--wheel", "--out-dir", str(wheels), str(source)],
        capture_output=True, text=True, check=False, timeout=180,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    built = list(wheels.glob("*.whl"))
    assert len(built) == 1
    with ZipFile(built[0]) as archive:
        packaged = f"kyvvu_engine/{matching[0].name}"
        assert packaged in archive.namelist()
        assert json.loads(archive.read(packaged)) == expected_schema
