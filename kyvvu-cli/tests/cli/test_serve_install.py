"""The platform CLI depends only on the base engine."""
from __future__ import annotations

import tomllib
from pathlib import Path

_PYPROJECT = Path(__file__).resolve().parents[2] / "pyproject.toml"


def test_cli_depends_on_engine_without_serve_extra() -> None:
    meta = tomllib.loads(_PYPROJECT.read_text())
    deps = meta["project"]["dependencies"]
    assert any(d.startswith("kyvvu-engine>=") for d in deps)
    assert not any(d.startswith("kyvvu-engine[serve]") for d in deps)
