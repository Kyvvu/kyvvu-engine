"""Published wheels describe supported Python versions and their SPDX licence."""

import email
import shutil
import subprocess
import tomllib
from pathlib import Path
from zipfile import ZipFile

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("package", ["kyvvu-engine", "kyvvu-cli"])
def test_wheel_python_and_license_metadata(tmp_path, package):
    result = subprocess.run(  # noqa: S603 - resolved uv executable and fixed package names
        [shutil.which("uv") or "uv", "build", "--package", package, "--wheel", "-o", str(tmp_path)],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    with ZipFile(next(tmp_path.glob("*.whl"))) as wheel:
        names = wheel.namelist()
        assert any(n.endswith("/LICENSE") for n in names)
        metadata = email.message_from_bytes(wheel.read(next(n for n in names if n.endswith("/METADATA"))))
    engine = tomllib.loads((ROOT / "kyvvu-engine/pyproject.toml").read_text())["project"]
    expected = {c for c in engine["classifiers"] if c.startswith("Programming Language :: Python")}
    assert expected <= set(metadata.get_all("Classifier", []))
    assert metadata["Requires-Python"] == engine["requires-python"]
    # PEP 639: the SPDX expression is the licence; newer pip shows it.
    assert metadata["License-Expression"] == "Apache-2.0"
