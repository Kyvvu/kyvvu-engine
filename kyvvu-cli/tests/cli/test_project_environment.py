"""CLI inspection uses the Python environment selected for the project."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import venv
from importlib import metadata
from pathlib import Path

import pytest
from typer.testing import CliRunner

from kyvvu_cli.main import app
from tests.template_helpers import covering_yaml


runner = CliRunner()
_ENGINE_INFO = Path(__file__).resolve().parents[3] / "kyvvu-engine" / "kyvvu_engine" / "info.py"
_PROJECT_VERSION = "9.8.7"


def _project_venv(
    path: Path, *, version: str = _PROJECT_VERSION, template_marker: str = "selected project",
    include_langchain: bool = True, probe_engine_version: str | None = None,
    probe_only_template: bool = False,
) -> tuple[Path, str]:
    """Install the real probe and distinct engine metadata in an isolated venv."""
    venv.EnvBuilder(with_pip=False).create(path)
    interpreter = path / "bin" / "python"
    site_packages = path / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"

    engine = site_packages / "kyvvu_engine"
    engine.mkdir()
    (engine / "__init__.py").write_text("", encoding="utf-8")
    source = f"# {template_marker} template\n" + covering_yaml("langchain")
    template_path = site_packages / "langchain.template.yaml"
    if include_langchain or probe_only_template:
        template_path.write_text(source, encoding="utf-8")

    if probe_engine_version is None and not probe_only_template:
        info_source = _ENGINE_INFO.read_text(encoding="utf-8")
    else:
        # The probe's answer can differ from installed metadata. The CLI must
        # use that answer rather than inspect the target venv itself.
        probe_output = {
            "probe_version": 1,
            "distributions": [{"name": "kyvvu-engine", "version": probe_engine_version or version}],
            "templates": ([{
                "name": "langchain", "distribution": "kyvvu-engine", "path": str(template_path),
            }] if probe_only_template else []),
        }
        info_source = (
            "import json, sys\n"
            f"payload = {probe_output!r}\n"
            "payload['interpreter'] = sys.executable\n"
            "print(json.dumps(payload))\n"
        )
    (engine / "info.py").write_text(info_source, encoding="utf-8")

    if include_langchain:
        (site_packages / "project_templates.py").write_text(
            "from pathlib import Path\n"
            "template = Path(__file__).with_name('langchain.template.yaml')\n",
            encoding="utf-8",
        )
    distribution = site_packages / f"kyvvu_engine-{version}.dist-info"
    distribution.mkdir()
    (distribution / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: kyvvu-engine\nVersion: {version}\n",
        encoding="utf-8",
    )
    if include_langchain:
        (distribution / "entry_points.txt").write_text(
            "[kyvvu.templates]\nlangchain = project_templates:template\n",
            encoding="utf-8",
        )
    probe = subprocess.run(  # noqa: S603 - invoke the Python created by this fixture
        [str(interpreter), "-m", "kyvvu_engine.info"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr
    observed = json.loads(probe.stdout)
    assert observed["interpreter"] == str(interpreter)
    assert {"name": "kyvvu-engine", "version": probe_engine_version or version} in observed["distributions"]
    assert any(item["name"] == "langchain" for item in observed["templates"]) is (
        probe_only_template or (include_langchain and probe_engine_version is None)
    )
    return interpreter, source


def _doctor_report(*args: str) -> dict[str, object]:
    result = runner.invoke(app, ["doctor", "--json", "--api-url", "http://127.0.0.1:1", *args])
    assert result.exit_code in (0, 1), result.output
    report = json.loads(result.output)
    credential = next(check for check in report["checks"] if check["name"] == "Credential")
    assert credential["kind"] is None, credential
    return report


def _engine_version(report: dict[str, object]) -> str:
    versions = next(check for check in report["checks"] if check["name"] == "Versions")
    return versions["kyvvu_engine"]


def test_doctor_inspects_the_explicit_project_python_over_other_venvs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    selected_python, _ = _project_venv(tmp_path / "selected")
    _project_venv(tmp_path / ".venv", version="8.7.6")
    active_python, _ = _project_venv(tmp_path / "active", version="7.6.5")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VIRTUAL_ENV", str(active_python.parent.parent))

    report = _doctor_report("--python", str(selected_python))

    assert _engine_version(report) == _PROJECT_VERSION
    assert str(selected_python) in json.dumps(report)


def test_doctor_uses_the_version_reported_by_the_project_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    project_python, _ = _project_venv(tmp_path / "project", probe_engine_version="6.5.4")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)

    report = _doctor_report("--python", str(project_python))

    assert _engine_version(report) == "6.5.4"
    assert str(project_python) in json.dumps(report)


def test_doctor_inspects_the_active_virtual_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    project_python, _ = _project_venv(tmp_path / "active")
    _project_venv(tmp_path / ".venv", version="8.7.6")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VIRTUAL_ENV", str(project_python.parent.parent))

    report = _doctor_report()

    assert _engine_version(report) == _PROJECT_VERSION
    assert str(project_python) in json.dumps(report)


def test_doctor_inspects_the_working_directory_venv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    project_python, _ = _project_venv(tmp_path / ".venv")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)

    report = _doctor_report()

    assert _engine_version(report) == _PROJECT_VERSION
    assert str(project_python) in json.dumps(report)


def test_doctor_reports_the_cli_environment_without_a_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)

    report = _doctor_report()

    assert _engine_version(report) == metadata.version("kyvvu-engine")
    assert sys.executable in json.dumps(report)


def test_template_show_reads_the_explicit_project_venv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    project_python, source = _project_venv(tmp_path / "selected")
    _, active_source = _project_venv(tmp_path / "active", template_marker="active environment")
    _, working_source = _project_venv(tmp_path / ".venv", template_marker="working directory")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VIRTUAL_ENV", str(tmp_path / "active"))

    result = runner.invoke(app, ["template", "show", "langchain", "--python", str(tmp_path / "selected")])

    assert result.exit_code == 0, result.output
    assert result.stdout == source
    assert result.stdout != active_source
    assert result.stdout != working_source
    assert str(project_python) in result.stderr


def test_template_show_reports_a_template_missing_from_the_selected_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    project_python, _ = _project_venv(tmp_path / "project", include_langchain=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)

    result = runner.invoke(app, ["template", "show", "langchain", "--python", str(tmp_path / "project")])

    assert result.exit_code == 1, result.output
    assert "langchain" in result.stderr
    assert str(project_python) in result.stderr


def test_template_show_reads_a_template_exposed_by_the_project_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    project_python, source = _project_venv(
        tmp_path / "project", include_langchain=False, probe_only_template=True,
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)

    result = runner.invoke(app, ["template", "show", "langchain", "--python", str(project_python)])

    assert result.exit_code == 0, result.output
    assert result.stdout == source
    assert str(project_python) in result.stderr


@pytest.mark.parametrize("discovery", ["active", "working-directory"])
def test_template_show_reads_the_discovered_project_venv(
    discovery: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = tmp_path / ("active" if discovery == "active" else ".venv")
    project_python, source = _project_venv(project)
    monkeypatch.chdir(tmp_path)
    if discovery == "active":
        monkeypatch.setenv("VIRTUAL_ENV", str(project))
    else:
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)

    result = runner.invoke(app, ["template", "show", "langchain"])

    assert result.exit_code == 0, result.output
    assert result.stdout == source
    assert str(project_python) in result.stderr


def test_template_show_identifies_the_cli_python_without_a_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)

    installed = next(iter(metadata.entry_points(group="kyvvu.templates")), None)
    if installed is None:
        result = runner.invoke(app, ["template", "show", "uninstalled-template"])
        assert result.exit_code == 1, result.output
        assert "uninstalled-template" in result.stderr
    else:
        result = runner.invoke(app, ["template", "show", installed.name])
        assert result.exit_code == 0, result.output
        assert result.stdout == installed.load().read_text(encoding="utf-8")
    assert sys.executable in result.stderr


@pytest.mark.parametrize("previous", [None, "production"])
def test_trial_environment_is_restored_after_failure(monkeypatch, tmp_path, previous):
    from kyvvu_cli.project_environment import project_evaluation_settings

    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("export KV_ENVIRONMENT=staging # local\n")
    if previous is not None:
        monkeypatch.setenv("KV_ENVIRONMENT", previous)
    with pytest.raises(RuntimeError, match="trial failed"):
        with project_evaluation_settings(tmp_path, default_environment="development", export_environment=True):
            assert os.environ["KV_ENVIRONMENT"] == (previous or "staging")
            raise RuntimeError("trial failed")
    assert os.environ.get("KV_ENVIRONMENT") == previous
