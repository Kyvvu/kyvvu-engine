"""The integrations catalogue gives commands for the CLI's install environment."""

from __future__ import annotations

import os
import subprocess
import sys
import sysconfig
import venv
from importlib.metadata import distribution
from pathlib import Path

import pytest
from packaging.requirements import Requirement


_CLI_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _CLI_ROOT.parent


def _install_plugin(site_packages: Path, *, module: str, distribution_name: str, entry: str, source: str) -> None:
    (site_packages / f"{module}.py").write_text(source, encoding="utf-8")
    metadata = site_packages / f"{distribution_name.replace('-', '_')}-1.0.0.dist-info"
    metadata.mkdir()
    (metadata / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {distribution_name}\nVersion: 1.0.0\n", encoding="utf-8"
    )
    (metadata / "entry_points.txt").write_text(
        f"[kyvvu.cli_plugins]\n{entry} = {module}\n", encoding="utf-8"
    )


def _invoke_from_layout(
    tmp_path: Path, layout: str, *, with_test_plugin: bool = False,
) -> subprocess.CompletedProcess[str]:
    if layout == "uv-tool":
        tool_root = tmp_path / "uv" / "tools"
        environment = tool_root / "kyvvu-cli"
    elif layout == "pipx":
        pipx_home = tmp_path / "pipx"
        environment = pipx_home / "venvs" / "kyvvu-cli"
    else:
        environment = tmp_path / "project" / ".venv"

    venv.EnvBuilder(with_pip=False, symlinks=True).create(environment)
    interpreter = environment / "bin" / "python"
    site_packages = environment / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"

    # Link third-party dependencies into the simulated environment without
    # exposing the development venv's installed kyvvu-claude distribution.
    for package in Path(sysconfig.get_paths()["purelib"]).iterdir():
        name = package.name
        if name.startswith("__editable__") or name.endswith(".pth"):
            continue
        if name.startswith("kyvvu") and not name.startswith(("kyvvu_cli-", "kyvvu_engine-")):
            continue
        (site_packages / name).symlink_to(package, target_is_directory=package.is_dir())

    if with_test_plugin:
        plugin_source = _CLI_ROOT / "tests" / "plugin_distribution" / "testplug.py"
        _install_plugin(
            site_packages,
            module="testplug",
            distribution_name="kyvvu-test-cli-plugin",
            entry="testplug",
            source=plugin_source.read_text(encoding="utf-8"),
        )
    env = os.environ.copy()
    env["VIRTUAL_ENV"] = str(environment)
    env["PATH"] = os.pathsep.join((str(environment / "bin"), env.get("PATH", "")))
    env.pop("UV_TOOL_DIR", None)
    env.pop("PIPX_HOME", None)
    if layout == "uv-tool":
        env["UV_TOOL_DIR"] = str(tool_root)
    elif layout == "pipx":
        env["PIPX_HOME"] = str(pipx_home)

    # Source packages are available as they would be after installation; the
    # interpreter and virtual-environment layout are real.
    source_roots = (
        str(_CLI_ROOT),
        str(_REPO_ROOT / "kyvvu-engine"),
    )
    env["PYTHONPATH"] = os.pathsep.join(source_roots)
    return subprocess.run(  # noqa: S603 - fixed interpreter and CLI arguments in a temporary environment
        [str(interpreter), "-m", "kyvvu_cli", "integrations"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _lines(result: subprocess.CompletedProcess[str]) -> list[str]:
    assert result.returncode == 0, result.stderr + result.stdout
    return [line.strip() for line in result.stdout.splitlines()]


@pytest.mark.parametrize("layout", ["uv-tool", "pipx", "venv"])
def test_catalogue_discovers_installed_plugins_in_any_environment(tmp_path: Path, layout: str) -> None:
    lines = _lines(_invoke_from_layout(tmp_path, layout, with_test_plugin=True))
    assert "testplug: test plugin ready" in lines
    assert "Harness integrations" in lines and "Framework integrations" in lines
    assert not any("not installed" in line for line in lines)


@pytest.mark.parametrize("layout", ["uv-tool", "pipx", "venv"])
def test_no_plugins_points_to_docs_in_any_environment(tmp_path: Path, layout: str) -> None:
    lines = _lines(_invoke_from_layout(tmp_path, layout))
    assert any("https://docs.kyvvu.com/" in line for line in lines)


def test_cli_installs_no_integration_or_templates() -> None:
    cli_distribution = distribution("kyvvu-cli")
    assert "claude-code" not in (cli_distribution.metadata.get_all("Provides-Extra") or [])
    requirements = [Requirement(value) for value in (cli_distribution.requires or [])]
    assert not {"kyvvu-claude", "kyvvu-templates"} & {item.name for item in requirements}
