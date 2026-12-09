"""Installed CLI plugins contribute commands and diagnostics without breaking the CLI."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest


_PLUGIN_SOURCE = Path(__file__).resolve().parents[1] / "plugin_distribution"


def _install_distribution(site_packages: Path, name: str, version: str, entries: dict[str, str]) -> None:
    dist_info = site_packages / f"{name.replace('-', '_')}-{version}.dist-info"
    dist_info.mkdir()
    (dist_info / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n", encoding="utf-8"
    )
    (dist_info / "entry_points.txt").write_text(
        "[kyvvu.cli_plugins]\n" + "".join(f"{entry} = {target}\n" for entry, target in entries.items()),
        encoding="utf-8",
    )


@pytest.fixture
def installed_plugin(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """Expose a test distribution through the same metadata Python uses for installed wheels."""
    site_packages = tmp_path / "site-packages"
    site_packages.mkdir()
    project = tomllib.loads((_PLUGIN_SOURCE / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    entries = project["entry-points"]["kyvvu.cli_plugins"]
    for target in entries.values():
        shutil.copy2(_PLUGIN_SOURCE / f"{target}.py", site_packages / f"{target}.py")
    _install_distribution(site_packages, project["name"], project["version"], entries)
    env = {**os.environ, "PYTHONPATH": os.pathsep.join((str(site_packages), os.environ.get("PYTHONPATH", "")))}

    probe = subprocess.run(
        [sys.executable, "-c", "from importlib.metadata import entry_points; "
         "found = [e for e in entry_points(group='kyvvu.cli_plugins') if e.name == 'testplug']; "
         "assert len(found) == 1; assert found[0].load().app"],
        cwd=tmp_path, env=env, capture_output=True, text=True, check=False,
    )
    assert probe.returncode == 0, probe.stderr
    return tmp_path, env


def _run_cli(location: Path, env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - invoke the current test interpreter with fixed module and test arguments
        [sys.executable, "-m", "kyvvu_cli", *args],
        cwd=location, env=env, capture_output=True, text=True, check=False,
    )


def test_installed_plugin_exposes_its_command_and_help(installed_plugin: tuple[Path, dict[str, str]]) -> None:
    location, env = installed_plugin
    help_result = _run_cli(location, env, "testplug", "--help")
    assert help_result.returncode == 0, help_result.stderr + help_result.stdout
    assert "ping" in help_result.stdout

    command_result = _run_cli(location, env, "testplug", "ping")
    assert command_result.returncode == 0, command_result.stderr + command_result.stdout
    assert command_result.stdout.strip() == "test plugin pong"


def test_installed_plugin_appears_in_integrations(installed_plugin: tuple[Path, dict[str, str]]) -> None:
    location, env = installed_plugin
    result = _run_cli(location, env, "integrations")
    assert result.returncode == 0, result.stderr + result.stdout
    assert "testplug" in result.stdout
    assert "test plugin ready" in result.stdout


def test_installed_plugin_contributes_a_doctor_check(installed_plugin: tuple[Path, dict[str, str]]) -> None:
    location, env = installed_plugin
    result = _run_cli(location, env, "doctor", "--json", "--api-url", "http://127.0.0.1:1")
    assert result.returncode in (0, 1), result.stderr + result.stdout
    report = json.loads(result.stdout)
    assert any(
        check["name"] == "Test plugin"
        and check["status"] == "ok"
        and check["detail"] == "test plugin doctor passed"
        for check in report["checks"]
    )


def _install_broken_plugin(location: Path) -> None:
    site_packages = location / "site-packages"
    (site_packages / "brokenplug.py").write_text(
        "raise RuntimeError('broken plugin import sentinel')\n", encoding="utf-8"
    )
    _install_distribution(site_packages, "kyvvu-broken-cli-plugin", "0.0.0", {"brokenplug": "brokenplug"})


def test_broken_plugin_warns_once_and_version_still_works(installed_plugin: tuple[Path, dict[str, str]]) -> None:
    location, env = installed_plugin
    _install_broken_plugin(location)
    result = _run_cli(location, env, "--version")
    assert result.returncode == 0, result.stderr + result.stdout
    lines = [line.strip() for line in (result.stderr + result.stdout).splitlines() if line.strip()]
    assert len([line for line in lines if line.startswith("kyvvu ")]) == 1
    warning_lines = [line for line in lines if "brokenplug" in line]
    assert len(warning_lines) == 1, lines
    assert "broken plugin import sentinel" in warning_lines[0]
    assert len(lines) == 2, lines


def test_broken_plugin_warns_once_and_other_plugin_command_still_works(
    installed_plugin: tuple[Path, dict[str, str]],
) -> None:
    location, env = installed_plugin
    _install_broken_plugin(location)
    command_result = _run_cli(location, env, "testplug", "ping")
    assert command_result.returncode == 0, command_result.stderr + command_result.stdout
    command_lines = [
        line.strip() for line in (command_result.stderr + command_result.stdout).splitlines() if line.strip()
    ]
    assert "test plugin pong" in command_result.stdout
    command_warnings = [line for line in command_lines if "brokenplug" in line]
    assert len(command_warnings) == 1, command_lines
    assert "broken plugin import sentinel" in command_warnings[0]
    assert len(command_lines) == 2, command_lines


def test_plugin_status_failure_warns_once_and_keeps_other_integrations(
    installed_plugin: tuple[Path, dict[str, str]],
) -> None:
    location, env = installed_plugin
    site_packages = location / "site-packages"
    (site_packages / "raisingplug.py").write_text(
        "import typer\n"
        "app = typer.Typer()\n"
        "@app.callback()\n"
        "def main():\n"
        "    pass\n"
        "@app.command()\n"
        "def ping():\n"
        "    typer.echo('raising plugin pong')\n"
        "def status():\n"
        "    raise RuntimeError('plugin status sentinel')\n",
        encoding="utf-8",
    )
    _install_distribution(site_packages, "kyvvu-raising-cli-plugin", "0.0.0", {"raisingplug": "raisingplug"})

    result = _run_cli(location, env, "integrations")
    assert result.returncode == 0, result.stderr + result.stdout
    lines = [line.strip() for line in (result.stderr + result.stdout).splitlines() if line.strip()]
    assert "test plugin ready" in result.stdout
    warning_lines = [line for line in lines if "raisingplug" in line]
    assert len(warning_lines) == 1, lines
    assert "plugin status sentinel" in warning_lines[0]


def test_plugin_without_optional_hooks_keeps_its_command_and_other_diagnostics(
    installed_plugin: tuple[Path, dict[str, str]],
) -> None:
    location, env = installed_plugin
    site_packages = location / "site-packages"
    (site_packages / "simpleplug.py").write_text(
        "import typer\n"
        "app = typer.Typer()\n"
        "@app.callback()\n"
        "def main():\n"
        "    pass\n"
        "@app.command()\n"
        "def ping():\n"
        "    typer.echo('simple plugin pong')\n",
        encoding="utf-8",
    )
    _install_distribution(site_packages, "kyvvu-simple-cli-plugin", "0.0.0", {"simpleplug": "simpleplug"})

    command = _run_cli(location, env, "simpleplug", "ping")
    assert command.returncode == 0, command.stderr + command.stdout
    assert command.stdout.strip() == "simple plugin pong"

    integrations = _run_cli(location, env, "integrations")
    assert integrations.returncode == 0, integrations.stderr + integrations.stdout
    assert "simpleplug" in integrations.stdout
    assert "test plugin ready" in integrations.stdout
    assert "simpleplug" not in integrations.stderr

    doctor = _run_cli(location, env, "doctor", "--json", "--api-url", "http://127.0.0.1:1")
    assert doctor.returncode in (0, 1), doctor.stderr + doctor.stdout
    checks = json.loads(doctor.stdout)["checks"]
    assert any(check["name"] == "Python" for check in checks)
    assert any(check["name"] == "Test plugin" and check["status"] == "ok" for check in checks)
    assert not any(
        "simpleplug" in json.dumps(check).lower() and check["status"] in ("warn", "fail")
        for check in checks
    )


def test_plugin_doctor_failure_warns_once_and_keeps_other_checks(
    installed_plugin: tuple[Path, dict[str, str]],
) -> None:
    location, env = installed_plugin
    site_packages = location / "site-packages"
    (site_packages / "raisingdoctor.py").write_text(
        "import typer\n"
        "app = typer.Typer()\n"
        "@app.callback()\n"
        "def main():\n"
        "    pass\n"
        "@app.command()\n"
        "def ping():\n"
        "    typer.echo('raising doctor pong')\n"
        "def doctor():\n"
        "    raise RuntimeError('plugin doctor sentinel')\n",
        encoding="utf-8",
    )
    _install_distribution(site_packages, "kyvvu-raising-doctor-plugin", "0.0.0", {"raisingdoctor": "raisingdoctor"})

    result = _run_cli(location, env, "doctor", "--api-url", "http://127.0.0.1:1")
    assert result.returncode in (0, 1), result.stderr + result.stdout
    lines = [line.strip() for line in (result.stderr + result.stdout).splitlines() if line.strip()]
    warning_lines = [line for line in lines if "raisingdoctor" in line]
    assert len(warning_lines) == 1, lines
    assert "plugin doctor sentinel" in warning_lines[0]
    assert "Python" in result.stdout
    assert "Versions" in result.stdout
    assert "Test plugin" in result.stdout


def test_plugin_supplies_install_hint(installed_plugin: tuple[Path, dict[str, str]]) -> None:
    location, env = installed_plugin
    with (location / "site-packages/testplug.py").open("a") as source:
        source.write("\ninstall_hint = 'pipx inject kyvvu-cli example-agent'\n")
    result = _run_cli(location, env, "integrations", "--json")
    assert result.returncode == 0, result.stderr
    host = next(item for item in json.loads(result.stdout)["harness_integrations"] if item["name"] == "testplug")
    assert host["install"] == "pipx inject kyvvu-cli example-agent"


def test_framework_provider_needs_no_command_app(installed_plugin: tuple[Path, dict[str, str]]) -> None:
    location, env = installed_plugin
    site = location / "site-packages"
    (site / "libraryplug.py").write_text("kind = 'framework'\ninstall_hint = 'uv add example-library'\n")
    _install_distribution(site, "example-library", "1.0", {"example-library": "libraryplug"})
    result = _run_cli(location, env, "integrations", "--json")
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["framework_integrations"] == {"example-library": "uv add example-library"}
    assert "example-library" not in result.stderr


def test_no_plugins_gives_generic_documentation_hint(monkeypatch) -> None:
    from kyvvu_cli.main import app
    from tests.cli.plain_runner import PlainCliRunner
    monkeypatch.setattr("kyvvu_cli.main.cli_plugins", lambda: ())
    result = PlainCliRunner().invoke(app, ["integrations"])
    assert result.exit_code == 0
    assert "https://docs.kyvvu.com" in result.output
    result = PlainCliRunner().invoke(app, ["integrations", "--json"])
    assert json.loads(result.output) == {"harness_integrations": [], "framework_integrations": {}}


def test_provider_distribution_appears_in_docs(installed_plugin: tuple[Path, dict[str, str]]) -> None:
    location, env = installed_plugin
    result = _run_cli(location, env, "docs")
    assert result.returncode == 0, result.stderr
    assert "/v/kyvvu-test-cli-plugin/0.0.0/" in result.stdout


@pytest.mark.parametrize("metadata", ["kind = 'other'", "kind = 'host'", "kind = 'library'",
                                      "install_hint = 42", "install_hint = ''",
                                      "install_hint = 'one\\ntwo'"])
def test_bad_plugin_metadata_warns_and_other_commands_work(
    installed_plugin: tuple[Path, dict[str, str]], metadata: str,
) -> None:
    location, env = installed_plugin
    site = location / "site-packages"
    (site / "invalidplug.py").write_text(metadata + "\n")
    _install_distribution(site, "example-invalid", "1.0", {"invalidplug": "invalidplug"})
    result = _run_cli(location, env, "testplug", "ping")
    assert result.returncode == 0, result.stderr
    assert "test plugin pong" in result.stdout
    assert result.stderr.count("Warning: CLI plugin invalidplug:") == 1
    if metadata.startswith("kind ="):
        assert "kind must be 'harness' or 'framework'" in result.stderr


@pytest.mark.parametrize("metadata", ["", "kind = 'framework'\n"])
def test_framework_without_install_hint_stays_out_of_harnesses(installed_plugin, metadata):
    location, env = installed_plugin
    site = location / "site-packages"
    (site / "libraryplug.py").write_text(metadata)
    _install_distribution(site, "example-library", "1.0", {"example-library": "libraryplug"})
    result = _run_cli(location, env, "integrations", "--json")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["framework_integrations"] == {"example-library": "See https://docs.kyvvu.com/"}
    assert all(host["name"] != "example-library" for host in report["harness_integrations"])
    assert "example-library" not in result.stderr


def test_harness_without_metadata_gets_docs_hint(installed_plugin):
    location, env = installed_plugin
    result = _run_cli(location, env, "integrations", "--json")
    assert result.returncode == 0, result.stderr
    host = next(item for item in json.loads(result.stdout)["harness_integrations"] if item["name"] == "testplug")
    assert host["install"] == "See https://docs.kyvvu.com/"
    result = _run_cli(location, env, "integrations")
    assert result.returncode == 0, result.stderr
    assert "install: See https://docs.kyvvu.com/" in result.stdout


def test_integrations_says_which_environment_it_lists(installed_plugin):
    """A newcomer installs integrations elsewhere; the listing names the environment it searched."""
    location, env = installed_plugin
    result = _run_cli(location, env, "integrations")
    assert result.returncode == 0, result.stderr
    assert "Listed from this CLI's Python environment" in result.stdout
    assert "uv tool install kyvvu-cli --with" in result.stdout
