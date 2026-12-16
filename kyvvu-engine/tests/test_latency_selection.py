"""Timing-sensitive tests stay out of required engine runs."""

from __future__ import annotations

import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
ENGINE = ROOT / "kyvvu-engine"
LATENCY_FILE = "tests/test_latency.py"


def _collect(command: str, *, all_cases: bool = False) -> set[str]:
    """Collect the latency module with a runner's real pytest options/config."""
    words = shlex.split(command)
    pytest_at = words.index("pytest")
    args = words[pytest_at + 1:]
    args = [arg for arg in args if arg not in ("-v", "-q", "--verbose", "--quiet")]
    args = [LATENCY_FILE if arg == "tests/" else arg for arg in args]
    if LATENCY_FILE not in args:
        args.insert(0, LATENCY_FILE)
    if all_cases:
        args.extend(["-o", "addopts=", "-m", "latency or not latency"])
    result = subprocess.run(  # noqa: S603 - test invokes a fixed local command with no shell
        [sys.executable, "-m", "pytest", *args, "--collect-only", "-q", "--strict-markers"],
        cwd=ENGINE, capture_output=True, text=True, check=False,
    )
    assert result.returncode in (0, 5), result.stdout + result.stderr
    return {
        line for line in result.stdout.splitlines()
        if line.startswith(f"{LATENCY_FILE}::")
    }


def _pytest_lines(script: str) -> list[str]:
    return [line.strip() for line in script.splitlines() if re.search(r"\bpytest\s", line)]


def _make_commands(target: str) -> list[str]:
    result = subprocess.run(  # noqa: S603 - test invokes a fixed local command with no shell
        ["make", "-n", target], cwd=ROOT, capture_output=True, text=True, check=False,  # noqa: S607 - test invokes the fixed uv executable
    )
    if result.returncode != 0:
        return []
    return _pytest_lines(result.stdout)


def _engine_ci_commands() -> list[str]:
    jobs = yaml.safe_load((ROOT / ".github/workflows/checks.yml").read_text())["jobs"]
    commands = []
    pending = ["engine", "python-matrix"]
    visited = set()
    while pending:
        job_name = pending.pop()
        if job_name in visited:
            continue
        visited.add(job_name)
        job = jobs[job_name]
        dependencies = job.get("needs", [])
        pending.extend([dependencies] if isinstance(dependencies, str) else dependencies)
        default_dir = job.get("defaults", {}).get("run", {}).get("working-directory")
        for step in job.get("steps", []):
            if step.get("working-directory", default_dir) == "kyvvu-engine":
                commands.extend(_pytest_lines(str(step.get("run", ""))))
    return commands


def test_every_latency_case_has_the_latency_marker():
    all_cases = _collect(f"pytest {LATENCY_FILE}", all_cases=True)
    selected = _collect(f"pytest {LATENCY_FILE} -o addopts= -m latency")
    assert all_cases
    assert selected == all_cases


@pytest.mark.monorepo
def test_make_test_does_not_collect_latency_cases():
    commands = [line for line in _make_commands("test") if "--directory kyvvu-engine" in line]
    assert commands
    assert all(not _collect(command) for command in commands)


@pytest.mark.monorepo
def test_required_engine_jobs_do_not_collect_latency_cases():
    commands = _engine_ci_commands()
    assert commands
    assert all(not _collect(command) for command in commands)


@pytest.mark.monorepo
def test_separate_runner_collects_all_latency_cases():
    all_cases = _collect(f"pytest {LATENCY_FILE}", all_cases=True)
    assert all_cases
    make_commands = [line for line in _make_commands("test-latency") if "kyvvu-engine" in line]
    if any(_collect(command) == all_cases for command in make_commands):
        return

    jobs = yaml.safe_load((ROOT / ".github/workflows/checks.yml").read_text())["jobs"]
    required_jobs = {"engine", "sdk", "api", "claude", "python-matrix"}
    for job_name, job in jobs.items():
        if job_name in required_jobs:
            continue
        default_dir = job.get("defaults", {}).get("run", {}).get("working-directory")
        for step in job.get("steps", []):
            step_dir = step.get("working-directory", default_dir)
            for command in _pytest_lines(str(step.get("run", ""))):
                in_engine = step_dir == "kyvvu-engine" or "--directory kyvvu-engine" in command
                if in_engine and _collect(command) == all_cases:
                    return
    raise AssertionError("No separate make target or non-required CI job collects every latency test")
