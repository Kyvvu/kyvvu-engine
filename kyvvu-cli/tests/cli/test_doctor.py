"""Tests for ``kyvvu doctor``.

The two properties that carry the command are checked directly rather than
through the report text:

* it never stops at the first failure — the check *after* the broken one is
  the one that usually explains it;
* the policy check reads policy load reporting's :class:`PolicyLoadState` and distinguishes all
  five states, because collapsing any two of them back into "0 policies" is
  precisely the defect the state was introduced to remove.
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from typer.testing import CliRunner

from kyvvu_cli import doctor as doctor_module
from kyvvu_cli.doctor import MINIMUM_PYTHON, Check, Status, run_checks
from kyvvu_cli.main import app

runner = CliRunner()


def test_doctor_broken_serve_stack_fails(monkeypatch, tmp_path):
    from fastapi import FastAPI

    broken = FastAPI()

    @broken.get("/health")
    async def health():
        raise TypeError("get_logger() received incompatible arguments")

    monkeypatch.setattr("kyvvu_engine.serve.app.create_app", lambda **kwargs: broken)
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["doctor", "--json"])
    assert result.exit_code == 1, result.output
    report = json.loads(result.stdout)
    check = next(check for check in report["checks"] if check["name"] == "Serve stack")
    assert check["status"] == "fail"
    assert "TypeError: get_logger() received incompatible arguments" in check["detail"]
    assert "kyvvu-engine[serve]" in check["remedy"]


def test_doctor_serve_stack_passes_without_network(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("KV_API_URL", "https://unreachable.example")
    monkeypatch.setenv("KV_API_KEY", "example-test-key")
    monkeypatch.setenv("KV_POLICY_FILE", str(tmp_path / "missing.yaml"))
    with patch("socket.socket.connect", side_effect=AssertionError("unexpected network")):
        check = doctor_module.check_serve()
    assert check.status is Status.ok
    assert "/health" in check.detail


def test_doctor_without_serve_extra_is_info(monkeypatch):
    monkeypatch.setitem(sys.modules, "fastapi", None)
    check = doctor_module.check_serve()
    assert check.status is Status.info
    assert "not installed" in check.detail


@pytest.mark.parametrize("as_json", [False, True])
def test_doctor_accountless_needs_no_network(monkeypatch, tmp_path, as_json):
    """The default local path is healthy without a platform or network."""
    monkeypatch.setattr("kyvvu_cli.cli_plugins.doctor_checks", lambda: [])
    for name in list(os.environ):
        if name.startswith("KV_"):
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)
    with patch("httpx.Client.request", side_effect=AssertionError("unexpected network request")) as request:
        result = runner.invoke(app, ["doctor", *(["--json"] if as_json else [])])
    assert result.exit_code == 0, result.output
    request.assert_not_called()
    if as_json:
        report = json.loads(result.stdout)
        assert report["failed"] == report["warned"] == 0
        for check in report["checks"]:
            if check["name"] in {"API", "Credential", "Policies", "Trace sink"}:
                assert check["status"] == "info"
    else:
        output = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
        assert "✗" not in output
        for name in ("API", "Credential", "Policies", "Trace sink"):
            assert re.search(rf"^• {name}\s", output, re.MULTILINE)


@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize("library_only", [False, True])
def test_doctor_without_hosts_explains_diagnostics_scope(monkeypatch, tmp_path, as_json, library_only):
    from kyvvu_cli.cli_plugins import CliPlugin

    plugins = (CliPlugin("example-library", None, None, None, kind="framework"),) if library_only else ()
    monkeypatch.setattr("kyvvu_cli.cli_plugins.cli_plugins", lambda: plugins)
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["doctor", *(["--json"] if as_json else [])])
    assert result.exit_code == 0, result.output
    if as_json:
        report = json.loads(result.stdout)
        check = next(check for check in report["checks"] if check["name"] == "Harness integrations")
        assert check["status"] == "info"
        output = check["detail"] + check["remedy"]
    else:
        output = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    assert "No harness integrations installed" in output
    assert "a harness integration provides its own diagnostics and repair" in output
    assert "https://docs.kyvvu.com/integrations/writing-an-integration/" in output


@pytest.mark.parametrize("configuration", ["key", "url", "session", "flag"])
def test_doctor_configured_platform_unreachable_fails(monkeypatch, tmp_path, configuration):
    """Each way of configuring the platform makes an outage a failure."""
    import httpx

    from kyvvu_cli.config import save_cli_auth

    monkeypatch.chdir(tmp_path)
    args = ["doctor"]
    if configuration == "key":
        monkeypatch.setenv("KV_API_KEY", "example-test-key")
    elif configuration == "url":
        monkeypatch.setenv("KV_API_URL", "https://platform.example")
    elif configuration == "session":
        save_cli_auth("example-test-session", "https://platform.example")
    else:
        args += ["--api-url", "https://platform.example"]
    with patch("httpx.Client.request", side_effect=httpx.ConnectError("offline")):
        result = runner.invoke(app, args)
    assert result.exit_code == 1, result.output
    output = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    assert re.search(r"^✗ API\s.*unreachable", output, re.MULTILINE)


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path, monkeypatch):
    """Keep every test off the developer's own ~/.kyvvu."""
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_DIR", tmp_path / ".kyvvu")
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_FILE", tmp_path / ".kyvvu" / "config.toml")
    monkeypatch.setattr("kyvvu_cli.trial_marker._MARKER_DIR", tmp_path / ".kyvvu")
    monkeypatch.setattr(
        "kyvvu_cli.trial_marker._MARKER_FILE", tmp_path / ".kyvvu" / "try-marker.json"
    )


@pytest.fixture(autouse=True)
def _no_platform_env(monkeypatch):
    """Start every test from an unconfigured shell."""
    for name in (
        "KV_API_URL", "KV_API_KEY", "KV_AGENT_KEY", "KV_POLICY_FILE",
        "KV_POLICY_CACHE_PATH", "KV_LOG_LOCATION",
    ):
        monkeypatch.delenv(name, raising=False)


# ---------------------------------------------------------------------------
# The check list the original diagnostic design specified
# ---------------------------------------------------------------------------


def test_minimum_python_matches_the_packaging_metadata():
    """MINIMUM_PYTHON cannot drift from requires-python unnoticed."""
    import tomllib

    pyproject = Path(__file__).resolve().parents[2] / "pyproject.toml"
    declared = tomllib.loads(pyproject.read_text())["project"]["requires-python"]
    expected = ">=" + ".".join(str(part) for part in MINIMUM_PYTHON)
    assert declared.replace(" ", "") == expected


def test_python_check_fails_below_the_minimum():
    """A too-old interpreter is a fail, not a warning."""
    too_old = (MINIMUM_PYTHON[0], MINIMUM_PYTHON[1] - 1, 0)
    with patch.object(sys, "version_info", too_old):
        check = doctor_module.check_python()
    assert check.status is Status.fail
    assert "needs >=" in check.detail


def test_versions_check_reads_the_declared_range_from_metadata():
    """The engine range comes from the installed metadata, not a restated constant."""
    requirement = doctor_module._declared_engine_requirement()
    assert requirement is not None, (
        "kyvvu's metadata declares a kyvvu-engine range; failing to parse it "
        "silently downgrades the compatibility check to 'not verified'"
    )
    assert "kyvvu-engine" not in requirement
    assert ">=" in requirement


@pytest.mark.parametrize("decorator_version", [None, "2.0.4"])
@pytest.mark.parametrize("as_json", [False, True])
def test_doctor_versions_names_installed_distributions(monkeypatch, tmp_path, decorator_version, as_json):
    """The CLI and optional decorator have independent installed versions."""
    from importlib import metadata

    installed = {"kyvvu-cli": "2.0.3", "kyvvu-engine": "2.0.2"}
    if decorator_version is not None:
        installed["kyvvu"] = decorator_version

    def version(name):
        if name not in installed:
            raise metadata.PackageNotFoundError(name)
        return installed[name]

    monkeypatch.setattr(metadata, "version", version)
    monkeypatch.setattr(metadata, "requires", lambda name: ["kyvvu-engine>=2.0,<3"])
    monkeypatch.setattr("kyvvu_cli.cli_plugins.doctor_checks", lambda: [])
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["doctor", *(["--json"] if as_json else [])])
    assert result.exit_code == 0, result.output
    if as_json:
        report = json.loads(result.stdout)
        check = next(check for check in report["checks"] if check["name"] == "Versions")
        assert check["status"] == "ok"
        assert check["kyvvu-cli"] == installed["kyvvu-cli"]
        assert check["kyvvu_engine"] == installed["kyvvu-engine"]
        if decorator_version is None:
            assert "kyvvu" not in check
        else:
            assert check["kyvvu"] == decorator_version
        detail = check["detail"]
    else:
        detail = next(line for line in result.stdout.splitlines() if "Versions" in line)
        assert detail.startswith("✓ Versions")
    assert "kyvvu-cli 2.0.3" in detail
    assert "kyvvu-engine 2.0.2" in detail
    assert ("kyvvu is not installed" if decorator_version is None else "kyvvu 2.0.4") in detail


def test_versions_check_fails_when_the_engine_is_out_of_range():
    """An engine outside the declared range is a fail with the range named."""
    with patch.object(doctor_module, "_installed_version", return_value="0.1.0"):
        check = doctor_module.check_versions()
    assert check.status is Status.fail
    assert "0.1.0" in check.detail


def test_versions_check_fails_when_the_engine_is_absent():
    """A missing engine is reported, not swallowed."""
    with patch.object(doctor_module, "_installed_version", return_value=None):
        check = doctor_module.check_versions()
    assert check.status is Status.fail
    assert "not installed" in check.detail


@pytest.mark.parametrize(
    ("version", "requirement", "expected"),
    [
        ("0.13.0", "<1.0.0,>=0.13.0", True),
        ("0.13.0", ">=0.13.0,<1.0.0", True),
        ("0.99.7", "<1.0.0,>=0.13.0", True),
        ("0.12.9", "<1.0.0,>=0.13.0", False),
        ("1.0.0", "<1.0.0,>=0.13.0", False),
        ("1.0", "<1.0.0,>=0.13.0", False),
        ("0.13", ">=0.13.0", True),
        ("0.13.0.1", ">0.13.0", True),
        ("0.13.0", ">0.13", False),
        ("1.0.0", "<=1.0", True),
        ("0.10.0", ">=0.9.0", True),
        ("0.13.0", ">= 0.13.0, < 1.0.0", True),
        # Outside the subset: decided by nobody, so None, never a guess.
        ("0.13.0rc1", "<1.0.0,>=0.13.0", None),
        ("0.13.0.dev4", "<1.0.0,>=0.13.0", None),
        ("0.13.0+local", "<1.0.0,>=0.13.0", None),
        ("0.13.0", "==0.13.0", None),
        ("0.13.0", "~=0.13", None),
        ("0.13.0", "<1.0.*", None),
        ("0.13.0", ">=0.13.0rc1", None),
        ("0.13.0", "", None),
        ("0.13.0", ">=0.13.0,", None),
    ],
)
def test_simple_range_comparison(version, requirement, expected):
    """The built-in comparison is exact for the declared subset and abstains otherwise."""
    assert doctor_module._satisfies_simple_range(version, requirement) is expected


def test_simple_range_comparison_agrees_with_packaging():
    """Where both answer, the built-in comparison and packaging agree."""
    specifiers = pytest.importorskip("packaging.specifiers")
    versions = pytest.importorskip("packaging.version")
    requirements = ["<1.0.0,>=0.13.0", ">0.13", "<=1.0", ">=0.9.0,<0.10"]
    candidates = ["0.9", "0.9.0", "0.9.9", "0.10", "0.13", "0.13.0", "0.13.0.1",
                  "0.14.2", "1", "1.0", "1.0.0", "1.0.1", "2.0.0"]
    for requirement in requirements:
        for candidate in candidates:
            mine = doctor_module._satisfies_simple_range(candidate, requirement)
            theirs = versions.Version(candidate) in specifiers.SpecifierSet(requirement)
            assert mine is theirs, (candidate, requirement)


def test_versions_check_verifies_without_packaging(monkeypatch):
    """A clean install has no ``packaging``; the declared range is still verified."""
    monkeypatch.setitem(sys.modules, "packaging", None)
    monkeypatch.setitem(sys.modules, "packaging.specifiers", None)
    monkeypatch.setitem(sys.modules, "packaging.version", None)
    monkeypatch.setattr(doctor_module, "_installed_version", lambda name: "0.13.0")
    monkeypatch.setattr(
        doctor_module, "_declared_engine_requirement", lambda: "<1.0.0,>=0.13.0"
    )
    check = doctor_module.check_versions()
    assert check.status is Status.ok
    assert "satisfies <1.0.0,>=0.13.0" in check.detail
    assert check.data["compatible"] is True


def test_versions_check_says_not_verified_outside_the_subset_without_packaging(monkeypatch):
    """A range the built-in cannot decide degrades to info, not to a guess."""
    monkeypatch.setitem(sys.modules, "packaging", None)
    monkeypatch.setitem(sys.modules, "packaging.specifiers", None)
    monkeypatch.setitem(sys.modules, "packaging.version", None)
    monkeypatch.setattr(doctor_module, "_installed_version", lambda name: "0.13.0rc1")
    monkeypatch.setattr(
        doctor_module, "_declared_engine_requirement", lambda: "<1.0.0,>=0.13.0"
    )
    check = doctor_module.check_versions()
    assert check.status is Status.info
    assert "not verified" in check.detail


def test_installed_engine_satisfies_the_declared_range_without_packaging(monkeypatch):
    """The real installed pair is decided by the built-in comparison, not packaging."""
    requirement = doctor_module._declared_engine_requirement()
    engine = doctor_module._installed_version("kyvvu-engine")
    assert requirement is not None and engine is not None
    assert doctor_module._satisfies_simple_range(engine, requirement) is True


def test_dotenv_check_lists_the_kv_keys_the_file_defines(tmp_path):
    """The .env check reports what it configures, not merely that it exists."""
    (tmp_path / ".env").write_text(
        "# comment\nKV_API_URL=http://x\nKV_AGENT_KEY=a\nOTHER=1\n"
    )
    check = doctor_module.check_dotenv(tmp_path)
    assert check.status is Status.ok
    assert check.data["keys"] == ["KV_AGENT_KEY", "KV_API_URL"]


def test_dotenv_check_is_info_when_absent(tmp_path):
    """No .env is normal and must not colour the exit code."""
    check = doctor_module.check_dotenv(tmp_path)
    assert check.status is Status.info


def test_registration_cache_check_reports_a_cached_agent(tmp_path, monkeypatch):
    """A stale cache is invisible without this check; it reports the entry."""
    cache = tmp_path / ".kyvvu" / "registrations"
    cache.mkdir(parents=True)
    (cache / "my-agent.json").write_text(
        json.dumps({"agent_id": "agent_abc", "registered_at": "2026-01-01T00:00:00Z"})
    )
    monkeypatch.setenv("HOME", str(tmp_path))

    check = doctor_module.check_registration_cache(None)
    assert check.status is Status.ok
    assert check.data["cached_agents"] == ["my-agent"]


# ---------------------------------------------------------------------------
# The line the original diagnostic design could not have had
# ---------------------------------------------------------------------------


def _policy_check(**env):
    """Run the policy check with *env* applied to the process environment."""
    import os

    original = {k: os.environ.get(k) for k in env}
    os.environ.update({k: v for k, v in env.items() if v is not None})
    try:
        return doctor_module.check_policies(env.get("KV_AGENT_KEY"))
    finally:
        for key, value in original.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def test_policy_check_is_info_when_no_source_is_configured():
    """No source at all is normal for account-less local use."""
    check = doctor_module.check_policies(None)
    assert check.status is Status.info
    assert "enforce nothing" in check.detail
    assert "KV_AGENT_KEY" in check.remedy


def test_policy_check_names_the_environment_as_what_it_checked():
    """Doctor sees the environment, not the agent's code, and says so.

    An agent that passes ``policies=`` in code has a policy source doctor
    cannot see, so "no policy source configured" would overstate what was
    checked. The line names its scope and offers local configuration guidance.
    """
    check = doctor_module.check_policies(None)
    assert "in the environment (KV_API_KEY / KV_POLICY_FILE)" in check.detail
    assert "policies= in code is not affected" in check.detail
    assert check.status is Status.info
    assert "KV_POLICY_FILE at a manifest" in check.remedy


def _manifest(path, *, enforcement_point, count=1):
    """Write a loadable manifest with *count* policies at one enforcement point."""
    field = "purpose" if enforcement_point == "agent_registration" else "input.purpose"
    policies = "".join(
        f"  - name: Policy {index}\n"
        "    description: d\n"
        "    rule_type: field_not_empty\n"
        f"    params: {{field: {field}}}\n"
        "    severity: high\n"
        f"    enforcement_point: {enforcement_point}\n"
        for index in range(count)
    )
    path.write_text(
        f"name: Manifest\ndescription: d\nversion: '1.0.0'\npolicies:\n{policies}"
    )
    return path


def test_policy_check_reports_enforcing_with_the_count(tmp_path):
    """A loadable manifest reports enforcing and the real number."""
    manifest = _manifest(
        tmp_path / "good.yaml", enforcement_point="step_execution", count=2
    )
    check = _policy_check(KV_POLICY_FILE=str(manifest))
    assert check.status is Status.ok
    assert check.data["load_state"] == "enforcing"
    assert check.data["policy_count"] == 2
    assert check.data["step_policy_count"] == 2
    # The number a reader sees has to be the number the engine reported.
    assert check.detail.startswith("2 policy(ies) in effect")


def test_a_registration_only_set_warns_instead_of_reporting_enforcing(tmp_path):
    """diagnostic review SHOULD-FIX 6 — registration policies govern nothing at runtime.

    "1 policy(ies) in effect (enforcing)" about an agent whose every step is
    allowed is a fail-open blind spot with a tick on it. The count is real; the
    grade must not be.
    """
    manifest = _manifest(
        tmp_path / "reg.yaml", enforcement_point="agent_registration", count=1
    )
    check = _policy_check(KV_POLICY_FILE=str(manifest))

    assert check.data["load_state"] == "enforcing"
    assert check.data["policy_count"] == 1
    assert check.data["step_policy_count"] == 0
    assert check.status is Status.warn
    assert "none at step_execution" in check.detail
    assert check.data["policies_by_enforcement_point"] == {"agent_registration": 1}


def test_a_mixed_set_reports_both_numbers(tmp_path):
    """The split is reported, not just the total."""
    path = tmp_path / "mixed.yaml"
    path.write_text(
        "name: Mixed\ndescription: d\nversion: '1.0.0'\npolicies:\n"
        "  - name: Reg\n    description: d\n    rule_type: field_not_empty\n"
        "    params: {field: purpose}\n    severity: high\n"
        "    enforcement_point: agent_registration\n"
        "  - name: Step\n    description: d\n    rule_type: field_not_empty\n"
        "    params: {field: input.purpose}\n    severity: high\n"
        "    enforcement_point: step_execution\n"
    )
    check = _policy_check(KV_POLICY_FILE=str(path))
    assert check.status is Status.ok
    assert check.data["policy_count"] == 2
    assert check.data["step_policy_count"] == 1
    assert "1 at step_execution" in check.detail


def test_policy_check_distinguishes_a_refused_set_from_none_configured(tmp_path):
    """An empty set is a warning; one that cannot be loaded is a failure.

    Both leave nothing enforcing. A check that reported the count would give
    the same answer twice; this one must not.
    """
    empty = tmp_path / "empty.yaml"
    empty.write_text("name: Empty\ndescription: d\nversion: '1.0.0'\npolicies: []\n")
    bogus = tmp_path / "bogus.yaml"
    bogus.write_text(
        "name: Bogus\ndescription: d\nversion: '1.0.0'\npolicies:\n"
        "  - name: Never loads\n"
        "    description: d\n"
        "    rule_type: no_such_rule_function\n"
        "    params: {}\n"
        "    severity: high\n"
        "    enforcement_point: step_execution\n"
    )

    empty_check = _policy_check(KV_POLICY_FILE=str(empty))
    bogus_check = _policy_check(KV_POLICY_FILE=str(bogus))

    assert empty_check.data["policy_count"] == bogus_check.data["policy_count"] == 0
    assert empty_check.data["load_state"] == "none_configured"
    assert bogus_check.data["load_state"] is None
    # And they are graded differently: a set that cannot be loaded is broken,
    # an empty one is merely empty.
    assert empty_check.status is Status.warn
    assert bogus_check.status is Status.fail


def _api_none_configured_check(monkeypatch, agent_key="some-agent"):
    """Drive ``check_policies`` down the API source's ``none_configured`` branch.

    Reaching it needs a complete API configuration *and* a platform that
    answers with an empty policy set, so the runner is stubbed rather than the
    branch being approached by accident — which is how the first version of
    this test asserted its remedy against the no-source branch instead and
    passed without ever seeing the string it cared about.
    """
    from kyvvu_engine import PolicyLoadState, PolicyStatus

    monkeypatch.setenv("KV_API_URL", "https://platform.example")
    monkeypatch.setenv("KV_API_KEY", "KvKey-" + "a" * 34)

    class _Runner:
        def __init__(self, *a, **k):
            pass

        def ensure_policies(self):
            return PolicyStatus(
                loaded=False,
                policy_count=0,
                policies_offered=0,
                source="api",
                load_state=PolicyLoadState.none_configured,
            )

        def counts_by_enforcement_point(self):
            return {}

        def stop(self):
            pass

    import kyvvu_engine

    monkeypatch.setattr(kyvvu_engine, "KyvvuRunner", _Runner)
    return doctor_module.check_policies(agent_key)


def test_the_no_policies_remedy_says_re_registering_will_not_help(
    monkeypatch, tmp_path
):
    """diagnostic review MUST-FIX 4 — re-registering is provably a no-op after an unassign.

    policy assignment's ``_already_applied()`` counts soft-deleted assignment rows on
    purpose, so the baseline never comes back. The old remedy told the user to
    do exactly that for the single likeliest path into this state.

    Asserted as what the text *must say*, not as the absence of a substring:
    the corrected wording still contains "re-registering", inside the sentence
    that says it will not work, so an absence assertion would pass on the
    original bug's wording reworded.
    """
    check = _api_none_configured_check(monkeypatch)

    assert check.data["load_state"] == "none_configured"
    # assignment recovery: names the way back (where to click, which call), not "assign a manifest".
    assert "POST /api/v1/assignments" in check.remedy
    assert "GET /api/v1/library" in check.remedy
    assert "Manifests" in check.remedy
    assert "Registration assigns no manifests" in check.remedy
    # And it never instructs the user to re-register as the remedy.
    assert "or re-register it" not in check.remedy
    assert "re-register the agent" not in check.remedy


def test_the_local_source_remedy_points_at_the_manifest_file(tmp_path):
    """The offline path gets the offline advice, with no registration talk."""
    empty = tmp_path / "empty.yaml"
    empty.write_text("name: Empty\ndescription: d\nversion: '1.0.0'\npolicies: []\n")
    local = _policy_check(KV_POLICY_FILE=str(empty))
    assert "KV_POLICY_FILE" in local.remedy
    assert "register" not in local.remedy.lower()


def test_doctor_identifies_itself_and_declares_a_zero_heartbeat(monkeypatch):
    """diagnostic review SHOULD-FIX 7 — a diagnostic must not bill metered usage.

    The API records a PolicyRetrieval row and meters free-tier time against the
    fetch's ``policy_ttl`` for every policy fetch. Support tells people to run
    ``doctor`` in a loop.
    """
    monkeypatch.setenv("KV_API_URL", "https://platform.example")
    monkeypatch.setenv("KV_API_KEY", "KvKey-" + "a" * 34)

    fetching = doctor_module._settings_for("my-agent", for_fetch=True)
    assert fetching.instance_id == doctor_module.DOCTOR_INSTANCE_ID
    assert fetching.policy_ttl_seconds == 0

    # The default must stay the environment's, so nothing acquires the
    # override by accident.
    plain = doctor_module._settings_for("my-agent")
    assert plain.instance_id != doctor_module.DOCTOR_INSTANCE_ID
    assert plain.policy_ttl_seconds != 0

    # And the one call site that fetches is the one that carries it. Asserted
    # structurally, and deliberately: carrying the override into a read-only
    # check has no observable effect (neither field is read there), so a
    # behavioral assertion would be asserting nothing.
    import inspect

    assert "for_fetch=True" in inspect.getsource(doctor_module.check_policies)
    assert "for_fetch" not in inspect.getsource(doctor_module.check_trace_sink)


def test_a_404_from_the_policy_route_is_diagnosed_not_called_a_network_failure(
    monkeypatch,
):
    """diagnostic review SHOULD-FIX 5 — a rotated key reads as an unplugged cable otherwise.

    ``fetch_policies`` catches every ``httpx.HTTPError`` as a network failure,
    so "no agent is registered under that key with this API key" arrives as the
    same ``unavailable`` state — and the agent then allows every step.
    """
    class _Response:
        status_code = 404
        headers: dict = {}

        def json(self):
            return {"detail": "Agent not found for agent_key='rotated-agent'"}

    class _Client:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, *a, **k):
            return _Response()

    monkeypatch.setattr(doctor_module.httpx, "Client", _Client)
    settings = type("S", (), {
        "api_url": "https://platform.example",
        "api_key": "KvKey-x",
        "agent_key": "rotated-agent",
    })()

    reason = doctor_module._api_fetch_failure_reason(settings)
    assert "404" in reason
    assert "rotated-agent" in reason


def test_a_non_json_auth_response_does_not_crash_the_command(monkeypatch, tmp_path):
    """diagnostic review minor — a captive portal is exactly when someone runs doctor.

    An intercepting proxy answers 200 with HTML. Parsing it unguarded turned
    the whole command into a JSONDecodeError traceback with zero stdout,
    including under ``--json``.
    """
    class _Response:
        status_code = 200
        content = b"<html>Sign in to the hotel wifi</html>"
        headers = {"content-type": "text/html"}

        def json(self):
            raise ValueError("Expecting value: line 1 column 1 (char 0)")

    class _Client:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, *a, **k):
            return _Response()

    monkeypatch.setattr(doctor_module.httpx, "Client", _Client)
    monkeypatch.setenv("KV_API_KEY", "KvKey-" + "a" * 34)

    check = doctor_module.check_credential("https://platform.example")
    assert check.status is Status.warn
    assert "instead of JSON" in check.detail

    # And the command still produces its whole report.
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["doctor", "--api-url", "https://platform.example", "--json"])
    payload = json.loads(result.output)
    assert any(c["name"] == "Credential" for c in payload["checks"])


def test_credential_check_ignores_an_api_key_left_in_the_config_file(tmp_path):
    """Nothing writes ``[default].api_key`` any more, so doctor does not read it."""
    config_dir = tmp_path / ".kyvvu"
    config_dir.mkdir()
    (config_dir / "config.toml").write_text(
        '[default]\napi_key = "KvKey-from-config"\n', encoding="utf-8",
    )

    check = doctor_module.check_credential("http://127.0.0.1:1")

    assert check.status is Status.info
    assert "not configured — no CLI session or API key" in check.detail


def test_agent_key_credential_check_uses_non_personal_endpoint(monkeypatch):
    """Doctor validates an agent key without requesting or displaying a profile."""
    calls = []

    class _Response:
        status_code = 200
        content = b'{"rules": []}'

        def json(self):
            return {"rules": []}

    class _Client:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, path, **kwargs):
            calls.append((path, kwargs["headers"]["Authorization"]))
            return _Response()

    monkeypatch.setattr(doctor_module.httpx, "Client", _Client)
    monkeypatch.setenv("KV_API_KEY", "KvKey-agent")

    check = doctor_module.check_credential("https://platform.example")
    assert calls == [("/api/v1/policies/rules", "Bearer KvKey-agent")]
    assert check.status is Status.ok
    assert check.data == {"kind": "API key", "valid": True}
    assert check.detail == "API key valid"


def test_a_refused_set_names_every_policy_and_its_reason(tmp_path):
    """The diagnosis is the reason, not the count."""
    bogus = tmp_path / "bogus.yaml"
    bogus.write_text(
        "name: Bogus\ndescription: d\nversion: '1.0.0'\npolicies:\n"
        "  - name: Never loads\n"
        "    description: d\n"
        "    rule_type: no_such_rule_function\n"
        "    params: {}\n"
        "    severity: high\n"
        "    enforcement_point: step_execution\n"
        "  - name: Also broken\n"
        "    description: d\n"
        "    rule_type: field_not_empty\n"
        "    params: [1, 2]\n"
        "    severity: high\n"
        "    enforcement_point: step_execution\n"
    )
    check = _policy_check(KV_POLICY_FILE=str(bogus))
    assert check.status is Status.fail
    assert len(check.data["errors"]) == 2
    assert "no_such_rule_function" in check.data["errors"][0]
    assert any("Never loads" in line for line in check.extra)
    assert any("Also broken" in line for line in check.extra)


# ---------------------------------------------------------------------------
# The trace sink, and what doctor can say that whoami cannot
# ---------------------------------------------------------------------------


def test_trace_sink_is_info_on_local_stdout():
    """Local stdout is informational, with platform configuration guidance."""
    check = doctor_module.check_trace_sink(None)
    assert check.status is Status.info
    assert "stdout" in check.detail
    assert "KV_LOG_LOCATION" in check.remedy


def test_trace_sink_qualifier_names_the_environment_as_what_it_checked():
    """The 'auto' qualifier is about the environment, not the agent's code."""
    check = doctor_module.check_trace_sink(None)
    assert "(auto, because no policy source is set in the environment)" in check.detail
    assert check.status is Status.info


def test_trace_sink_hint_names_what_is_missing_when_unconfigured():
    """With nothing configured the hint asks for both the key and an agent key."""
    check = doctor_module.check_trace_sink(None)
    assert "KV_API_KEY" in check.remedy
    assert "agent key" in check.remedy


def test_trace_sink_hint_is_true_under_a_local_policy_file(tmp_path, monkeypatch):
    """KV_POLICY_FILE + KV_API_KEY: the hint must not claim 'auto' reaches the platform.

    The local file is the policy source, and ``auto`` follows it. The old hint
    said that with KV_API_KEY and an agent key set ``auto`` resolves to the
    platform, while KV_API_KEY *was* set; the only thing missing is the agent
    key, and the hint must say that.
    """
    manifest = tmp_path / "policies.yaml"
    manifest.write_text("policies: []\n")
    monkeypatch.setenv("KV_POLICY_FILE", str(manifest))
    monkeypatch.setenv("KV_API_KEY", "KvKey-" + "a" * 34)

    check = doctor_module.check_trace_sink(None)

    assert check.status is Status.warn
    assert check.data["resolved"] == "stdout"
    assert "local policy file (KV_POLICY_FILE)" in check.remedy
    assert "KV_LOG_LOCATION" in check.remedy
    assert "agent key" in check.remedy
    assert "KV_API_KEY" not in check.remedy


def test_trace_sink_hint_with_an_explicit_stdout_names_only_the_setting(monkeypatch):
    """An explicit KV_LOG_LOCATION=stdout is a choice; 'auto' is not involved."""
    monkeypatch.setenv("KV_LOG_LOCATION", "stdout")
    check = doctor_module.check_trace_sink(None)
    assert check.status is Status.info
    assert "auto" not in check.remedy
    assert "KV_LOG_LOCATION" in check.remedy


def test_doctor_resolves_the_sink_from_an_agent_key_whoami_would_not_have(monkeypatch):
    """The thing doctor can do that whoami deliberately refuses to.

    ``whoami`` reads only the shell, so with no ``KV_AGENT_KEY`` it qualifies
    its answer. ``doctor`` takes ``--agent-key``, which completes the API
    source and makes ``auto`` resolve to the platform for real.
    """
    monkeypatch.setenv("KV_API_URL", "https://platform.example")
    monkeypatch.setenv("KV_API_KEY", "KvKey-" + "a" * 34)

    without = doctor_module.check_trace_sink(None)
    with_key = doctor_module.check_trace_sink("my-agent")

    assert without.data["resolved"] == "stdout"
    assert with_key.data["resolved"] == "https://platform.example"
    assert with_key.status is Status.ok


# ---------------------------------------------------------------------------
# Opt-in telemetry
# ---------------------------------------------------------------------------


def test_local_trial_check_is_absent_when_no_marker_exists():
    """Declining costs nothing: an absent marker never affects the exit code."""
    check = doctor_module.check_local_trial()
    assert check is None


def test_local_trial_check_reports_install_to_first_block(monkeypatch):
    """the first-block metric's headline number, computed entirely locally."""
    from kyvvu_cli import trial_marker

    installed = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    # Deliberately later than the install: measuring from the first *run*
    # instead would give 72s, and the number asked for is from `pip install`.
    first_run = installed + timedelta(minutes=3)
    monkeypatch.setattr(doctor_module, "_install_time", lambda: installed)
    monkeypatch.setattr(
        trial_marker,
        "read_marker",
        lambda: {
            "schema": 1,
            "run_count": 2,
            "first_run_at": first_run.isoformat(),
            "first_block_at": (installed + timedelta(minutes=4, seconds=12)).isoformat(),
        },
    )

    check = doctor_module.check_local_trial()
    assert check.data["install_to_first_block_seconds"] == 252.0
    assert "4m12s" in check.detail


# ---------------------------------------------------------------------------
# Command behavior
# ---------------------------------------------------------------------------


def test_doctor_runs_every_check_even_when_one_fails(monkeypatch):
    """It must not stop at the first failure.

    The check that explains a failure is usually the one after it, so a
    fail-fast doctor is a doctor that hides the diagnosis.
    """
    monkeypatch.setattr(
        doctor_module,
        "check_python",
        lambda: Check(name="Python", status=Status.fail, detail="broken"),
    )
    monkeypatch.setattr(
        "kyvvu_cli.cli_plugins.doctor_checks",
        lambda: [Check(name="Plugin", status=Status.ok, detail="ready")],
    )
    checks = run_checks(
        api_url="http://127.0.0.1:1", agent_key=None, project_dir=Path(".")
    )
    names = [c.name for c in checks]
    assert names[0] == "Python"
    assert checks[0].status is Status.fail
    assert "Policies" in names and "Local trial" not in names
    assert "Plugin" in names
    assert "Serve stack" in names
    assert len(names) == len(set(names)) == 11


def test_doctor_runs_with_no_credentials_at_all(monkeypatch, tmp_path):
    """"I am not logged in" is the commonest thing to diagnose.

    ``whoami`` exits 1 before printing anything in this state; ``doctor`` must
    produce its whole report.
    """
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["doctor", "--api-url", "http://127.0.0.1:1"])
    assert "Credential" in result.output
    assert "Policies" in result.output


def test_doctor_exits_non_zero_only_on_a_failure(monkeypatch, tmp_path):
    """Warnings do not fail the command; failures do."""
    monkeypatch.chdir(tmp_path)

    def _all_warn(**_kwargs):
        return [Check(name="X", status=Status.warn, detail="d")]

    monkeypatch.setattr(doctor_module, "run_checks", _all_warn)
    assert runner.invoke(app, ["doctor"]).exit_code == 0

    def _one_fail(**_kwargs):
        return [
            Check(name="X", status=Status.warn, detail="d"),
            Check(name="Y", status=Status.fail, detail="d"),
        ]

    monkeypatch.setattr(doctor_module, "run_checks", _one_fail)
    assert runner.invoke(app, ["doctor"]).exit_code == 1


def test_doctor_json_output_carries_every_check_and_its_data(monkeypatch, tmp_path):
    """--json is machine-readable and keeps each check's structured payload."""
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["doctor", "--api-url", "http://127.0.0.1:1", "--json"])
    payload = json.loads(result.output)
    assert [c["name"] for c in payload["checks"]][:2] == ["Python", "Versions"]
    assert payload["failed"] >= 1  # the unreachable API
    policies = next(c for c in payload["checks"] if c["name"] == "Policies")
    assert "load_state" in policies


def test_doctor_sits_beside_whoami_rather_than_replacing_it():
    """Both commands are registered; neither absorbed the other."""
    help_text = runner.invoke(app, ["--help"]).output
    assert "doctor" in help_text
    assert "whoami" in help_text


# ---------------------------------------------------------------------------
# --api-url reaches every check that talks to the platform
# ---------------------------------------------------------------------------


class _RecordingPlatform:
    """A local stub platform that answers every request 401 and records it."""

    def __init__(self) -> None:
        import http.server
        import threading

        self.paths: list[str] = []
        stub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or 0)
                if length:
                    self.rfile.read(length)
                stub.paths.append(self.path.split("?", 1)[0])
                body = b'{"detail": "Invalid API key"}'
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = _answer  # noqa: N815 - http.server API
            do_POST = _answer  # noqa: N815 - http.server API

            def log_message(self, *args: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"


@pytest.fixture
def recording_platform():
    stub = _RecordingPlatform()
    yield stub
    stub.server.shutdown()
    stub.server.server_close()


def test_api_url_flag_reaches_policies_and_trace_sink(
    monkeypatch, tmp_path, recording_platform
):
    """``doctor --api-url <x>`` with no KV_API_URL talks only to ``<x>``.

    The flag used to reach the API and Credential checks only, so the policy
    fetch sent the key to production and the trace sink reported production
    -- a dev key "rejected (401)" by a platform the reader never named.
    """
    import socket

    # Every client in the path (httpx in the CLI, urllib in the engine's
    # runner) resolves its host through getaddrinfo, so this sees them all.
    hosts: list[str] = []
    real_getaddrinfo = socket.getaddrinfo

    def _guarded(host, *args, **kwargs):
        hosts.append(host)
        if host != "127.0.0.1":
            # Never let a regression reach a real platform from a test.
            raise socket.gaierror(f"blocked by test: {host}")
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", _guarded)
    monkeypatch.setenv("KV_API_KEY", "KvKey-" + "a" * 34)
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(
        app,
        ["doctor", "--api-url", recording_platform.url, "--agent-key", "my-agent", "--json"],
    )
    payload, _ = json.JSONDecoder().raw_decode(result.stdout)
    by_name = {c["name"]: c for c in payload["checks"]}

    assert hosts, "doctor made no HTTP request at all"
    assert set(hosts) == {"127.0.0.1"}, hosts
    assert "/api/v1/policies" in recording_platform.paths
    assert by_name["Trace sink"]["resolved"] == recording_platform.url
    assert "platform.kyvvu.com" not in result.output


def test_without_api_url_policies_follow_the_environment(monkeypatch):
    """No flag: the settings checks resolve as an agent would (KV_API_URL)."""
    monkeypatch.setenv("KV_API_URL", "https://platform.example/")
    monkeypatch.setenv("KV_API_KEY", "KvKey-" + "a" * 34)
    assert doctor_module._settings_for("my-agent").api_url == "https://platform.example"
    assert (
        doctor_module._settings_for("my-agent", api_url="http://stub:1/").api_url
        == "http://stub:1"
    )


# ---------------------------------------------------------------------------
# A CLI session next to a rejected API key; mixed platforms; engine noise
# ---------------------------------------------------------------------------

_SESSION_TOKEN = "KvKey-session" + "s" * 28
_BAD_KEY = "KvKey-" + "b" * 34


class _SessionPlatform:
    """A local stub: /ping answers 200, /auth/me accepts the session, all else 401."""

    def __init__(self) -> None:
        import http.server
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - http.server API
                path = self.path.split("?", 1)[0]
                auth = self.headers.get("Authorization", "")
                if path == "/ping":
                    code, body = 200, b'{"status": "ok"}'
                elif path == "/api/v1/auth/me" and auth == f"Bearer {_SESSION_TOKEN}":
                    code, body = 200, b'{"email": "dev@example.com"}'
                else:
                    code, body = 401, b'{"detail": "Invalid API key"}'
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def two_platforms():
    """Two stubs: the one the CLI session belongs to, and the agent's."""
    stubs = (_SessionPlatform(), _SessionPlatform())
    yield stubs
    for stub in stubs:
        stub.close()


def _unique_agent_key() -> str:
    # announce_once is once per process per agent_key; a fresh key keeps an
    # earlier test's banner from making a silence assertion vacuous.
    import uuid

    return f"agent-{uuid.uuid4().hex[:8]}"


def test_a_session_does_not_mask_a_rejected_api_key(monkeypatch, two_platforms):
    """Session valid and key rejected: the line names both and is not a tick.

    It used to stop at the session, so ``✓ Credential CLI session valid``
    sat above ``✗ Policies … 401`` whose remedy pointed at it.
    """
    from kyvvu_cli.config import save_cli_auth

    session_platform, _ = two_platforms
    save_cli_auth(_SESSION_TOKEN, session_platform.url)
    monkeypatch.setenv("KV_API_KEY", _BAD_KEY)

    check = doctor_module.check_credential(session_platform.url)

    assert check.status is Status.fail
    assert "CLI session valid — dev@example.com" in check.detail
    assert f"API key rejected by {session_platform.url}" in check.detail
    assert check.data["api_key_valid"] is False


def test_the_policies_401_remedy_names_the_api_key(monkeypatch, two_platforms):
    """A 401 remedy names KV_API_KEY, not "the Credential check above"."""
    platform_url = two_platforms[0].url
    monkeypatch.setenv("KV_API_KEY", _BAD_KEY)

    check = doctor_module.check_policies(_unique_agent_key(), platform_url)

    assert check.status is Status.fail
    assert f"api source at {platform_url}" in check.detail
    assert "KV_API_KEY" in check.remedy
    assert "Credential checks above" not in check.remedy


def test_a_report_spanning_two_platforms_names_both_and_the_fix(
    monkeypatch, two_platforms
):
    """Session on one platform, agent on another: every line says which.

    The report used to read API ✓ dev, Credential ✓ dev session, Policies ✗
    401 (no URL) and Trace sink production, with nothing tying them together.
    """
    from kyvvu_cli.config import save_cli_auth

    session_platform, agent_platform = two_platforms
    save_cli_auth(_SESSION_TOKEN, session_platform.url)
    monkeypatch.setenv("KV_API_KEY", _BAD_KEY)

    checks = run_checks(
        api_url=session_platform.url,
        agent_key=_unique_agent_key(),
        project_dir=Path("."),
        agent_api_url=agent_platform.url,
    )
    by_name = {c.name: c for c in checks}
    fix = f"--api-url {session_platform.url}"

    credential = by_name["Credential"]
    assert credential.status is Status.fail
    assert f"API key rejected by {agent_platform.url}" in credential.detail
    assert fix in credential.remedy

    policies = by_name["Policies"]
    assert f"api source at {agent_platform.url}" in policies.detail
    assert any(fix in line for line in policies.extra)

    sink = by_name["Trace sink"]
    assert sink.status is Status.warn
    assert agent_platform.url in sink.detail
    assert fix in sink.remedy and f"KV_API_URL={session_platform.url}" in sink.remedy


def test_one_platform_reports_no_mismatch(monkeypatch, two_platforms):
    """With a single platform nothing claims a mismatch."""
    from kyvvu_cli.config import save_cli_auth

    platform_url = two_platforms[0].url
    save_cli_auth(_SESSION_TOKEN, platform_url)
    monkeypatch.setenv("KV_API_KEY", _BAD_KEY)

    checks = run_checks(
        api_url=platform_url,
        agent_key=_unique_agent_key(),
        project_dir=Path("."),
        agent_api_url=platform_url,
    )
    by_name = {c.name: c for c in checks}
    assert by_name["Trace sink"].status is Status.ok
    assert by_name["Policies"].extra == []


def test_the_probe_runner_prints_nothing_of_its_own(
    monkeypatch, capsys, caplog, two_platforms
):
    """The engine's fetch warnings and banner stay out of doctor's report.

    They used to precede it: ``Policy fetch failed (network): HTTP Error
    401`` twice and ``KYVVU: 0 policies in effect …``.
    """
    import logging

    platform_url = two_platforms[0].url
    monkeypatch.setenv("KV_API_KEY", _BAD_KEY)
    engine_logger = logging.getLogger("kyvvu_engine")
    level_before = engine_logger.level

    with caplog.at_level(logging.WARNING):
        check = doctor_module.check_policies(_unique_agent_key(), platform_url)

    assert check.status is Status.fail
    captured = capsys.readouterr()
    assert "KYVVU:" not in captured.err
    assert "Policy fetch failed" not in captured.err
    assert not [r for r in caplog.records if r.name.startswith("kyvvu_engine")]
    assert engine_logger.level == level_before


def test_doctor_cli_output_carries_no_engine_notice(monkeypatch, tmp_path, two_platforms):
    """End to end: the report's stderr holds nothing from the probe runner."""
    platform_url = two_platforms[0].url
    monkeypatch.setenv("KV_API_KEY", _BAD_KEY)
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(
        app, ["doctor", "--api-url", platform_url, "--agent-key", _unique_agent_key()]
    )

    assert result.exit_code == 1
    assert "KYVVU:" not in result.output
    assert "Policy fetch failed" not in result.output
    assert f"API key rejected by {platform_url}" in result.output


def test_trace_sink_reports_payload_values(monkeypatch):
    monkeypatch.setenv('KV_API_URL', 'https://platform.example')
    monkeypatch.setenv('KV_API_KEY', 'KvKey-' + 'a' * 34)
    check = doctor_module.check_trace_sink('agent', log_payloads='metadata_only')
    assert 'values omitted' in check.detail
    assert check.data['log_payloads'] == 'metadata_only'
    monkeypatch.setenv('KV_LOG_PAYLOADS', 'full')
    check = doctor_module.check_trace_sink('agent', log_payloads='metadata_only')
    assert 'values included' in check.detail
    assert check.data['log_payloads'] == 'full'


@pytest.mark.parametrize('cached', [False, True])
@pytest.mark.parametrize('body,expected', [
    ({'detail': 'Not Found'}, 'fail'),
    ({'detail': "Agent not found for agent_key='new-agent'"}, 'info'),
    ({'detail': "Agent not found for agent_key='another-agent'"}, 'fail'),
    (None, 'fail'),
])
def test_policy_404_requires_authenticated_agent_response(monkeypatch, cached, body, expected):
    import kyvvu_engine
    from kyvvu_engine import PolicyLoadState, PolicyStatus

    monkeypatch.setenv('KV_API_KEY', 'KvKey-test')
    class Runner:
        def __init__(self, **kwargs):
            pass
        def ensure_policies(self):
            return PolicyStatus(loaded=False, policy_count=0, source='none',
                                load_state=PolicyLoadState.unavailable)
        def counts_by_enforcement_point(self):
            return {}
        def stop(self):
            pass
    monkeypatch.setattr(kyvvu_engine, 'KyvvuRunner', Runner)
    monkeypatch.setattr(kyvvu_engine.PlatformClient, 'cached_registration_info',
                        lambda key: ('agent_aa', None) if cached else None)
    transport = httpx.MockTransport(lambda request: httpx.Response(404, json=body)
                                    if body is not None else httpx.Response(404, text='<html>Not Found</html>'))
    client_class = httpx.Client
    monkeypatch.setattr(doctor_module.httpx, 'Client',
                        lambda **kwargs: client_class(transport=transport, **kwargs))
    check = doctor_module.check_policies('new-agent')
    assert check.status.value == ('fail' if cached else expected)
    if check.status.value == 'info':
        assert 'confirm the API URL and workspace' in check.detail
        assert 'will register' not in check.detail


def test_doctor_reports_installed_decorator_default(monkeypatch, tmp_path):
    from importlib import resources

    package = tmp_path / 'kyvvu'
    manifest = package / 'manifests' / 'example.yaml'
    manifest.parent.mkdir(parents=True)
    _manifest(manifest, enforcement_point='step_execution')
    monkeypatch.setattr(resources, 'files', lambda name: package)
    check = doctor_module.check_policies(None)
    assert check.status.value == 'ok', check.detail
    assert check.data['policy_count'] == 1
    assert 'decorator' in check.detail


def test_dotenv_counts_exported_keys_with_shared_reader(tmp_path):
    (tmp_path / ".env").write_text("export KV_ENVIRONMENT=staging # local\n")
    check = doctor_module.check_dotenv(tmp_path)
    assert check.data["keys"] == ["KV_ENVIRONMENT"]
    assert "defines 1 KV_* key(s)" in check.detail


@pytest.mark.parametrize("as_json", [False, True])
def test_invalid_project_setting_reports_failure_and_remaining_checks(monkeypatch, tmp_path, as_json):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("export KV_LOG_PAYLOADS=none # invalid\n")
    result = runner.invoke(app, ["doctor", *(["--json"] if as_json else [])])
    assert result.exit_code == 1
    assert "KV_LOG_PAYLOADS" in result.stdout
    assert ".env" in result.stdout
    assert "full, metadata_only" in result.stdout
    assert "Trace sink" in result.stdout
    assert "Harness integrations" in result.stdout
    assert "Traceback" not in result.output
    if as_json:
        report = json.loads(result.stdout)
        assert report["failed"] >= 1
        assert any(c["status"] == "fail" and ".env" in c["detail"] for c in report["checks"])


@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize("source,value", [("shell", "qa"), (".env", "staging"), ("default", "production")])
def test_doctor_reports_resolved_environment_and_source(tmp_path, monkeypatch, source, value, as_json):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("KV_ENVIRONMENT", raising=False)
    if source != "default":
        (tmp_path / ".env").write_text("export KV_ENVIRONMENT=staging  # project setting\n")
    if source == "shell":
        monkeypatch.setenv("KV_ENVIRONMENT", value)
    result = runner.invoke(app, ["doctor", *(["--json"] if as_json else [])])
    assert result.exit_code == 0, result.output
    if as_json:
        report = json.loads(result.stdout)
        check = next(c for c in report["checks"] if c["name"] == "Environment")
        assert check["environment"] == value
        assert check["source"] == source
        output = check["detail"]
    else:
        output = result.output
    assert f"KV_ENVIRONMENT={value} ({source})" in output
