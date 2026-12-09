# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Tests for the credential-free local policy source.

``KyvvuRunner`` used to require ``api_key`` and ``agent_key`` unconditionally
and fetch policies only from ``GET /api/v1/policies``, so nothing could be
tried without an account — even though evaluation itself needs no credentials
at all. These tests pin the fourth
:class:`~kyvvu_engine.schemas.PolicySourceKind`: where it sits in the
resolution order, that it actually *blocks a step* with no credentials
anywhere, and that an unusable local source degrades to the loud policy load reporting
non-enforcement state rather than raising on the evaluate path.

Every test here asserts on enforcement or on state. A runner constructing
successfully proves nothing about whether a step would be stopped, which is the
only claim local policy support makes.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.io import runner as runner_mod
from kyvvu_engine.io.disk_cache import write_disk_cache
from kyvvu_engine.io.exceptions import KyvvuBlockedError, KyvvuConfigError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import (
    ActionKind,
    Behavior,
    EvalContext,
    PolicyLoadState,
    PolicySourceKind,
)
from tests._lifecycle import start_task

_MANIFEST = """\
name: Local set
version: "1.0.0"
policies:
  - name: Code execution requires a preceding gate
    rule_type: step_requires_gate
    params:
      target_kinds: ["step.exec"]
    severity: critical
    enforcement_point: step_execution
"""


@pytest.fixture(autouse=True)
def _fresh_signals() -> Any:
    """Clear the process-global policy load reporting signal ledger around every test."""
    runner_mod._reset_policy_signals()
    yield
    runner_mod._reset_policy_signals()


@pytest.fixture(autouse=True)
def _no_ambient_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove every ``KV_*`` that could resolve the API source behind our back.

    ``KyvvuSettings`` reads the environment (and a ``.env`` in the cwd) by
    default, so a developer's exported ``KV_API_KEY`` would silently move these
    tests onto the API path — the exact failure they exist to rule out.
    """
    for name in ("KV_API_URL", "KV_API_KEY", "KV_AGENT_KEY", "KV_POLICY_FILE",
                 "KV_POLICY_CACHE_PATH", "KV_LOG_LOCATION"):
        monkeypatch.delenv(name, raising=False)


def _no_credentials(**overrides: Any) -> KyvvuSettings:
    """Settings with no credentials of any kind, plus *overrides*."""
    defaults: dict[str, Any] = dict(
        api_url="",
        api_key=None,
        agent_key=None,
        policy_cache_path="",
        log_location="none",
        incident_location="none",
        sweep_enabled=False,
    )
    defaults.update(overrides)
    return KyvvuSettings(**defaults)


def _gate_policy() -> dict[str, Any]:
    return {
        "name": "Code execution requires a preceding gate",
        "rule_type": "step_requires_gate",
        "params": {"target_kinds": ["step.exec"]},
        "severity": "critical",
        "enforcement_point": "step_execution",
    }


def _exec_behavior() -> Behavior:
    return Behavior(
        agent_id="local-agent",
        task_id="task-1",
        kind=ActionKind.step_exec,
        step_name="run_script",
        input={"code": "print(1)"},
    )



def _open(runner: Any, behavior: Behavior) -> Behavior:
    """Open *behavior*'s task on *runner* (record its task.start) if not yet open.

    A runner refuses any write into a task whose ``task.start`` it has not
    recorded; these tests are about policy loading, so each opens its task the
    way a real caller does before evaluating in it.
    """
    if behavior.kind is ActionKind.task_start:
        return behavior  # evaluating a task.start is how a task is opened
    if not runner.is_task_open(behavior.task_id) and not runner.is_task_closed(behavior.task_id):
        start_task(runner, behavior.task_id, agent_id=behavior.agent_id)
    return behavior

def _context() -> EvalContext:
    return EvalContext(
        agent_id="local-agent",
        task_id="task-1",
        agent_allowed_tools=["run_script"],
    )


class TestSourceResolution:
    def test_an_inline_policy_list_is_a_local_source(self) -> None:
        settings = _no_credentials(policies=[_gate_policy()])
        assert settings.policy_source_kind() is PolicySourceKind.local
        assert settings.has_policy_source() is True

    def test_a_policy_file_is_a_local_source(self) -> None:
        settings = _no_credentials(policy_file="anything.yaml")
        assert settings.policy_source_kind() is PolicySourceKind.local

    def test_an_explicitly_empty_list_is_a_source_that_offers_nothing(self) -> None:
        """``policies=[]`` answered "none"; it is not the absence of a source."""
        settings = _no_credentials(policies=[])
        assert settings.policy_source_kind() is PolicySourceKind.local

    def test_still_none_when_nothing_at_all_is_configured(self) -> None:
        assert _no_credentials().policy_source_kind() is PolicySourceKind.none

    def test_the_api_still_wins_when_it_is_fully_configured(self) -> None:
        """A local file must not quietly demote a credentialed deployment."""
        settings = _no_credentials(
            api_url="http://localhost:8000",
            api_key="KvKey-test",
            agent_key="agent",
            policy_file="local.yaml",
        )
        assert settings.policy_source_kind() is PolicySourceKind.api

    def test_local_outranks_the_disk_cache(self, tmp_path: Path) -> None:
        """Naming a manifest names the source; a cache path names a place."""
        settings = _no_credentials(
            policy_file="local.yaml",
            policy_cache_path=str(tmp_path / "cache.json"),
        )
        assert settings.policy_source_kind() is PolicySourceKind.local

    def test_the_construction_error_advertises_the_credential_free_route(self) -> None:
        with pytest.raises(KyvvuConfigError) as exc_info:
            KyvvuRunner(settings=_no_credentials())
        message = str(exc_info.value)
        assert "policy_file=" in message
        assert "KV_POLICY_FILE" in message
        assert "policies=[" in message


class TestInlinePoliciesEnforce:
    def test_a_runner_with_no_credentials_blocks_a_step(self) -> None:
        """The whole of local policy support in one assertion."""
        runner = KyvvuRunner(settings=_no_credentials(policies=[_gate_policy()]))

        with pytest.raises(KyvvuBlockedError) as exc_info:
            runner.evaluate(_open(runner, _exec_behavior()), _context())

        assert exc_info.value.result.risk_score == 1.0
        status = runner.policy_status()
        assert status.policy_count == 1
        assert status.source == PolicySourceKind.local.value
        assert status.load_state is PolicyLoadState.enforcing

    def test_nothing_is_fetched(self) -> None:
        """No HTTP call may happen on the local path, cold start included."""
        runner = KyvvuRunner(settings=_no_credentials(policies=[_gate_policy()]))
        with patch("urllib.request.urlopen", side_effect=AssertionError("fetched")):
            status = runner.ensure_policies()
        assert status.policy_count == 1

    def test_a_local_set_is_never_reported_as_stale(self) -> None:
        """It *is* the source, so it cannot lag behind one."""
        runner = KyvvuRunner(settings=_no_credentials(policies=[_gate_policy()]))
        status = runner.ensure_policies()
        assert status.stale is False
        assert status.load_state is PolicyLoadState.enforcing

    def test_an_empty_local_set_reports_none_configured_and_says_so(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """The policy load reporting signal, consumed rather than reimplemented."""
        runner = KyvvuRunner(settings=_no_credentials(policies=[]))
        status = runner.ensure_policies()

        assert status.policy_count == 0
        assert status.load_state is PolicyLoadState.none_configured
        assert "UNGOVERNED" in capsys.readouterr().err

    def test_an_unloadable_local_set_raises(self) -> None:
        runner = KyvvuRunner(
            settings=_no_credentials(
                policies=[{
                    "name": "typo",
                    "rule_type": "step_requires_gaet",
                    "params": {},
                    "severity": "critical",
                    "enforcement_point": "step_execution",
                }]
            )
        )
        with pytest.raises(PolicyLoadError, match="step_requires_gaet"):
            runner.ensure_policies()
        assert runner.policy_count() == 0


class TestManifestFileEnforces:
    def test_a_manifest_on_disk_blocks_a_step(self, tmp_path: Path) -> None:
        path = tmp_path / "local.yaml"
        path.write_text(_MANIFEST, encoding="utf-8")
        runner = KyvvuRunner(settings=_no_credentials(policy_file=str(path)))

        with pytest.raises(KyvvuBlockedError):
            runner.evaluate(_open(runner, _exec_behavior()), _context())

        status = runner.policy_status()
        assert status.policy_count == 1
        assert status.source == PolicySourceKind.local.value

    def test_the_manifest_name_reaches_the_loaded_policy(self, tmp_path: Path) -> None:
        path = tmp_path / "local.yaml"
        path.write_text(_MANIFEST, encoding="utf-8")
        runner = KyvvuRunner(settings=_no_credentials(policy_file=str(path)))
        runner.ensure_policies()

        with pytest.raises(KyvvuBlockedError) as exc_info:
            runner.evaluate(_open(runner, _exec_behavior()), _context())
        assert exc_info.value.result.policies[0].violated is True

    def test_inline_and_file_policies_compose(self, tmp_path: Path) -> None:
        path = tmp_path / "local.yaml"
        path.write_text(_MANIFEST, encoding="utf-8")
        runner = KyvvuRunner(
            settings=_no_credentials(
                policies=[{
                    "name": "step name must not be empty",
                    "rule_type": "field_not_empty",
                    "params": {"field": "step_name"},
                    "severity": "low",
                    "enforcement_point": "step_execution",
                }],
                policy_file=str(path),
            )
        )
        assert runner.ensure_policies().policy_count == 2

    def test_an_unusable_sole_manifest_is_refused_at_construction(
        self, tmp_path: Path
    ) -> None:
        """construction-time validation's thesis, applied to local policy support's source.

        When ``policy_file`` is the ONLY source and cannot be loaded, there is
        nothing to degrade to and nothing transient about it: the path was
        wrong when it was supplied. Reporting it at construction beats a
        runner that starts clean and enforces nothing — the "0 policies in
        effect" that was silent before policy load reporting and merely loud after it.
        """
        with pytest.raises(KyvvuConfigError) as exc_info:
            KyvvuRunner(settings=_no_credentials(policy_file=str(tmp_path / "absent.yaml")))

        message = str(exc_info.value)
        assert "absent.yaml" in message
        assert "policy_file=" in message
        assert "KV_POLICY_FILE" in message
        assert "not found" in message

    def test_every_unusable_shape_is_refused_not_just_a_missing_path(
        self, tmp_path: Path
    ) -> None:
        """A directory, an unreadable file and a non-manifest are all knowable.

        The failure an operator actually hits is rarely a clean
        ``FileNotFoundError``: it is a path that points at a directory, a file
        the process cannot read, or a YAML file that is not a manifest at all.
        """
        a_directory = tmp_path / "manifests"
        a_directory.mkdir()

        unreadable = tmp_path / "locked.yaml"
        unreadable.write_text(_MANIFEST, encoding="utf-8")
        unreadable.chmod(0o000)

        not_a_manifest = tmp_path / "notes.yaml"
        not_a_manifest.write_text("just a string\n", encoding="utf-8")

        invalid = tmp_path / "half.yaml"
        invalid.write_text(
            "name: Half\npolicies:\n"
            "  - name: Fine\n    rule_type: field_not_empty\n"
            "    params:\n      field: step_name\n"
            "    severity: low\n    enforcement_point: step_execution\n"
            "  - name: Broken\n    rule_type: field_not_empty\n"
            "    params:\n      field: step_name\n"
            "    severity: extreme\n    enforcement_point: step_execution\n",
            encoding="utf-8",
        )

        try:
            for path in (a_directory, unreadable, not_a_manifest, invalid):
                with pytest.raises(KyvvuConfigError, match="policy_file="):
                    KyvvuRunner(settings=_no_credentials(policy_file=str(path)))
        finally:
            unreadable.chmod(0o600)

    def test_an_invalid_sole_manifest_does_not_load_the_half_that_parsed(
        self, tmp_path: Path
    ) -> None:
        """Refused, rather than partially loaded.

        A partially loaded set is the local policy support failure mode itself: a
        configuration that looks populated and enforces less than it claims.
        """
        path = tmp_path / "half.yaml"
        path.write_text(
            "name: Half\npolicies:\n"
            "  - name: Fine\n    rule_type: field_not_empty\n"
            "    params:\n      field: step_name\n"
            "    severity: low\n    enforcement_point: step_execution\n"
            "  - name: Broken\n    rule_type: field_not_empty\n"
            "    params:\n      field: step_name\n"
            "    severity: extreme\n    enforcement_point: step_execution\n",
            encoding="utf-8",
        )
        with pytest.raises(KyvvuConfigError, match="invalid severity"):
            KyvvuRunner(settings=_no_credentials(policy_file=str(path)))

    def test_an_edited_manifest_is_re_read_after_the_ttl(self, tmp_path: Path) -> None:
        """A long-running process must not need a restart to pick up an edit."""
        path = tmp_path / "local.yaml"
        path.write_text(_MANIFEST, encoding="utf-8")
        runner = KyvvuRunner(
            settings=_no_credentials(policy_file=str(path), policy_ttl_seconds=0)
        )
        assert runner.ensure_policies().policy_count == 1

        path.write_text(
            _MANIFEST
            + "  - name: Second\n    rule_type: field_not_empty\n"
            "    params:\n      field: step_name\n"
            "    severity: low\n    enforcement_point: step_execution\n",
            encoding="utf-8",
        )
        assert runner.ensure_policies().policy_count == 2


class TestFetchPoliciesIsStillTheApiPrimitive:
    def test_it_keeps_its_raise_for_direct_callers(self, tmp_path: Path) -> None:
        """policy load reporting established this for the cache; it holds for the local source."""
        path = tmp_path / "local.yaml"
        path.write_text(_MANIFEST, encoding="utf-8")
        runner = KyvvuRunner(settings=_no_credentials(policy_file=str(path)))

        with pytest.raises(KyvvuConfigError, match="agent_key is required"):
            runner.fetch_policies()


class TestTheDiskCachePathIsUnaffected:
    def test_a_cache_only_runner_still_loads_from_its_cache(self, tmp_path: Path) -> None:
        """Regression guard: policy load reporting's source must not be shadowed by local policy support's."""
        cache = str(tmp_path / "policies.json")
        write_disk_cache(cache, [_gate_policy()])
        runner = KyvvuRunner(settings=_no_credentials(policy_cache_path=cache))

        assert runner.settings.policy_source_kind() is PolicySourceKind.disk_cache
        status = runner.ensure_policies()
        assert status.policy_count == 1
        assert status.source == PolicySourceKind.disk_cache.value


class TestABrokenManifestDegradesRatherThanDiscarding:
    """The other half of the design: fall back when there IS something.

    Construction refuses a broken ``policy_file`` only when it is the *sole*
    source. When a fallback exists, the runner must degrade to it, mark the set
    not-current, and say so — the shape policy load reporting established for the API path,
    applied to the local one. Every test here asserts a step is still
    **blocked**, because "state looks reasonable" establishes nothing about
    whether an unsafe action would be stopped.
    """

    def test_a_broken_manifest_keeps_the_inline_set_instead_of_discarding_it(
        self, tmp_path: Path
    ) -> None:
        """The documented composition, which policy assignment needs.

        ``policies=load_fixture_policies(), policy_file=<theirs>`` must
        degrade to the baseline when the user's half has a typo in it, not to
        nothing. The early ``return`` used to throw the baseline away.
        """
        runner = KyvvuRunner(
            settings=_no_credentials(
                policies=[_gate_policy()],
                policy_file=str(tmp_path / "typo.yaml"),
            )
        )
        status = runner.ensure_policies()

        assert status.policy_count == 1
        assert status.source == PolicySourceKind.local.value
        assert status.load_state is PolicyLoadState.stale_cache

        with pytest.raises(KyvvuBlockedError):
            runner.evaluate(_open(runner, _exec_behavior()), _context())

    def test_a_broken_manifest_falls_back_to_the_disk_cache(
        self, tmp_path: Path
    ) -> None:
        """Verbatim the shape policy load reporting fixed for the API path, on the new one.

        A perfectly good cache file must not sit unread because a different
        source broke.
        """
        cache = str(tmp_path / "policies.json")
        write_disk_cache(cache, [_gate_policy()])
        runner = KyvvuRunner(
            settings=_no_credentials(
                policy_cache_path=cache,
                policy_file=str(tmp_path / "typo.yaml"),
            )
        )
        status = runner.ensure_policies()

        assert status.policy_count == 1
        assert status.source == PolicySourceKind.disk_cache.value
        assert status.load_state is PolicyLoadState.stale_cache

        with pytest.raises(KyvvuBlockedError):
            runner.evaluate(_open(runner, _exec_behavior()), _context())

    def test_a_degradation_is_announced_rather_than_silent(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A degradation that nothing announces is the epic's whole defect.

        With something still enforcing there are no dropped policies and a
        non-zero count, so the legacy signal would have returned ``None``
        and the operator would get their baseline silently substituted for the
        set they configured.
        """
        runner = KyvvuRunner(
            settings=_no_credentials(
                policies=[_gate_policy()],
                policy_file=str(tmp_path / "typo.yaml"),
            )
        )
        runner.ensure_policies()

        err = capsys.readouterr().err
        assert "KYVVU:" in err
        assert "typo.yaml" in err
        assert "NOT the policy set that was configured" in err
        # Nothing was fetched, and an operator told otherwise goes looking for
        # a network problem instead of for their own path.
        assert "fetch" not in err


class TestTheSignalTellsTheTruthAboutALocalFailure:
    def test_it_names_local_and_the_path_and_never_mentions_fetching(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Reachable when a fallback is configured but is itself empty.

        ``source=none`` asserts no source was configured, when the operator
        named a file and ``policy_source_kind()`` returns ``local``. It sends
        them hunting for missing configuration instead of a broken path.
        """
        runner = KyvvuRunner(
            settings=_no_credentials(
                # Configured, so construction does not refuse; never written,
                # so there is nothing to fall back to.
                policy_cache_path=str(tmp_path / "never-written.json"),
                policy_file=str(tmp_path / "typo.yaml"),
                fail_mode="closed",
            )
        )
        status = runner.ensure_policies()

        assert status.policy_count == 0
        assert status.load_state is PolicyLoadState.unavailable
        assert status.source == PolicySourceKind.local.value

        err = capsys.readouterr().err
        assert "source=local" in err
        assert "typo.yaml" in err
        assert "source=none" not in err
        assert "fetch" not in err

    def test_under_fail_closed_it_says_steps_are_blocked_not_ungoverned(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A fail-closed runner with nothing loaded refuses every action step.

        Calling that agent UNGOVERNED, with nothing being enforced, is the
        opposite of what the runner does with the very next step.
        """
        runner = KyvvuRunner(
            settings=_no_credentials(
                policy_cache_path=str(tmp_path / "never-written.json"),
                policy_file=str(tmp_path / "typo.yaml"),
                fail_mode="closed",
            )
        )
        runner.ensure_policies()
        signal = "\n".join(
            line for line in capsys.readouterr().err.splitlines() if line.startswith("KYVVU:")
        )
        with pytest.raises(KyvvuBlockedError, match="no_policies_available"):
            runner.evaluate(_open(runner, _exec_behavior()), _context())

        assert "typo.yaml" in signal
        assert "UNGOVERNED" not in signal
        assert "Nothing is being enforced" not in signal
        assert "fail_mode=closed" in signal
        assert "block" in signal.lower()

    def test_under_fail_open_it_still_says_ungoverned(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Fail-open allows every step, so the agent really is ungoverned."""
        runner = KyvvuRunner(
            settings=_no_credentials(
                policy_cache_path=str(tmp_path / "never-written.json"),
                policy_file=str(tmp_path / "typo.yaml"),
                fail_mode="open",
            )
        )
        runner.ensure_policies()

        err = capsys.readouterr().err
        assert "UNGOVERNED" in err
        assert "typo.yaml" in err
        assert "fail_mode=closed" not in err


class TestAFileThatBreaksAfterAGoodLoad:
    """The transient case construction cannot judge (MUST-FIX 6)."""

    def _runner(self, path: Path) -> KyvvuRunner:
        path.write_text(_MANIFEST, encoding="utf-8")
        return KyvvuRunner(
            settings=_no_credentials(policy_file=str(path), policy_ttl_seconds=0)
        )

    def test_it_stops_reporting_enforcing(self, tmp_path: Path) -> None:
        """A caller following the documented idiom must not get a green light.

        ``KyvvuRunner``'s own guidance is "refuse to run unless ``load_state``
        is ``enforcing``". A set whose source has become unreadable is not
        known to match it any more, so it reports ``stale_cache``.
        """
        path = tmp_path / "brk.yaml"
        runner = self._runner(path)
        assert runner.ensure_policies().load_state is PolicyLoadState.enforcing

        path.write_text("name: X\npolicies: nope\n", encoding="utf-8")
        status = runner.ensure_policies()

        assert status.load_state is PolicyLoadState.stale_cache
        assert status.policy_count == 1  # the good set keeps enforcing
        assert status.stale is True

    def test_a_failing_reload_does_not_replenish_the_freshness_clock(
        self, tmp_path: Path
    ) -> None:
        """``ttl_remaining_seconds`` is a freshness claim, not a retry timer.

        The failure branch used to set ``_policies_loaded_at``, which made a
        broken source look freshly loaded on ``/health``.
        """
        path = tmp_path / "brk.yaml"
        path.write_text(_MANIFEST, encoding="utf-8")
        runner = KyvvuRunner(
            settings=_no_credentials(policy_file=str(path), policy_ttl_seconds=60)
        )
        runner.ensure_policies()

        path.write_text("name: X\npolicies: nope\n", encoding="utf-8")
        # Force the TTL gate open without waiting a minute.
        runner._policies_loaded_at = time.monotonic() - 120
        status = runner.ensure_policies()

        assert status.load_state is PolicyLoadState.stale_cache
        assert status.ttl_remaining_seconds == 0.0

    def test_the_breakage_is_announced_even_though_a_set_is_still_enforcing(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        path = tmp_path / "brk.yaml"
        runner = self._runner(path)
        runner.ensure_policies()
        capsys.readouterr()

        path.write_text("name: X\npolicies: nope\n", encoding="utf-8")
        runner.ensure_policies()

        err = capsys.readouterr().err
        assert "brk.yaml" in err
        assert "NOT the policy set that was configured" in err

    def test_a_repeated_failure_re_reads_the_file_once_per_ttl_window(
        self, tmp_path: Path
    ) -> None:
        """The retry clock has to throttle, or every step stats the file.

        The TTL gate reads ``_policies_loaded_at``, which the failure branch
        deliberately no longer sets, so the throttle has to live in the loader.
        """
        path = tmp_path / "brk.yaml"
        path.write_text(_MANIFEST, encoding="utf-8")
        runner = KyvvuRunner(
            settings=_no_credentials(policy_file=str(path), policy_ttl_seconds=60)
        )
        runner.ensure_policies()
        path.write_text("name: X\npolicies: nope\n", encoding="utf-8")
        runner._policies_loaded_at = time.monotonic() - 120

        calls: list[str] = []
        real = runner_mod.load_manifest_policies

        def counting(paths: Any) -> Any:
            calls.append(str(paths))
            return real(paths)

        with patch.object(runner_mod, "load_manifest_policies", counting):
            for _ in range(5):
                # The set from the last good load is still enforcing, so every
                # one of these blocks. That is the point: enforcement continues
                # while the loader stops re-reading a file it knows is broken.
                with pytest.raises(KyvvuBlockedError):
                    runner.evaluate(_open(runner, _exec_behavior()), _context())

        assert len(calls) == 1


class TestAHealthyLocalSourceIsNotStale:
    def test_it_is_not_reported_stale_once_its_ttl_window_elapses(
        self, tmp_path: Path
    ) -> None:
        """Nothing is ever fetched on this path.

        ``_last_fetch_succeeded`` therefore stays False forever, and the
        legacy expression for ``stale`` would report a perfectly good
        offline server as stale the moment its first TTL window elapsed —
        which ``kyvvu serve``'s ``/health`` publishes.
        """
        path = tmp_path / "local.yaml"
        path.write_text(_MANIFEST, encoding="utf-8")
        runner = KyvvuRunner(
            settings=_no_credentials(policy_file=str(path), policy_ttl_seconds=60)
        )
        runner.ensure_policies()
        runner._policies_loaded_at = time.monotonic() - 120

        status = runner.policy_status()
        assert status.policy_count == 1
        assert status.load_state is PolicyLoadState.enforcing
        assert status.stale is False

    def test_the_api_derivation_of_stale_is_untouched(self) -> None:
        """policy load reporting pinned it, and kyvvu-serve's /health consumes it."""
        runner = KyvvuRunner(
            settings=KyvvuSettings(
                api_url="http://localhost:8000",
                api_key="KvKey-test",
                agent_key="agent",
                policy_cache_path="",
                log_location="none",
                sweep_enabled=False,
                policy_ttl_seconds=60,
            )
        )
        runner.load_policies([_gate_policy()], source=PolicySourceKind.api)
        runner._policies_loaded_at = time.monotonic() - 120

        # No fetch has ever succeeded, and the set has outlived its TTL.
        assert runner.policy_status().stale is True


class TestExplicitKwargsOutrankTheEnvironment:
    """The precedence the settings module documents, applied to source choice.

    ``KyvvuSettings``' own docstring puts explicit keyword arguments above
    environment variables. Source selection was the one place that ignored it,
    which made the credential-free entry point of local policy support — and the first snippet
    in the engine README — silently network-dependent for anyone with
    ``KV_API_KEY`` exported.
    """

    def test_an_explicit_policy_file_beats_ambient_api_credentials(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        path = tmp_path / "local.yaml"
        path.write_text(_MANIFEST, encoding="utf-8")
        monkeypatch.setenv("KV_API_URL", "http://127.0.0.1:1")
        monkeypatch.setenv("KV_API_KEY", "KvKey-ambient")
        monkeypatch.setenv("KV_AGENT_KEY", "ambient-agent")

        runner = KyvvuRunner(policy_file=str(path), log_location="none", sweep_enabled=False)

        with patch("urllib.request.urlopen", side_effect=AssertionError("fetched")):
            status = runner.ensure_policies()

        assert status.source == PolicySourceKind.local.value
        assert status.policy_count == 1
        with pytest.raises(KyvvuBlockedError):
            runner.evaluate(_open(runner, _exec_behavior()), _context())

    def test_an_explicit_inline_set_beats_ambient_api_credentials(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("KV_API_URL", "http://127.0.0.1:1")
        monkeypatch.setenv("KV_API_KEY", "KvKey-ambient")
        monkeypatch.setenv("KV_AGENT_KEY", "ambient-agent")

        runner = KyvvuRunner(
            policies=[_gate_policy()], log_location="none", sweep_enabled=False
        )
        with patch("urllib.request.urlopen", side_effect=AssertionError("fetched")):
            assert runner.ensure_policies().source == PolicySourceKind.local.value

    def test_naming_both_explicitly_still_resolves_to_the_api(
        self, tmp_path: Path
    ) -> None:
        """A caller who names both gets the authenticated, current set."""
        path = tmp_path / "local.yaml"
        path.write_text(_MANIFEST, encoding="utf-8")

        settings = KyvvuRunner(
            api_url="http://localhost:8000",
            api_key="KvKey-explicit",
            agent_key="explicit-agent",
            policy_file=str(path),
            log_location="none",
            sweep_enabled=False,
        ).settings

        assert settings.policy_source_kind() is PolicySourceKind.api

    def test_an_ambient_manifest_cannot_demote_a_credentialed_deployment(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The hazard that keeps ``api`` first.

        A permissive manifest dropped on a production host must not displace
        the organisation's policy set. Nothing here was asked for by name, so
        the plain order applies.
        """
        path = tmp_path / "dropped-on-the-box.yaml"
        path.write_text(_MANIFEST, encoding="utf-8")
        monkeypatch.setenv("KV_API_URL", "http://localhost:8000")
        monkeypatch.setenv("KV_API_KEY", "KvKey-production")
        monkeypatch.setenv("KV_AGENT_KEY", "production-agent")
        monkeypatch.setenv("KV_POLICY_FILE", str(path))

        assert KyvvuSettings().policy_source_kind() is PolicySourceKind.api

    def test_a_directly_built_settings_object_keeps_the_plain_order(
        self, tmp_path: Path
    ) -> None:
        """No provenance is available, so no precedence can be applied.

        This is the shape every legacy caller and every reviewer probe uses,
        and its behavior is unchanged.
        """
        path = tmp_path / "local.yaml"
        path.write_text(_MANIFEST, encoding="utf-8")

        settings = KyvvuSettings(
            api_url="http://localhost:8000",
            api_key="KvKey-test",
            agent_key="agent",
            policy_file=str(path),
        )
        assert settings.explicit_fields == frozenset()
        assert settings.policy_source_kind() is PolicySourceKind.api
