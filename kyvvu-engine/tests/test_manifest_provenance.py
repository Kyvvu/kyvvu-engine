# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Tests for manifest provenance in the audit trail.

Covers the engine/runner half of manifest provenance:

- a policy materialised from a manifest assignment carries ``manifest_id`` /
  ``manifest_name`` end-to-end (policy dict → ``PolicyDefinition`` →
  ``PolicyResult`` → ``meta["kyvvu.eval"]["policies"][i]``);
- a non-manifest policy degrades gracefully (fields absent/None);
- the in-effect manifest set is attached to ``meta["kyvvu.manifests"]`` on the
  ``task.start`` atom;
- ``EvalContext.manifests`` is populated by the runner from the loaded set.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pytest

from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.io.runner import KyvvuRunner, _derive_manifests
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import (
    ActionKind,
    Behavior,
    EvalContext,
    ManifestRef,
    PolicyDefinition,
)
from tests._lifecycle import start_task


def _settings(**overrides: Any) -> KyvvuSettings:
    defaults: dict[str, Any] = {
        "api_url": "http://127.0.0.1:1",
        "api_key": "KvKey-test",
        "agent_key": "test-agent",
        "log_location": "stdout",
        "sweep_enabled": False,
    }
    defaults.update(overrides)
    return KyvvuSettings(**defaults)


def _runner(policies: list[dict[str, Any]], **kw: Any) -> KyvvuRunner:
    """Build a runner and load policies the way fetch_policies() would.

    Loads into the engine *and* derives the manifest provenance set, mirroring
    the production fetch path so meta["kyvvu.manifests"] is populated.
    """
    runner = KyvvuRunner(settings=_settings(**kw))
    runner._engine.load_policies(policies)
    runner._manifests = _derive_manifests(policies)  # type: ignore[attr-defined]
    runner._policies_loaded_at = 1.0  # type: ignore[attr-defined]
    return runner


def _behavior(
    task_id: str = "task-1",
    step_type: ActionKind = ActionKind.step_exec,
    step_name: str = "Bash",
    output: dict[str, Any] | None = None,
) -> Behavior:
    return Behavior(
        agent_id="agent-1",
        task_id=task_id,
        action_id=f"{task_id}:{step_type.value}:{step_name}",
        # A live preflight: KyvvuRunner.evaluate() bounds clock skew.
        timestamp=datetime.now(timezone.utc),
        kind=step_type,
        verb=None,
        step_name=step_name,
        output=output,
    )


def _ctx() -> EvalContext:
    return EvalContext(agent_id="agent-1", environment="development")


# A policy materialised from a manifest assignment — carries manifest_* keys
# exactly as the API serializes them (see _serialize_policy_with_manifest).
_MANIFEST_POLICY: dict[str, Any] = {
    "id": 1,
    "name": "field_check",
    "enforcement_point": "step_execution",
    "rule_type": "field_not_empty",
    "params": {"field": "step_name"},
    "severity": "medium",
    "enabled": True,
    "manifest_id": 42,
    "manifest_name": "OWASP Agentic Default",
    "manifest_repo": "Kyvvu/manifests",
    "manifest_path": "manifests/security/owasp-agentic-default.yaml",
    "manifest_sha": "abc123def456",
    "manifest_assigned_at": "2026-06-01T10:00:00Z",
    "manifest_assigned_by": 7,
}

# A hand-authored policy — no manifest origin.
_PLAIN_POLICY: dict[str, Any] = {
    "id": 2,
    "name": "plain_check",
    "enforcement_point": "step_execution",
    "rule_type": "field_not_empty",
    "params": {"field": "step_name"},
    "severity": "low",
    "enabled": True,
}


class TestPolicyDefinitionManifestFields:
    """PolicyDefinition accepts and exposes manifest origin fields."""

    def test_manifest_fields_parsed_from_dict(self) -> None:
        pd = PolicyDefinition(**_MANIFEST_POLICY)
        assert pd.manifest_id == 42
        assert pd.manifest_name == "OWASP Agentic Default"

    def test_manifest_fields_default_to_none(self) -> None:
        pd = PolicyDefinition(**_PLAIN_POLICY)
        assert pd.manifest_id is None
        assert pd.manifest_name is None


class TestDeriveManifests:
    """_derive_manifests builds distinct origin records from policy dicts."""

    def test_distinct_record_per_manifest_id(self) -> None:
        second = {**_MANIFEST_POLICY, "id": 3, "name": "other"}
        manifests = _derive_manifests([_MANIFEST_POLICY, second, _PLAIN_POLICY])
        assert len(manifests) == 1
        rec = manifests[0]
        assert rec["manifest_id"] == 42
        assert rec["manifest_name"] == "OWASP Agentic Default"
        assert rec["repo"] == "Kyvvu/manifests"
        assert rec["path"] == "manifests/security/owasp-agentic-default.yaml"
        assert rec["sha"] == "abc123def456"
        assert rec["assigned_at"] == "2026-06-01T10:00:00Z"
        assert rec["assigned_by"] == 7

    def test_non_manifest_policies_yield_empty(self) -> None:
        assert _derive_manifests([_PLAIN_POLICY]) == []

    def test_records_are_valid_manifest_refs(self) -> None:
        manifests = _derive_manifests([_MANIFEST_POLICY])
        ref = ManifestRef(**manifests[0])
        assert ref.manifest_id == 42
        assert ref.repo == "Kyvvu/manifests"


class TestUnusableManifestIdIsSkippedNotFatal:
    """A junk provenance field must not take down the policies around it.

    ``manifest_id`` was used as a dict key unchecked, so an unhashable value
    raised ``TypeError`` out of the middle of ``load_policies``. Every consumer
    is exposed, and in kyvvu-claude's ``PreToolUse`` hook — where any exception
    becomes an *allow* verdict — one junk field on a policy the loader had
    already discarded silently disabled the valid critical policies loading
    alongside it.
    """

    @pytest.mark.parametrize(
        "bad_id",
        [
            [],
            [1, 2],
            {"id": 1},
            {1, 2},
            "42",
            4.2,
            True,
        ],
        ids=["empty-list", "list", "dict", "set", "str", "float", "bool"],
    )
    def test_an_unusable_manifest_id_is_skipped(self, bad_id: object) -> None:
        assert _derive_manifests([{**_MANIFEST_POLICY, "manifest_id": bad_id}]) == []

    def test_a_good_policy_survives_a_bad_neighbour(self) -> None:
        """The regression that mattered: the valid record still comes through."""
        bad = {**_MANIFEST_POLICY, "id": 9, "name": "junk", "manifest_id": []}

        manifests = _derive_manifests([bad, _MANIFEST_POLICY])

        assert [m["manifest_id"] for m in manifests] == [42]

    def test_the_public_loader_survives_one(self) -> None:
        """End to end through ``load_policies``, which is how it was reached.

        Not ``_engine.load_policies``: the private call never touched
        ``_derive_manifests``, which is exactly why adopting the public API
        opened the crash.
        """
        bad = {**_MANIFEST_POLICY, "id": 9, "name": "junk", "manifest_id": []}

        runner = KyvvuRunner(settings=_settings())
        # The junk policy is refused by validation: the load raises,
        # naming it, rather than dropping it. The crash this test guards is an
        # unhandled TypeError from ``_derive_manifests``, not this refusal.
        with pytest.raises(PolicyLoadError, match="junk"):
            runner.load_policies([bad, _MANIFEST_POLICY])
        assert runner.policy_count() == 0


class TestPerPolicyManifestId:
    """meta["kyvvu.eval"]["policies"][i] carries manifest_id when available."""

    def test_manifest_id_present_for_manifest_policy(self) -> None:
        runner = _runner([_MANIFEST_POLICY])
        start_task(runner, "task-1", agent_id="agent-1")
        b = _behavior()
        runner.evaluate(b, _ctx())
        recorded = runner.record(b.model_copy(update={"output": {"ok": True}}))

        assert recorded.meta is not None
        policies = recorded.meta["kyvvu.eval"]["policies"]
        assert len(policies) == 1
        assert policies[0]["manifest_id"] == 42

    def test_manifest_id_absent_for_plain_policy(self) -> None:
        runner = _runner([_PLAIN_POLICY])
        start_task(runner, "task-1", agent_id="agent-1")
        b = _behavior()
        runner.evaluate(b, _ctx())
        recorded = runner.record(b.model_copy(update={"output": {"ok": True}}))

        assert recorded.meta is not None
        policies = recorded.meta["kyvvu.eval"]["policies"]
        assert len(policies) == 1
        assert "manifest_id" not in policies[0]


class TestManifestSetAtTaskStart:
    """The in-effect manifest set is attached to meta["kyvvu.manifests"]."""

    def test_task_start_carries_manifest_set(self) -> None:
        runner = _runner([_MANIFEST_POLICY])
        start = _behavior(step_type=ActionKind.task_start, step_name="task.start")
        recorded = runner.record(start.model_copy(update={"output": {"ok": True}}))

        assert recorded.meta is not None
        manifests = recorded.meta["kyvvu.manifests"]
        assert len(manifests) == 1
        assert manifests[0]["manifest_id"] == 42
        assert manifests[0]["repo"] == "Kyvvu/manifests"

    def test_non_start_step_has_no_manifest_set(self) -> None:
        runner = _runner([_MANIFEST_POLICY])
        start_task(runner, "task-1", agent_id="agent-1")
        b = _behavior(step_type=ActionKind.step_exec)
        runner.evaluate(b, _ctx())
        recorded = runner.record(b.model_copy(update={"output": {"ok": True}}))

        assert recorded.meta is not None
        assert "kyvvu.manifests" not in recorded.meta

    def test_task_start_no_manifests_when_only_plain_policies(self) -> None:
        runner = _runner([_PLAIN_POLICY])
        start = _behavior(step_type=ActionKind.task_start, step_name="task.start")
        recorded = runner.record(start.model_copy(update={"output": {"ok": True}}))

        if recorded.meta is not None:
            assert "kyvvu.manifests" not in recorded.meta


class TestEvalContextManifestsPopulated:
    """The runner forwards the manifest set onto EvalContext.manifests."""

    def test_context_manifests_populated_when_absent(self) -> None:
        runner = _runner([_MANIFEST_POLICY])
        start_task(runner, "task-1", agent_id="agent-1")
        captured: dict[str, Any] = {}
        original = runner._engine.evaluate

        def _spy(intended: Behavior, context: EvalContext) -> Any:
            captured["manifests"] = context.manifests
            return original(intended, context)

        runner._engine.evaluate = _spy  # type: ignore[method-assign]
        runner.evaluate(_behavior(), _ctx())

        manifests = captured["manifests"]
        assert manifests is not None
        assert len(manifests) == 1
        assert isinstance(manifests[0], ManifestRef)
        assert manifests[0].manifest_id == 42

    def test_caller_supplied_manifests_preserved(self) -> None:
        runner = _runner([_MANIFEST_POLICY])
        start_task(runner, "task-1", agent_id="agent-1")
        captured: dict[str, Any] = {}
        original = runner._engine.evaluate
        supplied = [ManifestRef(manifest_id=99, manifest_name="caller")]

        def _spy(intended: Behavior, context: EvalContext) -> Any:
            captured["manifests"] = context.manifests
            return original(intended, context)

        runner._engine.evaluate = _spy  # type: ignore[method-assign]
        ctx = EvalContext(agent_id="agent-1", manifests=supplied)
        runner.evaluate(_behavior(), ctx)

        assert captured["manifests"] == supplied
