# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""KyvvuRunner — I/O wrapper around the pure PolicyEngine.

The engine itself is zero-I/O. ``KyvvuRunner`` delegates platform traffic:

- **Policy fetch**: ``GET /api/v1/policies?agent_key=…`` on first use,
  refreshed when the TTL expires.
- **Batch log**: flushed to the configured exporter(s) when ``end_task()``
  is called. The destination is set by ``log_location`` / ``log_format``;
  skipped when logging is disabled (``log_location`` is ``None``/``"none"``).
- **Incident sink**: routed through the incident exporter when the engine
  returns ``Action.block`` or ``Action.warn``. The destination follows the
  same location + format model as traces (``incident_location`` /
  ``incident_format``, defaulting to the trace sink); the Kyvvu HTTP path is
  ``…/api/v1/incidents``. Skipped when the incident sink is disabled.

Design invariants
-----------------
- ``PolicyEngine`` (and everything below it) remains zero-I/O — no HTTP,
  no SQLAlchemy, no filesystem reads inside evaluation.
- ``PlatformClient`` owns policy HTTP requests and their disk-cache envelope.
- All HTTP errors are caught and logged; they never propagate to the caller.
  Without a usable policy set, the default fail mode blocks action steps.

Resilience features
-------------------
- **Fail-mode**: ``fail_mode="closed"`` blocks action steps when the policy
  source is unavailable (the default). Empty assigned sets and task-boundary
  markers are allowed.
- **Disk cache**: ``policy_cache_path`` writes policies to disk after
  each successful fetch; loads from disk on cold start if API is down.
- **Policy status**: ``policy_status()`` returns a
  :class:`~kyvvu_engine.schemas.PolicyStatus` with staleness, source,
  and the :class:`~kyvvu_engine.schemas.PolicyLoadState` the last load ended
  in. There is no "dropped policy": a policy that cannot be loaded raises
  :class:`~kyvvu_engine.errors.PolicyLoadError`.
- **Loud non-enforcement**: whenever the effective enforcing set is empty, one
  message goes to stderr naming which state it is. Once per process per distinct outcome — see
  ``signal_policy_state``.

Configuration is validated at construction
------------------------------------------
A runner that could never reach a policy source raises
:class:`~kyvvu_engine.io.exceptions.KyvvuConfigError` from ``__init__`` rather
than from the first ``evaluate()``. See
``KyvvuSettings.policy_source_kind``.

Thread safety
-------------
``KyvvuRunner`` is safe to use from multiple threads.  The underlying
``PolicyEngine`` uses a ``threading.Lock``; policy refresh uses
``threading.Lock`` as well; the first agent binding is atomic. A task lock
serializes preflights with their intent registration and recorded outcomes.
"""

from __future__ import annotations

import atexit
import logging
import os
import sys
import threading
import time
import warnings
from _thread import RLock as _RLock
from collections import OrderedDict
from collections.abc import Callable
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any
from uuid import uuid4
from weakref import WeakValueDictionary

from kyvvu_engine._decision import blocked_step, eval_record
from kyvvu_engine._identifiers import check_agent_id, check_task_id
from kyvvu_engine._ijson import to_ijson
from kyvvu_engine.aggregation import severity_effect
from kyvvu_engine.compat import (
    ClientUpgradeInfo,
    recorded_refusal,
    upgrade_message,
    warn_upgrade_required,
)
from kyvvu_engine.engine import CLOSED_TASK_LIMIT, PolicyEngine
from kyvvu_engine.errors import KyvvuClientUpgradeRequired, PolicyLoadError
from kyvvu_engine.io.disk_cache import read_policy_cache
from kyvvu_engine.io.disk_cache import served_agent_id_of as _served_agent_id_of
from kyvvu_engine.io.disk_cache import usable_agent_id as _usable_agent_id
from kyvvu_engine.io.dispatch import ReportDispatcher, ReportStatus
from kyvvu_engine.io.exceptions import (
    AgentBindingError,
    KyvvuBlockedError,
    KyvvuConfigError,
    TaskClosedError,
    TaskStateError,
)
from kyvvu_engine.io.exporters.http import HttpExporter
from kyvvu_engine.io.instance import resolve_instance_id
from kyvvu_engine.io.platform import PlatformClient, PolicyFetchError
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.io.step_builder import (
    _redact_details,
    _redact_metadata,
    build_step_dicts,
    utc_timestamp,
)
from kyvvu_engine.manifests import ManifestError, load_manifest_policies
from kyvvu_engine.schemas import (
    TASK_BOUNDARY_KINDS,
    Action,
    ActionKind,
    Behavior,
    EvalContext,
    EvalResult,
    PolicyLoadReport,
    PolicyLoadState,
    PolicyResult,
    PolicySourceKind,
    PolicyStatus,
    StaleCause,
)

if TYPE_CHECKING:
    from fastapi import FastAPI

logger = logging.getLogger(__name__)
# How many closed task ids (ended or evicted) a runner remembers, to refuse a
# write into them. Bounded: a very old id may be forgotten.
_CLOSED_TASK_LIMIT = CLOSED_TASK_LIMIT

#: Meta keys starting with this prefix are written by the engine and decorator integration only
#: (``kyvvu.eval``, ``kyvvu.manifests``); a caller may not supply them.
RESERVED_META_PREFIX = "kyvvu."


def _check_caller_meta(behavior: Behavior) -> None:
    """Refuse a caller-supplied ``meta`` key in the reserved ``kyvvu.`` namespace.

    Raises:
        ValueError: Naming the first reserved key found.
    """
    if not behavior.meta:
        return
    for key in behavior.meta:
        if key.startswith(RESERVED_META_PREFIX):
            raise ValueError(f"meta key {key!r} is reserved: keys starting with {RESERVED_META_PREFIX!r} are written by Kyvvu, not by callers")


# Shared runtime frames; adapters register their own framework prefixes.
_INTERNAL_PREFIXES = ("kyvvu", "kyvvu_engine", "asyncio", "concurrent", "threading")


def _is_internal_module(name: str) -> bool:
    """Whether a shared runtime or registered provider owns this frame."""
    from kyvvu_engine.compat import _is_registered_module

    return (any(name == p or name.startswith(p + ".") for p in _INTERNAL_PREFIXES)
            or _is_registered_module(name))


def _caller_stacklevel() -> int:
    """The ``warnings.warn`` ``stacklevel`` that names the first user-code frame.

    ``stacklevel=2`` in :meth:`KyvvuRunner.evaluate` names whoever called the
    runner, which is always decorator integration code (``kyvvu/integrations/_base.py``), so the
    ``UserWarning`` pointed at our source. This walks out of every frame that
    belongs to Kyvvu or to a framework calling it, and stops at the outermost
    frame when there is no user code (a worker thread, for example).

    Returns:
        A ``stacklevel`` for a ``warnings.warn`` call made in the function that
        called this one.
    """
    frame = sys._getframe(1)  # the function that will call warnings.warn
    level = 1
    while frame.f_back is not None:
        frame = frame.f_back
        level += 1
        if not _is_internal_module(str(frame.f_globals.get("__name__", ""))):
            return level
    return level


# ---------------------------------------------------------------------------
# Non-enforcement signalling
# ---------------------------------------------------------------------------

# Load outcomes already announced on stderr, as signature strings. Module-level
# rather than per-runner on purpose: the point of the signal is that a human
# reads it, and a process that builds several runners (a worker pool, a test
# session, an decorator integration client that is re-created per request) would otherwise repeat
# the same paragraph until it became scenery. A distinct outcome — a different
# state, or a different local-source error — is still announced.
_SIGNALLED_OUTCOMES: set[str] = set()
_SIGNAL_LOCK = threading.Lock()

# Upper bound on the ledger. A process that cycles through many distinct
# outcomes must not grow it without limit; when the cap is hit the ledger is
# cleared rather than frozen, because re-announcing an old outcome is a much
# smaller failure than going permanently silent about a new one.
_SIGNAL_LEDGER_MAX = 256


def _reset_policy_signals() -> None:
    """Forget which load outcomes have been announced.

    Two callers, for two reasons:

    - **Tests.** The once-per-process guard is process-global, which is what
      makes it useful in production and useless in a test session — the first
      test to trigger a signal would suppress it for every test after.
    - **A forked child** (see ``os.register_at_fork`` below). The child
      inherits a populated ledger describing announcements made in the parent,
      which nobody reading the child's stderr has seen.
    """
    with _SIGNAL_LOCK:
        _SIGNALLED_OUTCOMES.clear()


# A forked child inherits the parent's ledger and would stay silent about its
# own first matching outcome. Guarded because ``register_at_fork`` does not
# exist on every platform (notably Windows).
if hasattr(os, "register_at_fork"):  # pragma: no branch - platform dependent
    os.register_at_fork(after_in_child=_reset_policy_signals)


def announce_once(signature: str, message: str) -> None:
    """Print *message* on stderr at most once per process per *signature*.

    Shared by callers that need to announce a policy-source outcome once.
    Keeping the ledger here also gives them one reset path after a fork.

    Destination is stderr for policy load reporting's reason: this has to reach someone running
    ``python agent.py``, who has configured no logging handler and would never
    see a ``logger.warning``.

    Never raises. It is reachable from enforcement paths where an exception
    becomes an *allow* verdict, so a broken stderr must not turn the report of
    a governance gap into a governance gap.

    Args:
        signature: What makes this announcement distinct. Two different agents
            in the same process reporting the same condition are two problems,
            so identity belongs in here.
        message: The text to print.
    """
    try:
        with _SIGNAL_LOCK:
            if signature in _SIGNALLED_OUTCOMES:
                return
            if len(_SIGNALLED_OUTCOMES) >= _SIGNAL_LEDGER_MAX:
                _SIGNALLED_OUTCOMES.clear()
            _SIGNALLED_OUTCOMES.add(signature)
        print(message, file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 - must never break enforcement
        logger.debug("announce_once(): suppressed %r", exc)


def _derive_load_state(
    report: PolicyLoadReport,
    stale: bool,
    source_answered: bool,
) -> PolicyLoadState:
    """Overlay transport state on the engine's own load report.

    The engine knows what it was handed; only the runner knows whether the set
    in effect still matches its source. This merges the two into the single
    state a caller reads from
    :attr:`~kyvvu_engine.schemas.PolicyStatus.load_state`.

    Staleness is a property of **the load**, not of which source the set came
    from. Deriving it from ``source == "disk_cache"`` made ``stale_cache``
    reachable only on a cold start: the long-lived agent whose API has been
    down for a day keeps its in-memory set, never touches the disk, and would
    have reported a confident ``enforcing`` — which is the production shape of
    the very situation this state exists to name. So the loaders say whether
    what they left behind is stale, and this function only reads it.

    A successful empty answer is a policy set too. Retain it as
    ``stale_cache`` after an outage; only a source that never answered is
    ``unavailable``. An unusable set still reports its engine load failure.

    Args:
        report: The engine's :meth:`~kyvvu_engine.engine.PolicyEngine.load_report`.
        stale: Whether the set in effect is known not to match its source —
            the last fetch failed, or the disk cache exceeded its max age.
        source_answered: Whether the source has ever actually produced a set
            for this runner (a successful fetch, a readable cache, or an
            explicit :meth:`KyvvuRunner.load_policies`).

    Returns:
        The :class:`~kyvvu_engine.schemas.PolicyLoadState` for this runner.
    """
    if report.enforcing > 0:
        return PolicyLoadState.stale_cache if stale else PolicyLoadState.enforcing
    if report.state is PolicyLoadState.unavailable:
        return PolicyLoadState.unavailable
    if source_answered:
        return PolicyLoadState.stale_cache if stale else PolicyLoadState.none_configured
    return PolicyLoadState.unavailable


def _format_policy_signal(
    status: PolicyStatus,
    agent_key: str | None,
    local_source_error: str | None = None,
    upgrade_line: str | None = None,
    blocking: bool = False,
) -> str | None:
    """Compose the operator-facing signal for a load outcome, or ``None``.

    Two things are worth interrupting someone for, and both are the same
    defect wearing different clothes — a policy that is not being enforced:

    - **Nothing is enforced at all.** Said plainly, naming which
      :class:`~kyvvu_engine.schemas.PolicyLoadState` it is, because an unassigned
      agent and an unreachable source need different fixes. A set containing a
      policy that cannot be loaded is not this case: it raises
      :class:`~kyvvu_engine.errors.PolicyLoadError` instead of loading,
      so there is no partial set to announce.
    - **A configured local manifest could not be read**. This one earns
      stderr *even when something is still enforcing*, because the fallback is
      a degradation and a silent degradation is the failure mode this whole
      epic is about: the operator asked for a manifest plus inline policies and
      is getting only the inline policies.

    Nothing else earns stderr. A clean, fully enforcing load stays silent.

    Args:
        status: The runner's current :class:`~kyvvu_engine.schemas.PolicyStatus`.
        agent_key: The configured agent key, named in the message so the reader
            knows *whose* policies are missing.
        local_source_error: ``"<path>: <reason>"`` when the configured
            ``policy_file`` could not be read, else ``None``. Passed in rather
            than read off ``status`` so a filesystem path stays out of the
            ``/health`` response body.
        upgrade_line: The one-line upgrade notice when the platform refused
            this client as too old, else ``None``. Earns stderr even
            while the previous set keeps enforcing: the agent is governed by a
            set that will never be refreshed again until someone upgrades.
        blocking: ``True`` when the runner refuses every action step for want
            of policies (``fail_mode="closed"`` with nothing loaded). Such an
            agent is not ungoverned, and the message must not say it is.

    Returns:
        The message to print, or ``None`` when there is nothing to report.
    """
    state = status.load_state
    who = f" for agent_key={agent_key!r}" if agent_key else ""

    if status.policy_count == 0:
        consequence = (
            "Every action step is blocked until a policy set loads."
            if blocking
            else "Nothing is being enforced."
        )
        reason: str
        if local_source_error is not None:
            # Deliberately says nothing about fetching: nothing was fetched,
            # and an operator told "last fetch failed" goes looking for a
            # network problem instead of for their own path.
            reason = (
                f"state={state.value}: source=local: the configured manifest "
                f"could not be read{who}, and there was nothing to fall back "
                f"on. {consequence} Fix the path or the file: "
                f"{local_source_error}"
            )
        elif state is PolicyLoadState.none_configured:
            reason = (
                f"state=none_configured: the policy source has no policies"
                f"{who}. Nothing is being enforced because nothing has been "
                f"assigned — assign a manifest or create a policy."
            )
        elif upgrade_line is not None:
            reason = f"state={state.value}: {upgrade_line}"
        else:
            reason = (
                f"state={state.value}: policies could not be loaded "
                f"(source={status.source}, last fetch "
                f"{'succeeded' if status.last_fetch_succeeded else 'failed'})"
                f"{who}. {consequence}"
            )
        verdict = (
            "fail_mode=closed is BLOCKING every action step"
            if blocking
            else "this agent is UNGOVERNED"
        )
        return f"KYVVU: 0 policies in effect — {verdict}. {reason}"

    if local_source_error is not None:
        return (
            f"KYVVU: the configured manifest could not be read{who}, so "
            f"{status.policy_count} policies from another source "
            f"(source={status.source}) are enforcing in its place — this is "
            f"NOT the policy set that was configured (state={state.value}). "
            f"Fix the path or the file: {local_source_error}"
        )

    if upgrade_line is not None:
        return f"KYVVU: {upgrade_line} (state={state.value}, cause=client_upgrade_required{who})"

    return None


# Maps API policy-dict keys → EvalContext.ManifestRef field names.
# The API emits manifest_* prefixed keys; the engine's ManifestRef uses the
# shorter repo/path/sha/assigned_at/assigned_by names.
_MANIFEST_FIELD_MAP = {
    "manifest_name": "manifest_name",
    "manifest_repo": "repo",
    "manifest_path": "path",
    "manifest_sha": "sha",
    "manifest_assigned_at": "assigned_at",
    "manifest_assigned_by": "assigned_by",
}


def _derive_manifests(policies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Derive distinct manifest provenance records from raw policy dicts.

    One record per ``manifest_id``, in first-seen order. Policies without a
    ``manifest_id`` (hand-authored) are skipped, so a non-manifest policy set
    yields an empty list. The API emits ``manifest_*``-prefixed origin keys;
    they are remapped here to the :class:`~kyvvu_engine.schemas.ManifestRef`
    field names (repo/path/sha/assigned_at/assigned_by). Missing keys are
    simply omitted.

    **A policy with an unusable ``manifest_id`` is skipped, not fatal.** It
    used to be fatal by accident: ``manifest_id`` was used as a dict key
    without being checked, so a list or dict value raised ``TypeError:
    unhashable type`` out of the middle of a load. That is a provenance
    annotation on a policy the loader may have *already discarded* taking down
    the whole set — and in the caller that matters most (kyvvu-claude's
    ``PreToolUse`` hook, where any exception becomes an allow verdict) it
    silently disabled valid critical policies that were loading fine. Only an
    ``int`` is accepted, because that is what the API emits and what
    :class:`~kyvvu_engine.schemas.ManifestRef` declares; ``bool`` is rejected
    despite being an ``int`` subclass, since ``True`` as a manifest id is
    corruption rather than provenance.

    Args:
        policies: Raw policy dicts as fetched from the API or disk cache.

    Returns:
        List of manifest provenance dicts, one per distinct ``manifest_id``,
        keyed by ``ManifestRef`` field names. Entries whose ``manifest_id`` is
        absent or not an ``int`` are omitted.
    """
    seen: dict[int, dict[str, Any]] = {}
    for p in policies:
        if not isinstance(p, dict):
            continue
        manifest_id = p.get("manifest_id")
        if not isinstance(manifest_id, int) or isinstance(manifest_id, bool):
            if manifest_id is not None:
                logger.warning(
                    "Policy %r has an unusable manifest_id (%r): provenance skipped, the policy itself is unaffected.",
                    p.get("name", "<unnamed>"),
                    manifest_id,
                )
            continue
        if manifest_id in seen:
            continue
        record: dict[str, Any] = {"manifest_id": manifest_id}
        for src_key, dst_key in _MANIFEST_FIELD_MAP.items():
            if p.get(src_key) is not None:
                record[dst_key] = p[src_key]
        seen[manifest_id] = record
    return list(seen.values())


def _registration_block(result: EvalResult) -> EvalResult | None:
    """The block a registration evaluation imposes on every step, or ``None``.

    Built once per registration evaluation that blocks and handed to
    :meth:`KyvvuRunner.evaluate` for each refused ``step.*`` behavior, which
    records it like any other block. It names the registration policies whose
    violation decides the block (those whose severity alone blocks, or every
    violated one when a custom aggregator blocked without such a policy). Their
    ``violation_details`` are replaced by a pointer to the registration: the
    originals may quote registration metadata the caller asked not to store,
    and the registration incident already carries them.

    Args:
        result: A registration evaluation.

    Returns:
        A blocking :class:`~kyvvu_engine.schemas.EvalResult`, or ``None`` when
        *result* does not block.
    """
    if result.action != Action.block:
        return None
    violated = [p for p in result.policies if p.violated]
    deciding = [p for p in violated if severity_effect(p.severity) is Action.block] or violated
    return EvalResult(
        risk_score=result.risk_score,
        action=Action.block,
        policies=[
            p.model_copy(
                update={
                    "violation_details": {
                        "enforcement_point": "agent_registration",
                        "reason": ("the agent's registration violates this policy; every step is refused until the registration passes"),
                    },
                }
            )
            for p in deciding
        ],
    )


class _PrivateStep(Behavior):
    """An export-buffer snapshot already reduced to the metadata schema."""


def _retained_size(value: Any, limit: int) -> int:
    """Bound the traversal as well as retention; never serialize a large payload."""
    size = sys.getsizeof(value)
    if isinstance(value, Behavior):
        size += sys.getsizeof(value.__pydantic_fields_set__)
        size += sys.getsizeof(value.__pydantic_private__)
        value = value.__dict__
        size += sys.getsizeof(value)
    if isinstance(value, dict):
        for key, item in value.items():
            size += sys.getsizeof(key) + _retained_size(item, limit - size)
            if size > limit:
                break
    elif isinstance(value, (list, tuple)):
        for item in value:
            size += _retained_size(item, limit - size)
            if size > limit:
                break
    return size


class KyvvuRunner:
    """Add policy fetch, batch logging, and incident webhooks to the pure engine.

    Wraps :class:`~kyvvu_engine.engine.PolicyEngine`.

    One runner governs one agent: its first evaluation or record binds the
    agent ID, and another agent's calls raise ``KyvvuConfigError``.

    Quickstart::

        # From kwargs (test / script)
        runner = KyvvuRunner(api_url="http://localhost:8000", api_key="KvKey-...")

        # From a shared settings object
        settings = KyvvuSettings(api_url="...", api_key="...")
        runner = KyvvuRunner(settings=settings)

        # Pure env-var driven (production containers)
        runner = KyvvuRunner()

    Important: production deployments **must** call
    :meth:`sweep_stale_tasks` periodically (e.g. every 5 minutes from a
    background thread) to evict abandoned task buffers. Tasks that crash
    before ``end_task()`` is called will otherwise accumulate in memory
    indefinitely.

    Args:
        settings: Pre-built :class:`KyvvuSettings` object. When provided,
            keyword overrides are merged on top.
        **kwargs: Any ``KyvvuSettings`` field name may be passed to override
            individual settings (e.g. ``api_url``, ``api_key``, ``agent_key``).

    Raises:
        KyvvuConfigError: If the resolved settings name no policy source at
            all (see :meth:`KyvvuSettings.policy_source_kind`), or if an
            unknown keyword argument is passed. A runner that can never load a
            policy would enforce nothing, and that is a configuration mistake
            worth reporting where the configuration is supplied rather than on
            the first governed step.

    A runner needs **no credentials** when its policies are local::

        runner = KyvvuRunner(
            policy_file="my.yaml",
            log_location="none",
        )
    """

    @staticmethod
    def announce_once(signature: str, message: str) -> None:
        """Emit a warning once per process using the runner's warning ledger."""
        announce_once(signature, message)

    @staticmethod
    def create_app(
        *,
        agent_key: str | None = None,
        api_url: str | None = None,
        api_key: str | None = None,
        token: str | None = None,
        **settings_kwargs: Any,
    ) -> FastAPI:
        """Build the optional HTTP server with a shared runner in ``app.state``.

        Args:
            agent_key: Agent key for policy fetch.
            api_url: Kyvvu platform API URL.
            api_key: Bearer API key.
            token: Per-install bearer token required on every route.
            **settings_kwargs: Additional :class:`KyvvuSettings` overrides.
        """
        from kyvvu_engine.serve.app import create_app

        return create_app(
            agent_key=agent_key, api_url=api_url, api_key=api_key, token=token, **settings_kwargs
        )

    def __init__(
        self,
        settings: KyvvuSettings | None = None,
        *,
        platform: PlatformClient | None = None,
        **kwargs: Any,
    ) -> None:
        """Configure a runner, applying keyword overrides to its supplied settings."""
        if settings is None and platform is not None:
            settings = platform.settings

        # Apply any kwarg overrides on top of the provided (or env-loaded) settings.
        if kwargs:
            import dataclasses

            valid_fields = {f.name for f in dataclasses.fields(KyvvuSettings)}
            unknown = set(kwargs) - valid_fields
            if unknown:
                raise KyvvuConfigError(f"Unknown KyvvuRunner keyword arguments: {sorted(unknown)}. Valid settings: {sorted(valid_fields)}")
        if settings is None:
            settings = KyvvuSettings(explicit_fields=frozenset(kwargs), **kwargs)
        elif kwargs:
            settings = dataclasses.replace(settings, explicit_fields=settings.explicit_fields | frozenset(kwargs), **kwargs)

        if not settings.has_policy_source():
            missing = ", ".join(settings.missing_policy_source_settings())
            raise KyvvuConfigError(
                "KyvvuRunner has no policy source, so it could never enforce "
                "anything. Configure the Kyvvu API — "
                "api_url= / KV_API_URL, api_key= / KV_API_KEY and "
                "agent_key= / KV_AGENT_KEY — or a local policy source, which "
                "needs no credentials at all: a manifest YAML file "
                "(policy_file= / KV_POLICY_FILE) or an inline set "
                "(policies=[...], e.g. load_manifest_policies(path)). "
                "An on-disk policy cache written by an earlier fetch "
                "(policy_cache_path= / KV_POLICY_CACHE_PATH) also counts. "
                f"Missing: {missing}."
            )

        self._reject_an_unusable_sole_policy_file(settings)

        self._settings = settings
        self._platform = platform or (PlatformClient(settings) if settings.policy_source_kind() is PolicySourceKind.api else None)
        # Only an *implicit* "off" warns. A caller that names
        # ``sweep_enabled=False`` as a ``KyvvuRunner`` keyword (recorded in
        # ``explicit_fields``) has chosen it on purpose, typically for a
        # one-shot process such as ``kyvvu try`` or a kyvvu-claude hook, where
        # unbounded task memory is not a risk because the process exits. A
        # value that arrived from ``KV_SWEEP_ENABLED`` or a plain
        # ``KyvvuSettings(...)`` (the decorator integration's path) is what a long-lived agent
        # ends up with without anyone deciding it in code, so it still warns.
        if not settings.sweep_enabled and "sweep_enabled" not in settings.explicit_fields:
            logger.warning("Task sweep disabled: task memory is unbounded and expired tasks are never refused")
        self._engine = PolicyEngine()
        self._instance_id = self._platform.instance_id if self._platform is not None else resolve_instance_id(settings.instance_id)
        # The platform agent_id the policy set was served for, learned
        # from the policy fetch. While it is known, every call naming another
        # agent_id is refused: none of the agent's own policies would apply to
        # it. ``None`` for a local or cache-only source, and until the platform
        # first answers. Guarded by _agent_lock.
        self._served_agent_id: str | None = None
        self._agent_lock = threading.Lock()

        # Policy cache state
        self._policy_lock = threading.Lock()
        self._policies_loaded_at: float | None = None  # monotonic clock
        self._last_fetch_succeeded: bool = False
        self._last_fetch_wall: datetime | None = None  # wall-clock of last success
        self._last_attempt_wall: datetime | None = None  # wall-clock of last attempt
        # PolicySourceKind value the loaded set came from.
        self._policy_source: str = PolicySourceKind.none.value

        # Load bookkeeping for the non-enforcement signal. The
        # generation counter is bumped on every load so the signal can be
        # re-evaluated exactly once per load rather than on every evaluate().
        self._load_generation: int = 0
        self._signalled_generation: int = -1

        # Whether the set in effect is known not to match its source, and
        # whether the source has ever answered at all. Both are set by the
        # loaders and only read by ``_derive_load_state`` — staleness is a
        # property of the last load, not of which source it came from.
        self._policies_are_stale: bool = False
        self._source_answered: bool = False
        # Why the set is stale, while it is, and what the platform said
        # when it last refused this client as too old. Written beside
        # ``_policies_are_stale`` by the same loaders.
        self._stale_cause: StaleCause | None = None
        self._client_upgrade: ClientUpgradeInfo | None = None
        # Wall-clock instant the set in effect was obtained from its source,
        # for the upgrade warning ("still enforcing the policies fetched at").
        self._set_obtained_wall: datetime | None = None

        # Local policy source: when the configured ``policy_file`` last
        # failed to load, and why. The timestamp is a RETRY clock and
        # deliberately not ``_policies_loaded_at`` — a failing reload must not
        # replenish ``ttl_remaining_seconds`` and make a broken source look
        # freshly loaded. The reason reaches the operator on stderr, because a
        # ``logger.error`` needs a handler that ``python agent.py`` has not
        # configured, which is the whole reason policy load reporting chose stderr.
        self._local_probe_failed_at: float | None = None
        self._local_source_error: str | None = None

        # Manifest provenance: distinct manifest origin records derived
        # from the loaded policy set, attached to meta["kyvvu.manifests"] on
        # task.start. Guarded by _policy_lock.
        self._manifests: list[dict[str, Any]] = []

        # The registration last evaluated: the payload and context the
        # client last sent to evaluate_registration(), the digest of the
        # agent_registration policies it was evaluated against, the load
        # generation last checked against that digest, and the blocking
        # result when the evaluation blocked. A policy load whose
        # registration digest differs re-evaluates the held payload, so a
        # manifest assigned to a running agent applies without
        # re-registration. Guarded by _registration_lock, which is taken
        # before _policy_lock and never while holding it.
        self._registration_lock = threading.Lock()
        self._registration: tuple[dict[str, Any], EvalContext] | None = None
        self._registration_digest: str | None = None
        self._registration_generation: int = -1
        self._registration_block: EvalResult | None = None

        # Background policy refresh thread — started on first fetch,
        # keeps pinging the API every policy_ttl_seconds even when no
        # evaluate() calls happen (required for billing heartbeat).
        self._refresh_thread: threading.Thread | None = None
        self._refresh_stop = threading.Event()

        # Background task sweeper thread — started on first task activity.
        self._sweep_thread: threading.Thread | None = None

        # Per-task step buffer: task_id → list[Behavior] (completed steps).
        # _task_created_at tracks last activity for abandoned-task eviction.
        self._task_buffers: dict[str, list[Behavior]] = {}
        self._task_created_at: dict[str, float] = {}  # task_id → monotonic time
        # Closed task ids (bounded LRU) → "ended" or "expired". A write into
        # one is refused: the same id must never start a second record.
        self._closed_tasks: OrderedDict[str, str] = OrderedDict()
        # Tasks whose task.start this runner has recorded (or restored with
        # restore_task) and not yet closed.
        self._started_tasks: set[str] = set()
        # Open tasks whose task.end / task.error is recorded: only end_task()
        # may follow.
        self._closing_tasks: set[str] = set()
        # Tasks opened by restore_task(): their earlier steps were exported by
        # another process, so this runner does not hold the chain head and its
        # export is sent without hashes for the platform to chain.
        self._restored_tasks: set[str] = set()
        self._buffer_lock = threading.Lock()

        # Stash eval results for attachment in record(), keyed by
        # (task_id, action_id): action_id is unique per task only.
        self._eval_results: dict[tuple[str, str], EvalResult] = {}
        self._eval_results_lock = threading.Lock()

        # Keep a lock alive while any thread is using or waiting for it. Weak
        # values avoid retaining task IDs after their last operation finishes.
        self._task_locks: WeakValueDictionary[str, _RLock] = WeakValueDictionary()
        self._task_locks_guard = threading.Lock()

        # Build exporters from settings
        from kyvvu_engine.io.exporters import (
            Exporter,
            IncidentExporter,
            build_exporter_from_settings,
            build_incident_exporter_from_settings,
        )

        self._exporters: list[Exporter] = build_exporter_from_settings(settings, self._instance_id, self._platform)

        # Build the incident exporter once (None when the incident sink is
        # disabled). The incident sink defaults to the trace sink.
        self._incident_exporter: IncidentExporter | None = build_incident_exporter_from_settings(settings, self._instance_id, self._platform)

        # Outbound reports (incident POSTs, trace flushes) are sent by one
        # worker thread from one bounded queue, so neither evaluate() nor
        # end_task() waits on the network. The worker starts on the
        # first report that needs it.
        self._dispatcher = ReportDispatcher(settings.report_queue_size)
        self._raw_report_lock = threading.Lock()
        self._raw_report_bytes = 0
        self._buffer_raw_bytes: dict[str, int] = {}
        self._exit_flush_hook: Any = None

        # Emit auth warning to stderr at most once per session.
        self._auth_warning_emitted: bool = False

    # ------------------------------------------------------------------
    # Public properties
    # ------------------------------------------------------------------

    @property
    def settings(self) -> KyvvuSettings:
        """The resolved settings for this runner instance."""
        return self._settings

    @staticmethod
    def _reject_an_unusable_sole_policy_file(settings: KyvvuSettings) -> None:
        """Refuse construction when ``policy_file`` is the only source and is broken.

        The one place a local-source failure is judged **at the boundary**
        rather than degraded on the evaluate path. A typo, a directory, an
        unreadable file, malformed YAML and a file that is not a manifest at
        all are every one of them knowable when the configuration is supplied,
        and a static configuration error belongs there —
        not on the first governed step, and not as a silent "0 policies in
        effect".

        Three conditions, all necessary:

        - ``policy_file`` is set. An inline-only ``policies=`` list needs no
          filesystem check.
        - It is the resolved source. With API credentials present the API wins
          and the file is not consulted, so failing on it would refuse a
          configuration that never reads it.
        - **Nothing else could serve.** An inline ``policies`` list or a
          configured ``policy_cache_path`` is a fallback, and a runner that can
          degrade should degrade loudly rather than refuse to exist — which is
          what :meth:`_degrade_from_unusable_local_source` does.

        This is I/O, so it deliberately lives here and **not** in
        :meth:`KyvvuSettings.policy_source_kind`, which judges configuration
        without touching the filesystem. The distinction that makes the I/O
        legitimate here: a manifest is *input the operator supplied*, so its
        absence is a mistake now, whereas ``policy_cache_path`` names a file a
        future fetch will *write*, so its absence is ordinary first-run state.

        kyvvu-claude never sets ``policy_file``, so this check cannot reach the
        hook path where an exception would become an *allow*.

        Args:
            settings: The fully resolved settings, before anything is built.

        Raises:
            KyvvuConfigError: Naming the path, the reason, and both the kwarg
                and the environment variable.
        """
        file_list = settings.policy_file.strip()
        if not file_list:
            return
        if settings.policy_source_kind() is not PolicySourceKind.local:
            return
        if settings.policies is not None or settings.policy_cache_path.strip():
            return
        try:
            load_manifest_policies(file_list)
        except ManifestError as exc:
            raise KyvvuConfigError(
                "KyvvuRunner's only policy source is the manifest file "
                f"{file_list!r} (policy_file= / KV_POLICY_FILE), and it cannot "
                "be loaded, so this runner could never enforce anything. "
                f"{exc} "
                "Fix the path or the file — or configure a fallback (an inline "
                "policies=[...] set, or policy_cache_path= / "
                "KV_POLICY_CACHE_PATH), which is degraded to instead of "
                "refused."
            ) from exc

    @property
    def instance_id(self) -> str:
        """The resolved instance identifier for this runner."""
        return self._instance_id

    def policy_status(self) -> PolicyStatus:
        """Return the current status of the policy cache.

        Returns:
            :class:`~kyvvu_engine.schemas.PolicyStatus` with policy count,
            fetch timestamps, staleness, source, and TTL info.
        """
        # The governed agent is read first, before _policy_lock is taken.
        with self._agent_lock:
            agent_id = self._served_agent_id or self._engine.agent_id
        # ONE snapshot, taken under ONE lock acquisition — the engine report
        # included. Reading the transport fields and then the engine report
        # separately is how a status ends up pairing ``policies_offered=0``
        # with ``policy_count=4000``, which is precisely the pairing callers
        # are told to read as meaningful.
        with self._policy_lock:
            loaded_at = self._policies_loaded_at
            succeeded = self._last_fetch_succeeded
            fetch_wall = self._last_fetch_wall
            attempt_wall = self._last_attempt_wall
            source = self._policy_source
            policies_stale = self._policies_are_stale
            source_answered = self._source_answered
            stale_cause = self._stale_cause if policies_stale else None
            client_upgrade = self._client_upgrade
            report = self._engine.load_report()
            applicable = None if agent_id is None else self._engine.applicable_policy_count(agent_id)
        with self._registration_lock:
            registration_block = self._registration_block

        ttl = self._settings.policy_ttl_seconds
        if loaded_at is not None:
            remaining = max(0.0, ttl - (time.monotonic() - loaded_at))
        else:
            remaining = 0.0

        # ``loaded`` and ``stale`` keep their exact legacy derivations for
        # the API and disk-cache sources: both are consumed by kyvvu-serve's
        # /health. ``load_state`` is the field that answers "is this set
        # current?"; ``stale`` answers the narrower "did a refresh fail AND has
        # the set outlived its TTL?".
        #
        # A healthy **local** source needs the one extra clause. Nothing
        # is ever fetched on that path, so ``_last_fetch_succeeded`` stays
        # False forever and the legacy expression would report a perfectly
        # good offline server as ``stale`` the moment its first TTL window
        # elapsed — a lie of exactly the kind this epic exists to remove. The
        # local equivalent of "the refresh succeeded" is "the source answered
        # and what it gave us is current", which is what is added here. The
        # other two sources cannot reach this clause, so their derivation is
        # bit-identical.
        refresh_ok = succeeded or (source == PolicySourceKind.local.value and source_answered and not policies_stale)
        loaded = loaded_at is not None and report.enforcing > 0
        stale = loaded_at is not None and not refresh_ok and (time.monotonic() - loaded_at) > ttl

        return PolicyStatus(
            loaded=loaded,
            last_success=fetch_wall,
            last_attempt=attempt_wall,
            policy_count=report.enforcing,
            stale=stale,
            source=source,
            last_fetch_at=fetch_wall,
            last_fetch_succeeded=succeeded,
            instance_id=self._instance_id,
            ttl_remaining_seconds=remaining,
            load_state=_derive_load_state(report, policies_stale, source_answered),
            policies_offered=report.offered,
            registration_blocked_by=([] if registration_block is None else [p.name for p in registration_block.policies]),
            stale_cause=stale_cause,
            client_upgrade=None if client_upgrade is None else client_upgrade.as_dict(),
            agent_id=agent_id,
            applicable_policy_count=applicable,
        )

    def load_report(self) -> PolicyLoadReport:
        """Return the engine's report for the most recent policy load.

        The transport-aware view is :meth:`policy_status`, whose ``load_state``
        can also say ``stale_cache``; this is the engine's own accounting of
        offered / enforced.
        """
        return self._engine.load_report()

    def _after_failed_fetch(self) -> str:
        """What a failed policy fetch leaves in effect, for the warning it logs.

        The message used to say "Using cached policies" unconditionally, which
        is false on a cold start: there is no cache, and nothing is enforced.
        """
        count = self.policy_count()
        if count:
            return f"Keeping the {count} policies already in effect (will retry after TTL)."
        return "No policies are loaded yet; an on-disk cache or the bundled fallback, if there is one, applies next (will retry after TTL)."

    def policy_count(self) -> int:
        """Return the number of policies currently being enforced.

        The public equivalent of ``runner._engine.policy_count()``. Zero means
        this runner is enforcing nothing; :meth:`policy_status` says why.
        """
        return int(self._engine.policy_count())

    def counts_by_enforcement_point(self) -> dict[str, int]:
        """Return the enforced policy count per enforcement point.

        ``policy_count()`` says how much is loaded; this says how much of it
        applies to a running agent. A set that is entirely
        ``agent_registration`` is checked once and governs nothing thereafter,
        and a single total cannot report that -- which is how a diagnostic ends
        up printing "1 policy in effect (enforcing)" about an agent that
        enforces nothing at every step it takes.

        Returns:
            Mapping of ``enforcement_point`` to policy count; points with no
            policies are absent.
        """
        return dict(self._engine.counts_by_enforcement_point())

    def load_policies(
        self,
        policies: list[dict[str, Any]],
        *,
        source: PolicySourceKind = PolicySourceKind.disk_cache,
        stale: bool = False,
        stale_cause: StaleCause | None = None,
        served_agent_id: str | None = None,
    ) -> PolicyStatus:
        """Load *policies* into the engine as if a fetch had produced them.

        For callers that obtain policies themselves — a hook process reading
        its own on-disk cache, a test, an embedder with a bespoke transport —
        and would otherwise have to reach into ``runner._engine`` and set
        ``runner._policies_loaded_at`` by hand. It performs the whole
        bookkeeping a fetch does: loads the set, derives manifest provenance,
        marks the cache fresh, records the source, and announces the outcome if
        it is worth announcing.

        The set is treated as **current** unless the caller says otherwise. A
        caller passing a set it just obtained is asserting that this is what
        the source says, so ``load_policies([p])`` reports ``enforcing`` and
        ``load_policies([])`` reports ``none_configured`` — not ``stale_cache``
        and ``unavailable``. Reporting a freshly refreshed set as stale would
        make the idiom this class documents (``refuse to run unless
        load_state is enforcing``) refuse a perfectly governed session.

        It deliberately does **not** touch ``last_fetch_succeeded``: nothing
        was fetched, so the fetch state stays whatever the last real attempt
        left it as.

        Args:
            policies: Raw policy dicts in the shape the API returns.
            source: Where the caller got them from, recorded as
                :attr:`~kyvvu_engine.schemas.PolicyStatus.source`.
            stale: Pass ``True`` when the caller knows the set is older than
                its source — a cache it could not refresh, for instance. The
                reported state then becomes ``stale_cache``.
            stale_cause: Why it is stale, reported as
                :attr:`~kyvvu_engine.schemas.PolicyStatus.stale_cause`;
                ``caller_marked`` when ``stale`` is set without one. Ignored
                when ``stale`` is ``False``.
            served_agent_id: The platform ``agent_id`` the set was served for,
                when the caller knows it -- a hook process reading a cache that
                recorded the ``X-Kyvvu-Agent-Id`` of the fetch that wrote it,
                say. The runner then binds to it exactly as its own
                fetch would have: any other ``agent_id`` is refused with
                :class:`AgentBindingError`, rather than evaluated against a set
                none of whose agent-specific policies apply to it. ``None``,
                the default, leaves the binding as it is.

        Returns:
            The resulting :class:`~kyvvu_engine.schemas.PolicyStatus`.

        Raises:
            ValueError: If *served_agent_id* is given and is not a non-empty
                ``agent_id`` in the identifier grammar. Nothing is loaded.
            PolicyLoadError: If the engine refuses the set. Nothing is
                loaded.
        """
        served: str | None = None
        if served_agent_id is not None:
            served = _usable_agent_id(served_agent_id)
            if served is None:
                raise ValueError(f"served_agent_id must be a non-empty agent_id ([A-Za-z0-9._:-], 1-255 characters); got {served_agent_id!r}")
        with self._policy_lock:
            self._engine.load_policies(policies)
            self._manifests = _derive_manifests(policies)
            self._policies_loaded_at = time.monotonic()
            self._policy_source = source.value
            self._policies_are_stale = stale
            self._stale_cause = (stale_cause or StaleCause.caller_marked) if stale else None
            if not stale:
                self._set_obtained_wall = datetime.now(timezone.utc)
            self._source_answered = True
            self._load_generation += 1
        # Before the announcement, so it names the agent the set governs.
        self._learn_served_agent_id(served)
        self.signal_policy_state()
        self._reevaluate_registration_if_changed()
        return self.policy_status()

    def ensure_policies(self, *, raise_on_not_found: bool = False) -> PolicyStatus:
        """Load or refresh the policy set through the configured source.

        The public form of the runner's own lazy-load step. It dispatches on
        :meth:`KyvvuSettings.policy_source_kind`, so it works for a cache-only
        configuration where :meth:`fetch_policies` would raise, and it respects
        the TTL: calling it repeatedly is cheap.

        Callers that want to know at *startup* whether anything will be
        enforced should call this rather than :meth:`fetch_policies`, which is
        the API transport primitive and nothing more.

        Returns:
            The resulting :class:`~kyvvu_engine.schemas.PolicyStatus`.

        Raises:
            KyvvuConfigError: Only from the API path, and only when the API is
                the configured source but its credentials are incomplete.
        """
        self._ensure_policies(raise_on_not_found=raise_on_not_found)
        return self.policy_status()

    def signal_policy_state(self) -> None:
        """Announce the current load outcome on stderr, at most once.

        Public because a caller that loads policies through its own transport
        (``kyvvu-serve`` at boot, kyvvu-claude's hooks) should be able to make
        the same announcement without reaching into the runner. Idempotent and
        cheap: safe to call whenever a caller thinks the state may have moved.

        Guarded twice, for two different reasons:

        - Per runner, by load generation, so this is cheap to call from the
          evaluate path: an unchanged policy set is never re-examined.
        - Per process, by outcome signature, so several reloads with the same
          result do not repeat one paragraph until it stops being read. The
          signature includes the ``agent_key`` and the source as well as the
          state and counts, because two *different* agents
          both reporting ``none_configured`` — the default state of every new
          account, which is the case this signal exists for — are two
          ungoverned agents, not one repeated message.

        Destination is stderr, matching the one-time auth hint in
        :class:`~kyvvu_engine.io.exporters.http.HttpExporter`: this has to
        reach someone running ``python agent.py``, who has configured no
        logging handler and would never see a ``logger.warning``.

        **This method cannot raise.** It is reached from ``evaluate()`` via
        :meth:`_ensure_policies`, and one of its callers (kyvvu-claude's
        PreToolUse hook) converts any exception on that path into an *allow*
        verdict. An unwritable stderr — a closed fd, or a ``BrokenPipeError``
        when a hook subprocess's parent has gone away — would therefore let the
        report of non-enforcement *cause* non-enforcement, blocking a step that
        a perfectly valid policy was about to block. Everything below is
        wrapped: a failure to announce degrades to a ``logger.debug`` and never
        to a second write on the same broken sink.
        """
        try:
            self._signal_policy_state_unguarded()
        except Exception as exc:  # noqa: BLE001 - must never break enforcement
            logger.debug("signal_policy_state(): suppressed %r", exc)

    def _signal_policy_state_unguarded(self) -> None:
        """The body of :meth:`signal_policy_state`, which owns the try/except."""
        with self._policy_lock:
            generation = self._load_generation
            if generation == self._signalled_generation:
                return
            self._signalled_generation = generation

        status = self.policy_status()
        agent_key = self._settings.agent_key
        with self._policy_lock:
            local_source_error = self._local_source_error
        with self._policy_lock:
            upgrade = None
            if status.stale_cause is StaleCause.client_upgrade_required:
                # A caller that loaded a set recorded as refused (a hook
                # reading its cache) has no refusal of its own to quote; it
                # still names the refusal rather than a generic failure.
                upgrade = self._client_upgrade or recorded_refusal()
            obtained = self._set_obtained_wall if status.policy_count else None
        upgrade_line = None if upgrade is None else upgrade_message(upgrade, obtained, enforcing=status.policy_count, source=status.source)
        blocking = self._blocks_without_policies(status.load_state)
        message = _format_policy_signal(status, agent_key, local_source_error, upgrade_line, blocking)
        if message is None:
            return

        signature = "|".join(
            [
                agent_key or "<no-agent-key>",
                status.source,
                status.load_state.value,
                str(status.policy_count),
                str(status.policies_offered),
                local_source_error or "",
                status.stale_cause.value if status.stale_cause else "",
                "blocking" if blocking else "",
            ]
        )
        announce_once(signature, message)

    def _blocks_without_policies(self, state: PolicyLoadState) -> bool:
        """Whether action steps are refused because no policy set is usable.

        The one place that decision lives: :meth:`evaluate` blocks on it and
        :meth:`signal_policy_state` words its message by it, so the signal can
        never call a blocking runner ungoverned.
        """
        return self._settings.fail_mode == "closed" and state is PolicyLoadState.unavailable

    # ------------------------------------------------------------------
    # Policy management
    # ------------------------------------------------------------------

    def fetch_policies(
        self,
        *,
        raise_on_not_found: bool = False,
        platform: PlatformClient | None = None,
    ) -> bool:
        """Fetch and apply a policy set, returning whether its cache persisted.

        ``platform`` optionally supplies a request-scoped platform client. A
        resident integration can use it to meter one background request as its
        session without swapping the runner's shared transport or holding a
        runner-ownership lock across network I/O. The fetched set is still
        applied under this runner's normal internal policy lock.
        """
        if not self._settings.agent_key:
            raise KyvvuConfigError("agent_key is required to fetch policies. Set KV_AGENT_KEY or pass agent_key=... to KyvvuRunner.")
        if not self._settings.api_key:
            raise KyvvuConfigError("api_key is required to fetch policies. Set KV_API_KEY or pass api_key=... to KyvvuRunner.")
        source = platform or self._platform
        if source is None:
            raise KyvvuConfigError("A platform connection is required to fetch policies")
        now_wall = datetime.now(timezone.utc)
        try:
            fetched = source.fetch_policies()
        except KyvvuClientUpgradeRequired as exc:
            self._refused_as_too_old(exc.info, now_wall)
        except PolicyLoadError:
            with self._policy_lock:
                self._last_fetch_succeeded = False
                self._last_attempt_wall = now_wall
                self._policies_are_stale = True
                self._stale_cause = StaleCause.set_refused
            raise
        except PolicyFetchError as exc:
            if raise_on_not_found and exc.status_code == 404:
                raise PolicyFetchError(
                    f"{exc}. Register this agent with --profile before serving.",
                    404,
                ) from exc
            logger.warning("%s. %s", exc, self._after_failed_fetch())
            with self._policy_lock:
                self._policies_loaded_at = time.monotonic()
                self._last_fetch_succeeded = False
                self._last_attempt_wall = now_wall
                self._policies_are_stale = True
                self._stale_cause = StaleCause.fetch_failed
            return False
        # The connection already applied the response to shared settings. Do
        # not timestamp and apply it again over a registration that arrived later.
        if source.settings is not self._settings:
            self._settings.apply_platform_log_payloads(fetched.log_payloads, observed_at=now_wall.timestamp())
        policies = fetched.policies
        with self._policy_lock:
            try:
                self._engine.load_policies(policies)
            except PolicyLoadError:
                # The API answered, with a set this engine refuses (an
                # unknown rule_type from a newer platform, say). The engine
                # kept whatever it had; what it has no longer matches the
                # source, so say so, then raise. A cold start surfaces
                # the error to the caller; the background ``_refresh_loop``
                # catches it, logs it and keeps enforcing the previous set.
                self._last_fetch_succeeded = False
                self._last_attempt_wall = now_wall
                self._policies_are_stale = True
                self._stale_cause = StaleCause.set_refused
                raise
            self._manifests = _derive_manifests(policies)
            self._policies_loaded_at = time.monotonic()
            self._last_fetch_succeeded = True
            self._last_fetch_wall = now_wall
            self._last_attempt_wall = now_wall
            self._policy_source = PolicySourceKind.api.value
            self._policies_are_stale = False
            self._stale_cause = None
            self._client_upgrade = None
            self._set_obtained_wall = now_wall
            self._source_answered = True
            self._load_generation += 1

        logger.info("Policies loaded: %d policies for agent_key=%r", len(policies), self._settings.agent_key)

        # Which agent the platform served this set for: its header,
        # else what the policies themselves name. Neither (an older platform
        # serving only workspace-wide policies) leaves the runner as it was,
        # which is harmless: every policy in such a set applies to any agent.
        self._learn_served_agent_id(fetched.agent_id)
        return fetched.persisted

    def _refused_as_too_old(self, info: ClientUpgradeInfo, now_wall: datetime) -> None:
        """Record the platform's ``client_upgrade_required`` and raise it.

        Nothing is loaded and nothing already in effect is touched; the set in
        effect is marked stale with ``client_upgrade_required`` as its cause,
        and the load generation moves so the stderr signal re-examines it.
        Whether the refusal reaches the caller is decided by
        :meth:`_keep_last_good_set`, not here.

        Args:
            info: What the platform said.
            now_wall: When the fetch was attempted.

        Raises:
            KyvvuClientUpgradeRequired: Always.
        """
        with self._policy_lock:
            self._last_fetch_succeeded = False
            self._last_attempt_wall = now_wall
            self._policies_are_stale = True
            self._stale_cause = StaleCause.client_upgrade_required
            self._client_upgrade = info
            self._load_generation += 1
            held = self._source_answered
            obtained = self._set_obtained_wall
            source = self._policy_source
        # On a cold start nothing is held YET: the caller may still fall back
        # on a disk cache or an inline set (_keep_last_good_set), and then
        # says so itself. This message reaches a person only when it does not.
        raise KyvvuClientUpgradeRequired(
            upgrade_message(
                info,
                obtained if held else None,
                enforcing=self.policy_count() if held else 0,
                source=source,
            ),
            info,
        )

    def _load_configured_set_on_cold_refusal(self, exc: PolicyLoadError) -> bool:
        """Load the set a cold start may keep after a refusal, if there is one.

        See :meth:`_keep_last_good_set` for which sets qualify. Loads nothing
        unless the set is non-empty, so a refusal that is not absorbed leaves
        the runner exactly as unanswered as it was -- the next attempt is still
        a cold start, and raises again rather than finding an empty set
        "already in memory".

        Args:
            exc: The refusal, for the operator-facing reason.

        Returns:
            Whether a non-empty set is now in effect.
        """
        s = self._settings
        if s.policy_cache_path:
            self._try_disk_cache_fallback(
                require_nonempty=True,
                reason=(
                    "the platform refused this client as too old"
                    if isinstance(exc, KyvvuClientUpgradeRequired)
                    else "the platform's policy set could not be loaded"
                ),
            )
        if self.policy_count() == 0 and s.policies and "policies" in s.explicit_fields:
            self._try_inline_fallback()
        return self.policy_count() > 0

    def _keep_last_good_set(self, exc: PolicyLoadError) -> bool:
        """Keep enforcing the last validated set after a refused fetch.

        **The one place a refused policy load is tolerated**, shared by
        the background refresh and the cold-start load in
        :meth:`_ensure_policies`. The new set is refused whole and the
        old set is kept whole: nothing is merged, nothing is partly loaded.

        "The old set" is, on a running agent, the one in memory -- whatever the
        source last answered. On a **cold start** there is none, and only a
        set that is both genuinely loaded and non-empty, and that the operator
        configured, is kept:

        - the on-disk policy cache (``policy_cache_path``), when it holds at
          least one policy -- the agent's own last answer from the platform,
          which is what lets an agent restarted after its platform moved on
          keep enforcing what it last fetched;
        - otherwise an inline ``policies=`` set, when it is non-empty and was
          passed **by name** (``"policies" in settings.explicit_fields``). Only explicitly configured inline policies qualify for this engine-level
          recovery path. Integrations in platform mode never supply an inline
          example set.

        An empty cache or nothing at all is not kept: the
        method loads nothing and returns ``False``, and the caller raises.
        Never ungoverned, and never quietly governed by something else.

        Args:
            exc: The refusal: a :class:`PolicyLoadError`, or its subclass
                :class:`KyvvuClientUpgradeRequired`.

        Returns:
            ``True`` when a set is in effect and the refusal was absorbed.
        """
        with self._policy_lock:
            held = self._source_answered
        if not held:
            held = self._load_configured_set_on_cold_refusal(exc)
        if not held:
            return False

        with self._policy_lock:
            # Throttle the retry to one per TTL window, exactly as a network
            # failure does; without it every evaluate() would re-fetch.
            self._policies_loaded_at = time.monotonic()
            obtained = self._set_obtained_wall
            source = self._policy_source
        if isinstance(exc, KyvvuClientUpgradeRequired):
            warn_upgrade_required(
                upgrade_message(exc.info, obtained, enforcing=self.policy_count(), source=source),
                signature=f"policy|{self._settings.agent_key}|{exc.info.min_engine_version}",
            )
        else:
            logger.warning(
                "The platform's policy set was refused and nothing from it was loaded; still enforcing the %d policies already in effect: %s",
                self.policy_count(),
                exc,
            )
        return True

    def _start_refresh_thread(self) -> None:
        """Start the background policy refresh thread (idempotent)."""
        if self._refresh_thread is not None:
            return
        self._refresh_thread = threading.Thread(
            target=self._refresh_loop,
            name="kyvvu-policy-refresh",
            daemon=True,
        )
        self._refresh_thread.start()
        logger.debug("Background policy refresh thread started (interval=%ds)", self._settings.policy_ttl_seconds)

    def _refresh_loop(self) -> None:
        """Sleep for policy_ttl_seconds, then re-fetch. Runs until stop is set."""
        while not self._refresh_stop.wait(timeout=self._settings.policy_ttl_seconds):
            logger.debug("_refresh_loop(): TTL expired — re-fetching policies")
            try:
                self.fetch_policies()
            except PolicyLoadError as exc:
                # A refused load, or the platform refusing this client
                # as too old: _keep_last_good_set is the one place that
                # tolerates it, and the previous, already validated set keeps
                # enforcing.
                if not self._keep_last_good_set(exc):
                    logger.warning("_refresh_loop(): fetch_policies() error: %s", exc)
            except Exception as exc:
                logger.warning("_refresh_loop(): fetch_policies() error: %s", exc)
            # Apply a changed set of registration policies to the registration
            # already held. It cannot raise; it is guarded anyway,
            # because an exception here would end the refresh thread.
            try:
                self._reevaluate_registration_if_changed()
            except Exception as exc:  # noqa: BLE001 - the loop must survive
                logger.warning("_refresh_loop(): registration re-evaluation error: %s", exc)

    def _start_sweep_thread(self) -> None:
        """Start the background task sweeper thread (idempotent).

        The sweeper periodically calls :meth:`sweep_stale_tasks` to evict
        abandoned tasks idle beyond ``task_max_age_seconds``.
        Disabled when ``sweep_enabled`` is ``False``.
        """
        if not self._settings.sweep_enabled:
            return
        if self._sweep_thread is not None:
            return
        self._sweep_thread = threading.Thread(
            target=self._sweep_loop,
            name="kyvvu-task-sweeper",
            daemon=True,
        )
        self._sweep_thread.start()
        logger.debug(
            "Background task sweeper thread started (interval=%ds)",
            self._settings.sweep_interval_seconds,
        )

    def _sweep_loop(self) -> None:
        """Periodically evict stale tasks. Runs until stop is set."""
        while not self._refresh_stop.wait(timeout=self._settings.sweep_interval_seconds):
            try:
                count = self.sweep_stale_tasks()
                if count > 0:
                    logger.info("sweep_loop: evicted %d stale task(s)", count)
            except Exception as exc:
                logger.warning("sweep_loop: error: %s", exc)

    def stop(self) -> None:
        """Stop background threads, export open tasks and shut down exporters.

        Every task still open is evicted as the sweeper would, with a
        ``task.idle`` whose ``properties.task.reason`` is ``"shutdown"``, and
        its recorded steps are delivered before the exporters shut down.

        Safe to call multiple times or before the threads have started.
        """
        self._settings._wake_payloads_resolution()
        self._refresh_stop.set()
        if self._refresh_thread is not None:
            self._refresh_thread.join(timeout=5)
            self._refresh_thread = None
        if self._sweep_thread is not None:
            self._sweep_thread.join(timeout=5)
            self._sweep_thread = None
        # A stopping runner stops tracking every task still open: hand their
        # recorded steps to the exporters now, so the dispatcher drain below
        # delivers them. Otherwise a server stopped mid-task (SIGTERM, idle
        # exit) loses the steps of every task that never reached end_task().
        self._evict_tasks(-1, idle_reason="shutdown", flush=True)
        # Deliver what is queued before the sinks are shut down underneath
        # the worker. The deadline covers one in-flight request too: the
        # report worker may be blocked inside a slow HTTP POST whose own
        # timeout is ``http_timeout_seconds``, and abandoning the queue
        # before that request can finish would drop the batch it is about
        # to hand back and every batch queued behind it. The budget is the
        # exit drain plus one full request timeout.
        self._dispatcher.stop(
            timeout=self._settings.report_exit_flush_seconds
            + self._settings.http_timeout_seconds
        )
        if self._exit_flush_hook is not None:
            atexit.unregister(self._exit_flush_hook)
            self._exit_flush_hook = None
        for exporter in self._exporters:
            try:
                exporter.shutdown()
            except Exception as exc:
                logger.warning("Exporter %s shutdown error: %s", type(exporter).__name__, exc)
        if self._incident_exporter is not None:
            try:
                self._incident_exporter.shutdown()
            except Exception as exc:
                logger.warning(
                    "Incident exporter %s shutdown error: %s",
                    type(self._incident_exporter).__name__,
                    exc,
                )

    def _ensure_policies(
        self,
        *,
        reevaluate_registration: bool = True,
        raise_on_not_found: bool = False,
    ) -> None:
        """Load or refresh policies if the TTL has expired.

        Dispatches on the **configured** policy source
        (:meth:`KyvvuSettings.policy_source_kind`):

        - ``api`` — fetch, then fall back if this was a cold start and the
          fetch failed: first to the disk cache (the agent's own last known
          answer from the API, so the more specific of the two), then to the
          inline ``policies`` list if one was supplied. Disk cache age is
          checked against ``policy_cache_max_age_seconds`` and a warning is
          emitted for stale caches. The inline fallback is what closes the
          first-run gap: an agent whose very first fetch fails can
          otherwise have no policies available, blocking action steps by
          default (or allowing them with ``fail_mode=open``).
        - ``local`` — load the inline ``policies`` list, or parse the manifest
          YAML named by ``policy_file``. No credentials, no network, no
          filesystem write.
        - ``disk_cache`` — read the cache directly. Calling
          :meth:`fetch_policies` here would raise ``agent_key is required to
          fetch policies`` with a perfectly good cache file sitting unread —
          a deferred configuration error. A cache-only runner is a supported
          configuration (the construction check says so), so it has to be a
          supported *load* too.

        ``none`` cannot occur: a runner with no source is refused at
        construction.

        Ends by announcing the load outcome via :meth:`signal_policy_state`
        when there is something worth announcing, and, unless
        *reevaluate_registration* is ``False``, by re-evaluating the held
        registration when the load changed the registration policies.

        Args:
            reevaluate_registration: ``False`` only from
                :meth:`evaluate_registration`, which is about to evaluate a
                new registration and must not first re-evaluate the old one.
            raise_on_not_found: Refuse an HTTP 404 during the initial policy
                fetch instead of treating it as a retryable failure.
        """
        now = time.monotonic()
        with self._policy_lock:
            loaded_at = self._policies_loaded_at
        ttl = self._settings.policy_ttl_seconds

        if loaded_at is None or (now - loaded_at) > ttl:
            age = (now - loaded_at) if loaded_at is not None else -1
            logger.debug("_ensure_policies(): TTL expired (age=%.1fs ttl=%.1fs) — loading", age, ttl)
            source = self._settings.policy_source_kind()
            if source is PolicySourceKind.api:
                refused = False
                try:
                    self.fetch_policies(raise_on_not_found=raise_on_not_found)
                except PolicyLoadError as exc:
                    # Kept only when a validated set is in hand -- in memory,
                    # or a non-empty configured set on a cold start. Otherwise
                    # this raises, and a too-old client's message is one
                    # upgrade line.
                    if not self._keep_last_good_set(exc):
                        raise
                    refused = True
                self._start_refresh_thread()

                # If this was a cold start and the API fetch failed, try disk
                # cache, then the inline set. Order matters: the disk cache is
                # this agent's own last answer from the API, the inline set is
                # a generic floor. Not after a refusal: _keep_last_good_set has
                # already decided what may stand in, and a bundled floor is not
                # among it.
                with self._policy_lock:
                    succeeded = self._last_fetch_succeeded
                if not refused and not succeeded and self._engine.policy_count() == 0:
                    self._try_disk_cache_fallback()
                if not refused and not succeeded and self._engine.policy_count() == 0:
                    self._try_inline_fallback()
            elif source is PolicySourceKind.local:
                self._load_from_local_source()
            else:
                self._load_from_disk_source()
        else:
            logger.debug("_ensure_policies(): using cache (TTL remaining: %.1fs)", ttl - (now - loaded_at))

        # The single funnel for both evaluate paths, and the only place the
        # signal can see the *finished* outcome: a failed fetch followed by a
        # successful disk-cache fallback is one outcome, not two, and
        # announcing it from inside fetch_policies() would report the
        # intermediate "UNGOVERNED" state that the fallback then contradicts.
        if self._settings.policy_source_kind() is PolicySourceKind.api:
            values = "included" if self._settings.log_payloads == "full" else "omitted"
            announce_once(
                message=f"Kyvvu trace: {self._settings.effective_log_location}; input/output values {values} "
                f"(log_payloads={self._settings.log_payloads}, KV_LOG_PAYLOADS overrides).",
                signature=f"trace|{self._instance_id}|{self._settings.log_payloads}",
            )
        self.signal_policy_state()
        if reevaluate_registration:
            self._reevaluate_registration_if_changed()

    def _load_from_local_source(self) -> None:
        """Load policies when a local, credential-free source is configured.

        Two shapes, one meaning — the caller supplied the policy set itself:

        - ``settings.policies`` — an inline list, already in
          ``load_policies()`` shape.
        - ``settings.policy_file`` — one or more manifest YAML paths, parsed
          by :mod:`kyvvu_engine.manifests`. When both are set the inline list
          comes first and the file list is appended after it, so a caller can
          bundle a frozen set and add a manifest of their own without either
          displacing the other.

        A local set that loads cleanly is never stale: it *is* the source, and
        it is re-read once per TTL window so editing a manifest takes effect in
        a long-running process without a restart.

        When the manifest cannot be read
        --------------------------------
        **This method does not raise**, and that is deliberate: it runs on the
        ``evaluate()`` path, where one caller (kyvvu-claude's PreToolUse hook)
        converts any exception into an *allow*, so a raise here would let a bad
        path read as a permit. A *static* configuration error is caught at a
        different moment instead — :class:`KyvvuRunner` refuses to be
        constructed when ``policy_file`` is the only source and is unusable.
        kyvvu-claude never sets
        ``policy_file``, so that construction check cannot reach its hooks.

        What is left for this method is the case construction cannot judge: a
        file that was fine at boot and broke later, or one whose failure has a
        fallback. It **falls back rather than discarding what it has**, which
        is the same shape established for the API path:

        - Anything already in hand — an inline ``policies`` list, or the
          configured disk cache — is loaded, and the set is marked **not
          current** (``stale_cache``), because it is not what the configuration
          asks for.
        - Nothing in hand, and a set already in the engine from an earlier good
          load: that set keeps enforcing and is marked not current. It does not
          silently keep reporting ``enforcing``.
        - Nothing anywhere: the state stays ``unavailable`` and the stderr
          signal announces it, naming ``local`` and the reason.

        The failure never refreshes the freshness clock. A failed reload used
        to set ``_policies_loaded_at``, which replenished
        ``ttl_remaining_seconds`` and made a broken source look freshly loaded;
        retry timing now lives in its own field, so re-probing stays throttled
        without the status lying about it.
        """
        s = self._settings
        file_list = s.policy_file.strip()
        inline: list[dict[str, Any]] = list(s.policies or [])

        # Throttle re-probing after a failure. The TTL gate in
        # ``_ensure_policies`` reads ``_policies_loaded_at``, which a failure
        # deliberately no longer sets, so without this a runner with an
        # unreadable manifest and nothing to fall back on would stat the file
        # once per ``evaluate()``.
        with self._policy_lock:
            failed_at = self._local_probe_failed_at
        if failed_at is not None and (time.monotonic() - failed_at) < s.policy_ttl_seconds:
            return

        if file_list:
            try:
                from_files = load_manifest_policies(file_list)
            except ManifestError as exc:
                self._degrade_from_unusable_local_source(file_list, exc, inline)
                return
            policies = inline + from_files
        else:
            policies = inline

        with self._policy_lock:
            self._engine.load_policies(policies)
            self._manifests = _derive_manifests(policies)
            self._policies_loaded_at = time.monotonic()
            self._last_attempt_wall = datetime.now(timezone.utc)
            self._local_probe_failed_at = None
            self._local_source_error = None
            self._policy_source = PolicySourceKind.local.value
            self._policies_are_stale = False
            self._stale_cause = None
            self._set_obtained_wall = datetime.now(timezone.utc)
            self._source_answered = True
            self._load_generation += 1

        logger.info(
            "Loaded %d policies from the local policy source (%s).",
            len(policies),
            file_list or "inline policies=",
        )

    def _degrade_from_unusable_local_source(
        self,
        file_list: str,
        error: ManifestError,
        inline: list[dict[str, Any]],
    ) -> None:
        """Fall back as far as possible when ``policy_file`` cannot be read.

        Called only from :meth:`_load_from_local_source`, and only for a
        failure construction could not have caught (see that method's
        docstring). Never raises.

        Args:
            file_list: The configured ``policy_file`` value, for the message.
            error: Why it could not be read.
            inline: The inline ``policies`` list, which is still perfectly
                good and must not be discarded — the composition
                ``policies=load_manifest_policies(path), policy_file=<theirs>`` must
                preserve the inline policies if the additional file is unreadable.
        """
        logger.error(
            "Local policy source unusable, nothing loaded from %s: %s",
            file_list,
            error,
        )
        with self._policy_lock:
            # NOT ``_policies_loaded_at``: this is a retry clock, not a
            # freshness clock, so a failing reload cannot make the set look
            # newly loaded.
            self._local_probe_failed_at = time.monotonic()
            self._local_source_error = f"{file_list}: {error}"
            self._last_attempt_wall = datetime.now(timezone.utc)
            # ``local`` and not ``none``: the operator named a file, and
            # reporting ``source=none`` sends them hunting for missing
            # configuration instead of for a broken path.
            self._policy_source = PolicySourceKind.local.value
            # The set in effect — whatever it turns out to be — is not what the
            # configuration asks for.
            self._policies_are_stale = True
            self._stale_cause = StaleCause.local_source_unreadable
            self._load_generation += 1
            if inline:
                self._engine.load_policies(inline)
                self._manifests = _derive_manifests(inline)
                self._policies_loaded_at = time.monotonic()
                self._source_answered = True
            elif not self._engine.policy_count():
                # No fallback in hand and nothing already enforcing: the source
                # has not answered, so ``unavailable`` is the honest state.
                self._source_answered = False

        if inline:
            logger.warning(
                "Enforcing %d inline policies only; the configured manifest %s could not be read.",
                len(inline),
                file_list,
            )
        elif self._settings.policy_cache_path.strip():
            # Same shape as policy load reporting's API-path fallback: a perfectly good cache
            # file must not sit unread because another source broke.
            self._try_disk_cache_fallback(reason="the configured manifest could not be read")

    def _try_inline_fallback(self) -> None:
        """Use explicitly supplied inline policies when the API fetch fails.

        A successful fetch replaces this set wholesale, including an empty
        response. The fallback is reported as stale with a local source.
        Integrations never supply their example policies in platform mode.
        """
        inline = list(self._settings.policies or [])
        if not inline:
            return

        with self._policy_lock:
            self._engine.load_policies(inline)
            self._manifests = _derive_manifests(inline)
            self._policy_source = PolicySourceKind.local.value
            self._policies_are_stale = True
            self._stale_cause = self._stale_cause or StaleCause.fetch_failed
            self._source_answered = True
            self._load_generation += 1

        logger.warning(
            "Loaded %d inline policies as a fallback (API unreachable on a cold "
            "start and no usable disk cache). These are NOT the API's current "
            "answer and will be replaced by the next successful fetch.",
            len(inline),
        )

    def _load_from_disk_source(self) -> None:
        """Load policies when the disk cache is the configured source.

        Not a fallback: with no API credentials the cache **is** the policy
        source, so a successful read is authoritative and the set is only stale
        when the file itself has outlived ``policy_cache_max_age_seconds``.

        The TTL clock is advanced whether or not a cache was found, so a
        missing or unreadable cache costs one filesystem probe per TTL window
        rather than one per ``evaluate()``.
        """
        with self._policy_lock:
            self._policies_loaded_at = time.monotonic()
            self._last_attempt_wall = datetime.now(timezone.utc)
        self._try_disk_cache_fallback(after_failed_fetch=False)

    def _try_disk_cache_fallback(
        self,
        *,
        after_failed_fetch: bool = True,
        require_nonempty: bool = False,
        reason: str = "API unreachable",
    ) -> None:
        """Load policies from the on-disk cache.

        Two callers with two meanings, which is what ``after_failed_fetch``
        distinguishes:

        - From the API path, after a failed cold-start fetch (the default).
          Whatever the cache holds is by definition not the API's current
          answer, so the set is stale.
        - From :meth:`_load_from_disk_source`, where the cache is the
          configured source. The read is authoritative; the set is stale only
          if the file has outlived ``policy_cache_max_age_seconds``.

        Emits a staleness warning if the cache exceeds
        ``policy_cache_max_age_seconds``, in both cases.

        Args:
            after_failed_fetch: Whether this load is a fallback from a failed
                API fetch, as opposed to a read of the configured source.
            require_nonempty: Keep a set after a refusal only when the cache
                contains policies that can still be enforced.
            reason: Why the cache is being read, for the operator-facing
                warning. Defaults to the API case; the local source passes its
                own, because telling someone the "API" is unreachable when they
                configured no API sends them to the wrong problem.
        """
        s = self._settings
        if not s.policy_cache_path:
            return

        cache = read_policy_cache(s.policy_cache_path)
        if cache is None:
            logger.debug("No usable disk cache at %s", s.policy_cache_path)
            return
        if cache.agent_key and s.agent_key and cache.agent_key != s.agent_key or cache.api_url and s.api_url and cache.api_url != s.api_url.rstrip("/"):
            logger.warning("Disk cache at %s belongs to another platform agent", s.policy_cache_path)
            return
        policies, written_at = cache.policies, cache.written_at
        if require_nonempty and not policies:
            return
        if written_at is None and not policies:
            return

        # Check staleness
        cache_age_exceeded = False
        if written_at is not None:
            cache_age = time.time() - written_at
            if cache_age > s.policy_cache_max_age_seconds:
                cache_age_exceeded = True
                logger.warning(
                    "Disk cache is stale (age=%.0fs, max=%ds). Loading anyway.",
                    cache_age,
                    s.policy_cache_max_age_seconds,
                )

        with self._policy_lock:
            self._engine.load_policies(policies)
            if not cache_age_exceeded and written_at is not None:
                s.apply_platform_log_payloads(cache.log_payloads, source="cache", observed_at=written_at)
            self._manifests = _derive_manifests(policies)
            self._policy_source = PolicySourceKind.disk_cache.value
            self._policies_are_stale = (
                after_failed_fetch
                or cache_age_exceeded
                or cache.fetch_outcome in ("failed", "client_upgrade_required")
            )
            if after_failed_fetch:
                # Keep the cause the failure itself recorded (a refusal, an
                # unreadable manifest); it is the one with the remedy.
                self._stale_cause = self._stale_cause or StaleCause.fetch_failed
            else:
                self._stale_cause = (
                    StaleCause.fetch_failed
                    if cache.fetch_outcome == "failed"
                    else StaleCause.client_upgrade_required
                    if cache.fetch_outcome == "client_upgrade_required"
                    else StaleCause.cache_expired
                    if cache_age_exceeded
                    else None
                )
            self._set_obtained_wall = datetime.fromtimestamp(written_at, timezone.utc) if written_at is not None else None
            self._source_answered = True
            self._load_generation += 1

        # A cache written by an API fetch is this agent's own last answer, and
        # names the agent the way the fetch did. Only on the API path:
        # a cache-only or local runner has no platform agent to be bound to.
        if after_failed_fetch and s.policy_source_kind() is PolicySourceKind.api:
            with self._agent_lock:
                known = self._served_agent_id is not None
            if not known:
                self._learn_served_agent_id(cache.agent_id or _served_agent_id_of(policies))

        if after_failed_fetch:
            logger.warning(
                "Loaded %d policies from disk cache (%s).",
                len(policies),
                reason,
            )
        else:
            logger.info(
                "Loaded %d policies from the configured disk cache %s.",
                len(policies),
                s.policy_cache_path,
            )

    # ------------------------------------------------------------------
    # Core evaluate / record / end_task
    # ------------------------------------------------------------------

    def _learn_served_agent_id(self, agent_id: str | None) -> None:
        """Record the platform ``agent_id`` the policy set was served for.

        The served id determines which callers may use the fetched policies.
        An engine already bound to another agent remains bound to that agent.

        Args:
            agent_id: The served id, or ``None`` when the answer named none,
                which changes nothing.
        """
        if agent_id is None:
            return
        with self._agent_lock:
            previous = self._served_agent_id or self._engine.agent_id
            self._served_agent_id = agent_id
        if previous is not None and previous != agent_id:
            logger.warning(
                "The platform serves the policies for agent_key=%r under agent_id=%r; "
                "this runner previously used agent_id=%r and cannot transfer "
                "its history to %r; start a new runner for the served agent.",
                self._settings.agent_key,
                agent_id,
                previous,
                agent_id,
            )

    def _served_agent_mismatch(self, agent_id: str, served: str) -> AgentBindingError:
        """Build the refusal for a caller naming another agent than the served one."""
        return AgentBindingError(
            f"This runner governs agent_id {served!r} and received {agent_id!r}. "
            f"The platform serves the policies for agent_key={self._settings.agent_key!r} "
            f"under agent_id={served!r}, and none of that agent's own policies would "
            f"apply to {agent_id!r}; send agent_id {served!r} (the agent_id the "
            "platform returned at registration, also reported as agent_id by "
            "policy_status() and by kyvvu-serve's /health)."
        )

    def _awaiting_served_agent_id(self) -> bool:
        """Whether the platform is the source and has not yet named its agent."""
        with self._agent_lock:
            served = self._served_agent_id
        return served is None and self._settings.policy_source_kind() is PolicySourceKind.api

    def check_agent(self, agent_id: str) -> None:
        """Refuse *agent_id* if this runner governs another agent; bind nothing.

        For a caller that wants to refuse a foreign agent before doing
        anything else -- ``kyvvu-serve`` does, so that a wrong ``agent_id`` is
        told so rather than told its task is not open. Refuses an id other
        than the served one, or other than the one the runner is bound
        to. Fetches nothing: an API runner that has not loaded its policies
        yet judges only against a binding it already has.

        Args:
            agent_id: The ``agent_id`` the caller names.

        Raises:
            AgentBindingError: If the runner governs another agent.
        """
        self._check_served_agent(agent_id)
        self._engine.check_agent(agent_id)

    def _check_served_agent(self, agent_id: str) -> None:
        """Refuse an agent other than the one the platform serves."""
        with self._agent_lock:
            served = self._served_agent_id
        if served is not None and agent_id != served:
            raise self._served_agent_mismatch(agent_id, served)

    def _task_lock(self, task_id: str) -> _RLock:
        """Return the shared lock for concurrent operations on one task."""
        with self._task_locks_guard:
            lock = self._task_locks.get(task_id)
            if lock is None:
                lock = threading.RLock()
                self._task_locks[task_id] = lock
            return lock

    def _touch_task(self, task_id: str, kind: ActionKind | None = None) -> None:
        """Check the task lifecycle for a write of *kind*, then track activity.

        Caller holds the task lock. ``kind`` is ``None`` for a write that is
        neither a step nor a boundary (none today); a ``task.start`` is
        accepted only for a task not yet started, and every other kind only
        for a task whose ``task.start`` was recorded (or restored with
        :meth:`restore_task`).

        Raises:
            TaskClosedError: If the task is closing or closed.
            TaskStateError: If a ``task.start`` names a started task, or any
                other write names a task that has not started.
        """
        with self._buffer_lock:
            reason = self._closed_tasks.get(task_id)
            if reason is not None:
                self._closed_tasks.move_to_end(task_id)
                if reason == "expired":
                    raise TaskClosedError(
                        f"Task {task_id} expired: this runner evicted it after "
                        f"{self._settings.task_max_age_seconds}s without activity; "
                        "a task_id is never reused, start a new task"
                    )
                raise TaskClosedError(f"Task {task_id} has already ended in this runner; a task_id is never reused, start a new task")
            if task_id in self._closing_tasks:
                raise TaskClosedError(f"Task {task_id} is closing: its task.end or task.error is recorded, so only end_task() may follow")
            started = task_id in self._started_tasks
            if kind is ActionKind.task_start and started:
                raise TaskStateError(f"task {task_id!r} has already started; a task is started once")
            if kind is not None and kind is not ActionKind.task_start and not started:
                raise TaskStateError(
                    f"task {task_id!r} is not open: record its task.start first "
                    f"(or restore_task() it when rebuilding a task in a fresh runner); "
                    f"refused {kind.value!r}"
                )
            self._task_created_at[task_id] = time.monotonic()
            self._start_sweep_thread()

    def _close_task_locked(self, task_id: str, reason: str) -> None:
        """Remember *task_id* as closed. Caller holds ``_buffer_lock``."""
        self._started_tasks.discard(task_id)
        self._closing_tasks.discard(task_id)
        self._closed_tasks[task_id] = reason
        self._closed_tasks.move_to_end(task_id)
        if len(self._closed_tasks) > _CLOSED_TASK_LIMIT:
            self._closed_tasks.popitem(last=False)

    def is_task_closed(self, task_id: str) -> bool:
        """Whether *task_id* is closing or closed in this runner.

        Closing: its ``task.end`` or ``task.error`` is recorded and only
        :meth:`end_task` may follow. Closed: ended or evicted. Either way any
        further write raises
        :class:`~kyvvu_engine.io.exceptions.TaskClosedError`. The memory of
        closed ids is bounded (the most recent 100,000), so ``False`` does not
        prove an id is unused.
        """
        with self._buffer_lock:
            return task_id in self._closed_tasks or task_id in self._closing_tasks

    def is_task_open(self, task_id: str) -> bool:
        """Whether *task_id* has started in this runner and not been closed by ``end_task``.

        Still ``True`` while the task is closing, so that :meth:`end_task`
        can finish it.
        """
        with self._buffer_lock:
            return task_id in self._started_tasks

    def restore_task(self, task_id: str, agent_id: str) -> None:
        """Mark *task_id* open in this runner without recording a ``task.start``.

        For rebuilding a task's rule history in a fresh runner when the
        history being replayed does not begin with the task's ``task.start``
        (it was recorded by an earlier process, and the replayed history is
        a bounded tail). After this, replay the history with :meth:`record`
        and :meth:`restore_intent`, then evaluate as usual. Do not replay a
        ``task.start`` after it: the task has started, and a ``task.start``
        is refused. Nothing is recorded or exported by this call.

        The task's earlier steps were exported elsewhere, so this runner does
        not hold the head of its hash chain: what it exports for the task is
        sent without ``hash`` and the platform numbers and chains it.

        This rebuilds one runner's view of a task; it says nothing about how
        a task is continued across processes, which the audit chain planned
        for 1.1 will define.

        Args:
            task_id: The task to mark open.
            agent_id: The agent the task belongs to; checked against any existing
                binding but does not bind an empty engine, and is refused if
                this runner is bound to another agent, or
                if the platform serves its policies for another agent_id.

        Raises:
            TaskClosedError: If the task is closing or closed in this runner.
            TaskStateError: If the task has already started in this runner.
            ValueError: If an identifier is outside its grammar.
        """
        check_task_id(task_id)
        check_agent_id(agent_id)
        self.check_agent(agent_id)
        with self._task_lock(task_id):
            self._touch_task(task_id, ActionKind.task_start)
            with self._buffer_lock:
                self._started_tasks.add(task_id)
                self._restored_tasks.add(task_id)

    def _check_action_id_free(self, task_id: str, action_id: str | None) -> None:
        """Refuse an ``action_id`` already open, pending or recorded in the task.

        Caller holds the task lock.

        Raises:
            ValueError: If *action_id* is already in use in *task_id*.
        """
        if action_id is None:
            return
        with self._eval_results_lock:
            pending = (task_id, action_id) in self._eval_results
        if pending or self._engine.action_id_in_use(task_id, action_id):
            raise ValueError(
                f"action_id {action_id!r} is already used in task {task_id!r}; "
                "an action_id is unique per (agent_id, task_id), except to pair "
                "an intended step with its own completion"
            )

    def evaluate_registration(
        self,
        agent_data: dict[str, Any],
        context: EvalContext,
    ) -> EvalResult:
        """Evaluate agent_registration policies in-process after register_agent().

        Ensures policies are loaded (fetching if TTL has expired), then
        delegates to :meth:`~kyvvu_engine.engine.PolicyEngine.evaluate_registration`.
        Raises :class:`~kyvvu_engine.io.exceptions.KyvvuBlockedError` if the
        engine returns ``Action.block``.

        **The registration is held, and re-evaluated when its policies
        change**. The runner keeps *agent_data* and *context*, and the
        digest of the ``agent_registration`` policies they were evaluated
        against. A later load whose digest differs (a manifest assigned to the
        running agent, a severity edited) evaluates them again, with the same
        consequences as here except that nothing is raised: violations are
        reported as a registration incident, and a block puts the runner in
        the *registration-blocked* state. A block here does too. While it
        holds, :meth:`evaluate` refuses every ``step.*`` behavior with a
        block naming the registration policies, recorded like any other block;
        :meth:`policy_status` reports it as ``registration_blocked``. An
        evaluation that does not block, here or after a later load, clears it.

        Args:
            agent_data: Agent profile dict with current registration metadata.
            context: Agent identity and classification metadata.

        Returns:
            :class:`~kyvvu_engine.schemas.EvalResult` with aggregate outcome.

        Raises:
            KyvvuBlockedError: If action is ``block``.
            AgentBindingError: If the platform is the policy source and serves
                the set for another agent_id than ``context.agent_id``.
            ValueError: If *agent_data* is not I-JSON. Registration policies
                read it and an incident may quote it, so it is refused rather
                than silently converted.
        """
        agent_data = to_ijson(agent_data, "agent_data")
        self._ensure_policies(reevaluate_registration=False)
        # The same refusal the step path makes: registration policies
        # naming the served agent would not apply to another agent_id, which
        # would make any blocking one pass. Checked, not bound: a registration
        # never bound the runner, and a wrong id here is refused, not adopted.
        with self._agent_lock:
            served = self._served_agent_id
        if served is not None and context.agent_id != served:
            raise self._served_agent_mismatch(context.agent_id, served)
        result = self._evaluate_held_registration(agent_data, context)
        logger.debug(
            "evaluate_registration(): action=%s risk=%.2f violations=%d",
            result.action.value,
            result.risk_score,
            sum(1 for o in result.policies if o.violated),
        )

        if result.action != Action.allow:
            logger.warning(
                "Agent registration policy violation: action=%s risk=%.2f",
                result.action.value,
                result.risk_score,
            )
            self._maybe_report_registration_incident(
                context.agent_id,
                result,
                redact_details=agent_data.get("store_metadata") is False,
            )

        if result.action == Action.warn:
            warnings.warn(
                f"Policy warning on register_agent: risk_score={result.risk_score:.2f}",
                stacklevel=_caller_stacklevel(),
            )
        elif result.action == Action.block:
            raise KyvvuBlockedError(result, step_name="register_agent")

        return result

    def _evaluate_held_registration(
        self,
        agent_data: dict[str, Any],
        context: EvalContext,
    ) -> EvalResult:
        """Evaluate *agent_data*, hold it, and set the registration-blocked state.

        The digest and load generation are read **before** the evaluation, so
        a load that lands during it is seen as a change by the next check and
        re-evaluated, never missed.

        Returns:
            The engine's result.
        """
        with self._registration_lock:
            with self._policy_lock:
                generation = self._load_generation
            digest = self._engine.registration_policy_digest()
            result = self._engine.evaluate_registration(agent_data, context)
            self._registration = (agent_data, context)
            self._registration_digest = digest
            self._registration_generation = generation
            self._registration_block = _registration_block(result)
        return result

    def _reevaluate_registration_if_changed(self) -> None:
        """Re-evaluate the held registration if its policies changed.

        Runs after every load. Does nothing when no registration is held (a
        runner used without ``register_agent()``), when no load happened
        since the last check, and when the load left the
        ``agent_registration`` policies as they were, so neither the first
        load nor an unchanged refresh evaluates anything. Otherwise the held
        payload is evaluated against the new set: violations are reported as
        a registration incident, exactly as at ``register_agent()``, and the
        registration-blocked state is set or cleared by the outcome.

        **Never raises.** It runs on the background refresh thread, where an
        exception would end the refresh, and on the evaluate path, where a
        failure to re-evaluate must not become a failure of the step. A
        failure is logged and leaves the previous outcome in effect.
        """
        try:
            with self._registration_lock:
                held = self._registration
                if held is None:
                    return
                with self._policy_lock:
                    generation = self._load_generation
                if generation == self._registration_generation:
                    return
                self._registration_generation = generation
                digest = self._engine.registration_policy_digest()
                if digest == self._registration_digest:
                    return
                agent_data, context = held
                result = self._engine.evaluate_registration(agent_data, context)
                was_blocked = self._registration_block is not None
                self._registration_digest = digest
                self._registration_block = _registration_block(result)
            logger.info(
                "agent_registration policies changed: registration re-evaluated, action=%s risk=%.2f",
                result.action.value,
                result.risk_score,
            )
            if result.action != Action.allow:
                self._maybe_report_registration_incident(
                    context.agent_id,
                    result,
                    redact_details=agent_data.get("store_metadata") is False,
                )
            if result.action == Action.block:
                logger.error(
                    "Registration blocked by policy (%s): every step is refused until a later evaluation of the registration passes.",
                    ", ".join(p.name for p in result.policies if p.violated),
                )
            elif was_blocked:
                logger.warning("Registration no longer blocked: steps are evaluated again.")
        except Exception:  # noqa: BLE001 - must never break refresh or evaluation
            logger.warning("registration re-evaluation failed", exc_info=True)

    def evaluate(self, intended: Behavior, context: EvalContext) -> EvalResult:
        """Preflight check for *intended* before it executes.

        Ensures policies are loaded (fetching if the TTL has expired), then
        delegates to :meth:`~kyvvu_engine.engine.PolicyEngine.evaluate`.
        An allowed or warned ``step.*`` preflight registers an open intent,
        visible to later policy evaluations until :meth:`record` settles it.
        Evaluation and registration are atomic for concurrent calls on the
        same task.

        **The one synchronous network wait is the FIRST policy fetch** (a cold
        runner, or an expired cache with no refresh thread yet): it blocks the
        caller for up to ``http_timeout_seconds`` when the platform is
        unreachable, then falls back to the disk cache or inline set. After
        that first fetch the policy refresh runs on its own thread and
        ``evaluate()`` never waits on the network: incident reports go through
        the bounded report queue, not this thread.

        When ``fail_mode="closed"`` and policies are unavailable, action
        steps produce a synthetic ``Action.block`` result.

        **A blocked ``step.*`` behavior is recorded here** (decision D1):
        before raising, the runner records it, in the shape
        :func:`~kyvvu_engine.blocked_step` builds, under the evaluation's
        ``action_id`` and with ``meta["kyvvu.eval"]``, inside the same task
        lock. ``exc.result.recorded_seq`` is its ``seq``. The caller must not
        record it again: a ``record()`` of that ``action_id`` is refused as a
        duplicate. A blocked task boundary (``task.*``) is not recorded; how
        one is represented is not part of the 1.0 contract.

        **While the registration is blocked** (see
        :meth:`evaluate_registration`), every ``step.*`` behavior is blocked
        without evaluating its step policies, by a result naming the
        registration policies, and recorded the same way. No step incident is
        reported for it: the registration incident already was. Task
        boundaries are evaluated as usual.

        **Evaluation time is ``intended.timestamp``**: time-based rules
        read the time the client recorded when it formed the intent, so build
        the behavior then. A preflight is judged at that time, not when the
        action later executes. A timestamp more than
        ``max_clock_skew_seconds`` (``KV_MAX_CLOCK_SKEW_SECONDS``, default
        300) from this host's UTC clock, in either direction, is refused
        with ``ValueError`` before the task is touched or policies load. :meth:`record`, :meth:`restore_task`
        and :meth:`restore_intent` are not bounded, because they replay
        recorded history; to re-judge a recorded behavior, evaluate it with
        a :class:`~kyvvu_engine.engine.PolicyEngine`.

        Lifecycle: an ``evaluate()`` of anything but ``task.start`` needs the
        task's ``task.start`` recorded first (or :meth:`restore_task`); a
        ``task.start`` for a started task, and any write into a closing or
        closed task, is refused.

        Args:
            intended: The step the agent intends to execute. ``output`` must
                be ``None`` (pre-execution). Its payloads are re-checked as
                I-JSON. Its ``action_id``, when given, is
                unique per (``agent_id``, ``task_id``): the one legal reuse is
                recording this step's completion with :meth:`record`. One is
                generated when omitted. ``meta`` keys starting with
                ``kyvvu.`` are reserved and refused.
            context: Agent identity and execution metadata.

        Returns:
            The engine's :class:`~kyvvu_engine.schemas.EvalResult` with
            ``action``, ``risk_score``, and per-policy outcomes.

        Note:
            When ``action == Action.warn``, a ``warnings.warn()`` is emitted
            and the incident webhook fires (if configured). Execution
            continues. Only ``Action.block`` raises ``KyvvuBlockedError``.

        Raises:
            KyvvuBlockedError: If ``result.action == Action.block``.
            KyvvuConfigError: If the behavior and context name different agents,
                or this runner is already bound to another agent. With the
                platform as the source, any agent_id but the one it serves
                the policy set for is refused; on a cold runner the
                policies are loaded first, so that refusal precedes the first
                binding.
            TaskClosedError: If the task is closing or closed in this runner.
            TaskStateError: If the task has not started (for anything but a
                ``task.start``), or a ``task.start`` names a started task.
            ValueError: If ``action_id`` is already used in the task, a
                payload is not I-JSON, ``meta`` carries a reserved
                ``kyvvu.`` key, or ``intended.timestamp`` is more than
                ``max_clock_skew_seconds`` from this host's clock (see
                :meth:`_check_clock_skew`).
        """
        self._engine.check_context_agent(intended, context)
        _check_caller_meta(intended)
        self._check_clock_skew(intended)
        # A Behavior built with model_copy(update=...) skipped validation; an
        # intent is checked here, before it can become rule history.
        intended = intended.with_checked_payloads()
        # On a cold API runner the platform has not yet said which agent it
        # serves. Load first, so a wrong agent_id is refused before it
        # can bind the runner or touch (and open) a task that a correct retry
        # with the same task_id would then find taken.
        if self._awaiting_served_agent_id():
            self._ensure_policies()
        self._check_served_agent(intended.agent_id)
        self._engine._bind_agent(intended.agent_id)
        with self._task_lock(intended.task_id):
            self._touch_task(intended.task_id, intended.kind)
            self._check_action_id_free(intended.task_id, intended.action_id)
        self._ensure_policies()
        action_id = intended.action_id or uuid4().hex if intended.kind not in TASK_BOUNDARY_KINDS else None

        # A blocked registration refuses every action step; task
        # boundaries still open and close the task the block is recorded in.
        registration_block: EvalResult | None = None
        if intended.kind not in TASK_BOUNDARY_KINDS:
            with self._registration_lock:
                registration_block = self._registration_block

        # Fail closed only for action steps without a usable policy source.
        fail_closed = intended.kind not in TASK_BOUNDARY_KINDS and self._blocks_without_policies(self.policy_status().load_state)

        # Forward the in-effect manifest set on the context when the
        # caller did not already supply one. Rule functions and the engine can
        # then surface manifest provenance without each call site knowing it.
        if context.manifests is None:
            with self._policy_lock:
                manifests = list(self._manifests)
            if manifests:
                from kyvvu_engine.schemas import ManifestRef

                context = context.model_copy(update={"manifests": [ManifestRef(**m) for m in manifests]})

        logger.debug(
            "evaluate(): task=%s kind=%s verb=%s name=%r",
            intended.task_id,
            intended.kind.value,
            intended.verb.value if intended.verb else None,
            intended.step_name,
        )
        # A second preflight for this task must see this one's intent. Keep
        # evaluation, result pairing, registration and the recording of a
        # block in one task transaction.
        with self._task_lock(intended.task_id):
            self._touch_task(intended.task_id, intended.kind)
            self._check_action_id_free(intended.task_id, intended.action_id)
            if fail_closed:
                logger.error(
                    "fail_mode=closed: policies unavailable, blocking step %r",
                    intended.step_name,
                )
                result = EvalResult(
                    risk_score=1.0,
                    action=Action.block,
                    action_id=action_id,
                    policies=[
                        PolicyResult(
                            policy_id=None,
                            name="no_policies_available",
                            severity="critical",
                            violated=True,
                            violation_details={
                                "reason": "No policies could be loaded and fail_mode is 'closed'",
                            },
                        )
                    ],
                )
            elif registration_block is not None:
                result = registration_block.model_copy(update={"action_id": action_id})
            else:
                result = self._engine.evaluate(intended, context).model_copy(update={"action_id": action_id})
            if action_id is not None:
                with self._eval_results_lock:
                    self._eval_results[(intended.task_id, action_id)] = result
                staged = intended.model_copy(update={"action_id": action_id})
                if result.action == Action.block:
                    result = self._record_block_locked(staged, result)
                else:
                    self._engine.register_intent(staged)
        if fail_closed or registration_block is not None:
            # The registration incident was reported when the registration
            # was evaluated; one per refused step would repeat it.
            raise KyvvuBlockedError(result, step_name=intended.step_name)
        logger.debug(
            "evaluate(): action=%s risk=%.2f violations=%d",
            result.action.value,
            result.risk_score,
            sum(1 for o in result.policies if o.violated),
        )

        if result.action != Action.allow:
            logger.info(
                "policy violation: task=%s step=%r action=%s risk=%.2f (%d violations)",
                intended.task_id[:12] if intended.task_id else "?",
                intended.step_name,
                result.action.value,
                result.risk_score,
                sum(1 for p in result.policies if p.violated),
            )
            self._maybe_report_incident(intended, result)

        if result.action == Action.warn:
            warnings.warn(
                f"Policy warning on {intended.step_name!r}: risk_score={result.risk_score:.2f}",
                stacklevel=_caller_stacklevel(),
            )
        elif result.action == Action.block:
            raise KyvvuBlockedError(result, step_name=intended.step_name)

        return result

    def _check_clock_skew(self, intended: Behavior) -> None:
        """Refuse a live preflight whose timestamp is far from the host clock.

        Time-based rules evaluate against ``intended.timestamp``, recorded by
        the client when it formed the intent. The in-process engine
        and ``kyvvu-serve`` on loopback share a host with that client, so
        their clocks agree up to a small skew; a timestamp further away than
        ``max_clock_skew_seconds``, in either direction, is not a live intent
        and is refused, as Kerberos refuses an authenticator outside its skew
        window. A boundary of exactly the bound is accepted.

        Only :meth:`evaluate` calls this. :meth:`record`,
        :meth:`restore_task`, :meth:`restore_intent` and a
        :class:`~kyvvu_engine.engine.PolicyEngine` used directly replay
        history recorded earlier, so their timestamps are accepted as they
        are.

        Args:
            intended: The behavior about to be evaluated.

        Raises:
            ValueError: The timestamp is more than ``max_clock_skew_seconds``
                from this host's UTC clock. The message names both times and
                the setting.
        """
        bound = self._settings.max_clock_skew_seconds
        host_now = datetime.now(timezone.utc)
        skew = (intended.timestamp - host_now).total_seconds()
        if abs(skew) <= bound:
            return
        direction = "ahead of" if skew > 0 else "behind"
        raise ValueError(
            f"Behavior timestamp {utc_timestamp(intended.timestamp)} is "
            f"{abs(skew):.3f}s {direction} this host's clock "
            f"({utc_timestamp(host_now)}), beyond max_clock_skew_seconds "
            f"(KV_MAX_CLOCK_SKEW_SECONDS) = {bound}s. Build the behavior when "
            "the intent is formed; replay recorded history with record() or "
            "PolicyEngine instead of evaluate()."
        )

    def _record_block_locked(self, intended: Behavior, result: EvalResult) -> EvalResult:
        """Record a blocked ``step.*`` behavior under its evaluation (D1).

        Caller holds the task lock and has stashed *result* under the
        step's ``action_id``, so the recorded step carries ``kyvvu.eval``.

        Returns:
            *result* with ``recorded_seq`` set; unchanged (``recorded_seq``
            ``None``) if recording failed, which is logged. A failure never
            turns the block into something else.
        """
        try:
            recorded = self._record_locked(blocked_step(intended, result), None)
        except Exception:
            logger.error(
                "could not record blocked step %r in task %s",
                intended.step_name,
                intended.task_id,
                exc_info=True,
            )
            return result
        return result.model_copy(update={"recorded_seq": recorded.seq})

    def record(self, step: Behavior, context: EvalContext | None = None) -> Behavior:
        """Settle an intent by ``action_id`` and buffer its outcome for logging.

        An outcome without an open intent is appended as a replayed step.

        Args:
            step: A completed :class:`~kyvvu_engine.schemas.Behavior` with
                ``output`` populated. Its ``action_id`` is unique per
                (``agent_id``, ``task_id``): it either pairs the step with the
                open intent :meth:`evaluate` registered under the same id, or
                names a step not recorded before. ``meta`` keys starting with
                ``kyvvu.`` are reserved and refused; the runner adds
                ``kyvvu.eval`` and ``kyvvu.manifests`` itself.
            context: Optional caller context, checked against the step's agent.

        ``seq`` orders a task's recorded steps: strictly increasing per
        (``agent_id``, ``task_id``), assigned by the recording client.
        Consumers must not assume it is contiguous, starts at a particular
        value, or reflects wall-clock order; a value supplied by the caller
        may be ignored.

        Lifecycle: recording ``task.start`` opens the task; anything else
        needs it open. Recording ``task.end`` or ``task.error`` makes the task
        *closing*: every later ``record``/``evaluate``/``restore_intent`` for
        it raises :class:`TaskClosedError`, and only :meth:`end_task` may
        follow. A blocked step is recorded by :meth:`evaluate` itself; do not
        record it here.

        The step's ``timestamp`` is not checked against the host clock: a
        step recorded here may be history replayed from an earlier process
        (kyvvu-claude rebuilds each hook's runner this way), so any recorded
        time is accepted as it is.

        Returns:
            The recorded step, with ``seq`` assigned.

        Raises:
            ValueError: If a payload value (including the injected
                ``meta["kyvvu.eval"]`` record) is not I-JSON, the timestamp is
                naive, the ``action_id`` was already recorded in the task
                (including by a block :meth:`evaluate` recorded), or ``meta``
                carries a reserved ``kyvvu.`` key.
            KyvvuConfigError: If the step and context name different agents,
                or this runner is already bound to another agent, including
                the agent_id the platform serves its policies for.
                Nothing is fetched here: that agent_id is checked only once a
                load has learned it.
            TaskClosedError: If the task is closing or closed.
            TaskStateError: If the task has not started (for anything but a
                ``task.start``), or a ``task.start`` names a started task.
        """
        _check_caller_meta(step)
        with self._task_lock(step.task_id):
            return self._record_locked(step, context)

    def restore_intent(self, intended: Behavior) -> None:
        """Replay a persisted open intent without evaluating it a second time.

        The task must be open (its ``task.start`` recorded, or
        :meth:`restore_task`), and not closing or closed. Its ``timestamp``
        is the time it was evaluated against when it was proposed, and is
        not checked against the host clock here.

        Raises:
            ValueError: If the intent has an ``output``, a payload is not
                I-JSON, its ``action_id`` is in use, or ``meta`` carries a
                reserved ``kyvvu.`` key.
            TaskClosedError: If the task is closing or closed.
            TaskStateError: If the task has not started, or the intent is a
                task boundary.
        """
        if intended.output is not None:
            raise ValueError("restored intent must not have an outcome")
        if intended.kind in TASK_BOUNDARY_KINDS:
            raise TaskStateError(f"{intended.kind.value} is a task boundary, not an intent")
        _check_caller_meta(intended)
        intended = intended.with_checked_payloads()
        self._check_served_agent(intended.agent_id)
        self._engine._bind_agent(intended.agent_id)
        with self._task_lock(intended.task_id):
            self._touch_task(intended.task_id, intended.kind)
            self._engine.register_intent(intended)

    def _record_locked(
        self,
        step: Behavior,
        context: EvalContext | None,
        *,
        replay: bool = False,
    ) -> Behavior:
        if step.kind.value.startswith("step.") and step.output is None:
            raise ValueError("recorded step requires output")
        if context is not None:
            self._engine.check_context_agent(step, context)
        self._check_served_agent(step.agent_id)
        self._engine._bind_agent(step.agent_id)
        if step.kind not in TASK_BOUNDARY_KINDS and not step.action_id:
            raise ValueError("step outcome requires action_id")
        self._touch_task(step.task_id, step.kind)
        if step.kind in (ActionKind.task_end, ActionKind.task_error):
            # Open intents end with the task; settle them BEFORE the closing
            # boundary so nothing in the task is recorded after it.
            self._abandon_open_intents_locked(step.task_id)

        # Look up stashed eval result
        eval_result: EvalResult | None = None
        if step.action_id is not None:
            if self._engine.action_id_in_use(step.task_id, step.action_id) and not any(
                i.action_id == step.action_id for i in self._engine.get_open_intents(step.task_id)
            ):
                raise ValueError(f"action_id {step.action_id!r} was already recorded in task {step.task_id!r}; an action_id is unique per (agent_id, task_id)")
            # Read, not pop: the decision is released only once the step is
            # recorded, so a failed record can be retried with kyvvu.eval.
            with self._eval_results_lock:
                eval_result = self._eval_results.get((step.task_id, step.action_id))

        # Inject eval data into meta if available
        meta: dict[str, Any] | None = None
        if eval_result is not None:
            meta = dict(step.meta) if step.meta else {}
            meta["kyvvu.eval"] = eval_record(eval_result)

        # Attach the in-effect manifest set at task.start so a reviewer
        # can see which manifests governed the whole task from its opening atom.
        if step.kind == ActionKind.task_start:
            with self._policy_lock:
                manifests = list(self._manifests)
            if manifests:
                if meta is None:
                    meta = dict(step.meta) if step.meta else {}
                meta["kyvvu.manifests"] = manifests

        if meta is not None:
            step = step.model_copy(update={"meta": meta})

        recorded = self._engine.record(step)
        if eval_result is not None and step.action_id is not None:
            with self._eval_results_lock:
                self._eval_results.pop((step.task_id, step.action_id), None)
        if step.kind == ActionKind.task_start:
            with self._buffer_lock:
                self._started_tasks.add(step.task_id)
        elif step.kind in (ActionKind.task_end, ActionKind.task_error):
            with self._buffer_lock:
                self._closing_tasks.add(step.task_id)
        logger.debug(
            "record(): task=%s kind=%s name=%r seq=%d",
            step.task_id,
            step.kind.value,
            step.step_name,
            recorded.seq,
        )

        if self._exporters and not replay:
            with self._buffer_lock:
                self._task_buffers.setdefault(step.task_id, []).append(
                    self._buffer_step(recorded)
                )

        return recorded

    def abandon_open_intents(self, task_id: str) -> list[Behavior]:
        """Record each open intent of *task_id* as ``output.status='abandoned'``.

        An intent is open from an allowed :meth:`evaluate` until :meth:`record`
        settles it. Call this before recording a closing boundary of your own
        so that every step of the task precedes it. :meth:`record` does this
        itself for ``task.end`` and ``task.error``, and :meth:`end_task` for a
        task closed without either, so a caller rarely needs to.

        Returns:
            The abandoned steps as recorded, in evaluation order.
        """
        with self._task_lock(task_id):
            return self._abandon_open_intents_locked(task_id)

    def _abandon_open_intents_locked(self, task_id: str) -> list[Behavior]:
        return [
            self._record_locked(intended.model_copy(update={"output": {"status": "abandoned"}}), None) for intended in self._engine.get_open_intents(task_id)
        ]

    def end_task(self, task_id: str, agent_id: str | None = None) -> None:
        """Close a task: evict engine history and flush the step buffer.

        Records each remaining open intent as ``output.status='abandoned'``
        before eviction; recording ``task.end`` or ``task.error`` already did
        so before the boundary, which keeps the boundary last. ``end_task()``
        is the one call still accepted for a closing task (one whose
        ``task.end``/``task.error`` is recorded). After this the runner
        refuses any write into *task_id* (a ``task_id`` is never reused; the
        runner remembers its most recent 100,000 closed ids). Calls ``engine.end_task(task_id)`` then, if a log endpoint is
        configured, hands all buffered steps to the background report worker
        and returns: it does not wait for the network. Use
        :meth:`flush` to wait for delivery. Network errors are logged and
        swallowed by the worker.

        Exporters receive a batch of a task's steps; a task may be delivered
        in several batches, and is delivered at the latest by ``end_task()``.

        Args:
            task_id: Task identifier to close.
            agent_id: Caller identity, when available. Refused if it differs
                from the agent already bound to this runner.
        """
        with self._task_lock(task_id):
            self._end_task_locked(task_id, agent_id)

    def _end_task_locked(self, task_id: str, agent_id: str | None) -> None:
        if agent_id is not None:
            self.check_agent(agent_id)

        self._abandon_open_intents_locked(task_id)

        # Read what was recorded BEFORE the engine evicts it: the summary below
        # counts every recorded step, which only the tracker knows when no
        # exporter is configured.
        recorded = self._engine.get_history(task_id)
        self._engine.end_task(task_id, agent_id=agent_id)
        logger.debug("end_task(): task=%s — engine history evicted", task_id)

        # Clean up stashed eval results for this task
        with self._eval_results_lock:
            for key in [k for k in self._eval_results if k[0] == task_id]:
                del self._eval_results[key]

        with self._buffer_lock:
            steps = self._task_buffers.pop(task_id, [])
            self._release_buffer_raw(task_id)
            self._task_created_at.pop(task_id, None)
            restored = task_id in self._restored_tasks
            self._restored_tasks.discard(task_id)
            self._close_task_locked(task_id, "ended")

        # Task-level INFO summary. Counted from the engine's own history, so it
        # is the same with log_location="none" as with any sink: boundary
        # markers and blocked steps are included. The exporter buffer (`steps`)
        # is only for the flush below and is empty when no exporter is
        # configured, which is why counting it reported "0 steps".
        tid_short = task_id[:12]
        if recorded:
            kinds = [s.kind.value for s in recorded]
            unique_kinds = list(dict.fromkeys(kinds))
            summary = ", ".join(f"{k}\u00d7{kinds.count(k)}" for k in unique_kinds)
            logger.info("task %s ended \u2014 %d steps (%s)", tid_short, len(recorded), summary)
        else:
            logger.info("task %s ended \u2014 0 steps", tid_short)

        # Behavioral trace flush (exporters)
        if not self._exporters or not steps:
            return

        logger.debug("end_task(): task=%s — queueing %d steps for exporters", task_id, len(steps))
        self._dispatch_to_exporters(task_id, steps, chained=not restored)

    def sweep_stale_tasks(self, max_age_seconds: int | None = None) -> int:
        """Evict abandoned tasks that have exceeded their maximum idle age.

        Tasks that never call ``end_task()`` retain engine history and, when
        logging is enabled, an exporter buffer. The background sweeper calls
        this automatically every ``sweep_interval_seconds``.

        Eviction is **local to this runner**: it frees this process's memory
        and says nothing about whether the agent's task is over. Open intents
        are recorded as abandoned, then a ``task.idle`` with
        ``properties.task.reason = "expired"`` ends the evicted buffer. It is
        not a terminal boundary on the wire: read it as "this runner stopped
        tracking the task", not as the end or failure of the task. (A task
        whose ``task.end``/``task.error`` is already recorded gets no
        ``task.idle``.) This runner refuses later writes into the evicted
        ``task_id`` with :class:`TaskClosedError`.

        When ``sweep_flush_on_evict`` is enabled (default), a best-effort batch
        post is attempted for each evicted task before discarding the buffer.

        Args:
            max_age_seconds: Tasks idle longer than this (in seconds) are
                evicted. Defaults to ``settings.task_max_age_seconds`` (3600).

        Returns:
            Number of tasks evicted.
        """
        cutoff = max_age_seconds if max_age_seconds is not None else self._settings.task_max_age_seconds
        return self._evict_tasks(
            cutoff,
            idle_reason="expired",
            flush=self._settings.sweep_flush_on_evict,
        )

    def _evict_tasks(self, cutoff: float, *, idle_reason: str, flush: bool) -> int:
        """Evict every task idle longer than *cutoff* seconds.

        The one eviction path, shared by the sweeper and :meth:`stop`. Open
        intents are recorded as abandoned and a ``task.idle`` carrying
        ``properties.task.reason = idle_reason`` ends each started task's
        buffer; with *flush* the evicted buffers are handed to the exporters.

        Args:
            cutoff: Idle seconds a task must exceed; a negative value evicts
                every open task.
            idle_reason: The ``task.idle`` reason recorded for each task.
            flush: Hand the evicted buffers to the exporters.

        Returns:
            Number of tasks evicted.
        """
        now = time.monotonic()
        evicted: list[str] = []
        evicted_buffers: dict[str, list[Behavior]] = {}
        evicted_restored: set[str] = set()

        with self._buffer_lock:
            candidates = list(self._task_created_at)

        for task_id in candidates:
            # Share the task lock with evaluate(), record() and end_task() so
            # a step cannot recreate engine history after eviction.
            with self._task_lock(task_id):
                with self._buffer_lock:
                    last_activity = self._task_created_at.get(task_id)
                    if last_activity is None or (now - last_activity) <= cutoff:
                        continue
                with self._buffer_lock:
                    closing = task_id in self._closing_tasks
                    started = task_id in self._started_tasks
                    steps = self._task_buffers.get(task_id)
                if started and not closing:
                    self._abandon_open_intents_locked(task_id)
                    if steps:
                        steps.append(
                            self._engine.record(
                                Behavior(
                                    agent_id=steps[0].agent_id,
                                    task_id=task_id,
                                    kind=ActionKind.task_idle,
                                    step_name="task.idle",
                                    properties={"task": {"reason": idle_reason}},
                                )
                            )
                        )
                with self._buffer_lock:
                    evicted.append(task_id)
                    steps = self._task_buffers.pop(task_id, None)
                    self._release_buffer_raw(task_id)
                    self._task_created_at.pop(task_id)
                    if task_id in self._restored_tasks:
                        evicted_restored.add(task_id)
                        self._restored_tasks.discard(task_id)
                    self._close_task_locked(task_id, "expired")
                    if steps:
                        evicted_buffers[task_id] = steps

                self._engine.end_task(task_id)

        if not evicted:
            return 0

        evicted_set = set(evicted)
        with self._eval_results_lock:
            for key in list(self._eval_results):
                if key[0] in evicted_set:
                    del self._eval_results[key]

        logger.warning(
            "sweep_stale_tasks: evicted %d abandoned task(s): %s",
            len(evicted),
            evicted,
        )

        # Flush evicted buffers (best-effort) before discarding
        if flush and self._exporters:
            for task_id, steps in evicted_buffers.items():
                try:
                    self._dispatch_to_exporters(
                        task_id,
                        steps,
                        chained=task_id not in evicted_restored,
                    )
                except Exception as exc:
                    logger.warning("sweep: flush-on-evict failed for %s: %s", task_id, exc)

        return len(evicted)

    # ------------------------------------------------------------------
    # Internal HTTP helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _redact(d: Any) -> Any:
        """Redact a payload value to metadata-only shape."""
        return _redact_metadata(d)

    def _reserve_raw_bytes(self, value: Any) -> int | None:
        with self._raw_report_lock:
            available = max(0, self._settings.report_raw_max_bytes - self._raw_report_bytes)
            retained = _retained_size(value, available)
            if retained > available:
                return None
            self._raw_report_bytes += retained
            return retained

    def _release_buffer_raw(self, task_id: str) -> None:
        with self._raw_report_lock:
            self._raw_report_bytes -= self._buffer_raw_bytes.pop(task_id, 0)

    def _buffer_step(self, step: Behavior) -> Behavior:
        if self._private_at_record_time():
            return self._private_step(step)
        remote = (self._settings.effective_log_location or "").startswith(("http://", "https://"))
        if remote and not self._settings._payloads_resolved:
            retained = self._reserve_raw_bytes(step)
            if retained is None:
                return self._private_step(step)
            with self._raw_report_lock:
                self._buffer_raw_bytes[step.task_id] = self._buffer_raw_bytes.get(step.task_id, 0) + retained
        return step

    def _private_at_record_time(self) -> bool:
        remote = (self._settings.effective_log_location or "").startswith(("http://", "https://"))
        return (
            self._settings._payloads_resolved and self._settings._remote_payloads == "metadata_only"
            if remote else self._settings.log_payloads == "metadata_only"
        )

    def _private_step(self, step: Behavior) -> Behavior:
        if isinstance(step, _PrivateStep):
            return step
        # Registration is configuration, independent of observed step payloads.
        registration = self._registration
        declared = registration[0].get("declared_tools") if registration is not None else None
        registered_names = [name for name in declared if isinstance(name, str)] if isinstance(declared, list) else []
        wire = build_step_dicts(
            [step], redaction="metadata_only",
            trusted_names=(*(self._settings.declared_tools or ()), *registered_names),
        )[0]
        fields = {key: wire.get(key) for key in ("step_name", "properties", "meta", "input", "output")}
        if "parent_task_id" in wire:
            fields["meta"] = {**(fields["meta"] or {}), "parent_task_id": wire["parent_task_id"]}
        return _PrivateStep.model_validate({**step.__dict__, **fields})

    def _build_step_dicts(self, steps: list[Behavior], *, remote: bool = False) -> list[dict[str, Any]]:
        """Build wire steps without redacting a private snapshot twice."""
        remote = remote and (self._settings.effective_log_location or "").startswith(("http://", "https://"))
        payloads = self._settings._remote_payloads if remote else self._settings.log_payloads
        prepared = [self._private_step(step) for step in steps] if payloads == "metadata_only" else steps
        return build_step_dicts(prepared)

    def _flush_to_exporters(
        self,
        task_id: str,
        steps: list[Behavior],
        *,
        chained: bool = True,
    ) -> bool:
        """Flush the task's step buffer to all configured exporters.

        Each exporter is called independently; failures in one exporter
        do not prevent others from receiving the data.

        Returns:
            ``True`` when every exporter took the batch. A caller holding the
            only copy of an audit trail uses this to decide whether it may
            discard that copy, so "some sink took it" is not good enough:
            one refusal makes the whole flush unsuccessful. An exporter
            written against the older contract returns ``None``, which counts
            as success -- otherwise every third-party sink would start
            reporting loss it never had.
        """
        payload_steps = self._build_step_dicts(steps)
        agent_id = steps[0].agent_id if steps else ""
        return self._send_to(self._exporters, agent_id, task_id, payload_steps, chained=chained)

    @staticmethod
    def _send_to(
        exporters: list[Any],
        agent_id: str,
        task_id: str,
        payload_steps: list[dict[str, Any]],
        *,
        chained: bool = True,
    ) -> bool:
        """Hand one prepared batch to *exporters*, each independently.

        ``chained=False`` (a restored task) asks an :class:`HttpExporter` to
        send the steps without ``hash``; other exporters do not chain.
        """
        delivered = True
        for exporter in exporters:
            try:
                if not chained and isinstance(exporter, HttpExporter):
                    accepted = exporter.export_task(agent_id, task_id, payload_steps, chained=False)
                else:
                    accepted = exporter.export_task(agent_id, task_id, payload_steps)
                if accepted is False:
                    delivered = False
            except Exception as exc:
                logger.warning("Exporter %s failed for task %s: %s", type(exporter).__name__, task_id, exc)
                delivered = False
        return delivered

    def _dispatch_to_exporters(
        self,
        task_id: str,
        steps: list[Behavior],
        *,
        chained: bool = True,
    ) -> None:
        """Send a task's steps without waiting on the network.

        Local exporters run inline. Remote reports retain a snapshot of the raw
        steps until privacy resolves, then redact before the exporter chains it.
        """
        agent_id = steps[0].agent_id if steps else ""
        queued: list[Any] = []
        for exporter in self._exporters:
            if getattr(exporter, "runs_inline", False):
                self._send_to([exporter], agent_id, task_id, self._build_step_dicts(steps), chained=chained)
            else:
                queued.append(exporter)
        if queued:
            self._arm_exit_flush()
            self._dispatcher.submit_factory(
                lambda: self._prepare_trace_report(queued, agent_id, task_id, steps, chained=chained)
            )

    def _prepare_trace_report(
        self, exporters: list[Any], agent_id: str, task_id: str, steps: list[Behavior], *, chained: bool,
    ) -> Callable[[], object]:
        """Called only after queue admission; reserve raw bytes before copying."""
        return self._prepare_remote_report(
            steps,
            remote=(self._settings.effective_log_location or "").startswith(("http://", "https://")),
            redact=lambda items: [self._private_step(step) for step in items],
            copy=lambda items: [step.model_copy(deep=True) for step in items],
            deliver=lambda items: self._send_to(
                exporters, agent_id, task_id, self._build_step_dicts(items, remote=True), chained=chained,
            ),
        )

    def _prepare_remote_report(
        self, value: Any, *, redact: Callable[[Any], Any], copy: Callable[[Any], Any],
        deliver: Callable[[Any], object], remote: bool = True,
    ) -> Callable[[], object]:
        """Reserve raw bytes after queue admission, then take an owned snapshot."""
        settings = self._settings
        generation = settings._payloads_fallback_generation
        unresolved = remote and not settings._payloads_resolved
        deadline = time.monotonic() + max(0.0, settings.payloads_resolution_timeout_seconds)
        retained = 0
        private = not unresolved and (settings._remote_payloads if remote else settings.log_payloads) == "metadata_only"
        if unresolved:
            reservation = self._reserve_raw_bytes(value)
            private = reservation is None
            retained = reservation or 0
        try:
            snapshot = redact(value) if private else copy(value)
        except BaseException:
            with self._raw_report_lock:
                self._raw_report_bytes -= retained
            raise

        def send() -> object:
            nonlocal snapshot
            try:
                if remote:
                    self._resolve_remote_payloads(deadline=deadline)
                force_private = (
                    (settings._remote_payloads if remote else settings.log_payloads) == "metadata_only"
                    or (remote and generation != settings._payloads_fallback_generation)
                    or (unresolved and time.monotonic() >= deadline)
                )
                return deliver(redact(snapshot) if force_private and not private else snapshot)
            finally:
                snapshot = None
                with self._raw_report_lock:
                    self._raw_report_bytes -= retained

        return send

    def _resolve_remote_payloads(self, *, deadline: float | None = None) -> None:
        """Resolve privacy before preparing any remote report, including incidents."""
        locations = (self._settings.effective_log_location, self._settings.effective_incident_location)
        if self._settings._payloads_resolved or not any(
            (location or "").startswith(("http://", "https://")) for location in locations
        ):
            return
        try:
            if self._platform is not None and not self._settings._pending_registrations:
                self.fetch_policies()
        except (PolicyLoadError, PolicyFetchError, KyvvuConfigError) as exc:
            logger.warning("Could not resolve trace privacy: %s", exc)
        self._settings._finish_payloads_resolution(deadline=deadline)

    def _submit_report(self, job: Any) -> None:
        """Queue *job* on the report worker and arm the exit flush once."""
        self._arm_exit_flush()
        self._dispatcher.submit(job)

    def _arm_exit_flush(self) -> None:
        """Register the ``atexit`` flush on first use (idempotent).

        The hook holds the dispatcher, not the runner. A runner that goes out
        of scope is not kept alive until exit, but what it queued is still
        delivered: previously the hook held the runner by weak reference and
        flushed through it, so a runner dropped before exit -- as a
        kyvvu-claude hook process does with every one it builds -- lost its
        queued incidents silently. The dispatcher costs nothing extra to keep:
        its worker thread already references it until the process ends.
        """
        if self._exit_flush_hook is not None:
            return
        dispatcher = self._dispatcher
        deadline = self._settings.report_exit_flush_seconds
        settings = self._settings

        def _flush_at_exit() -> None:
            settings._wake_payloads_resolution()
            dispatcher.flush(timeout=deadline)

        self._exit_flush_hook = _flush_at_exit
        atexit.register(_flush_at_exit)

    def flush(self, timeout: float | None = None) -> bool:
        """Wait for queued incident and trace reports to be attempted.

        ``end_task()`` and ``evaluate()`` only enqueue. A short-lived script
        that must not lose its trace calls this before exiting; it is also
        called automatically at interpreter exit with
        ``report_exit_flush_seconds`` as the deadline. A hard kill
        (``SIGKILL``) can still lose queued reports.

        Args:
            timeout: Seconds to wait; ``None`` waits until the queue is empty.

        Returns:
            ``True`` when everything queued so far has been attempted,
            ``False`` when the deadline passed first.
        """
        self._settings._wake_payloads_resolution()
        return self._dispatcher.flush(timeout)

    def report_status(self) -> ReportStatus:
        """Return the outbound report queue's counters.

        ``dropped`` is the number of reports refused because the queue was
        full (``report_queue_size``); each overflow is also a WARNING.
        """
        return self._dispatcher.status()

    def report_incident(self, payload: dict[str, Any]) -> None:
        """Route an incident payload to the configured incident sink.

        This is the single incident entry point shared by the engine's own
        ``_maybe_report_*`` helpers and by external consumers (e.g.
        kyvvu-claude). Incidents follow the trace output.

        Best-effort and off the caller's thread: a network sink is fed
        through the bounded report queue and sent by the background worker, so a slow platform cannot delay the step that raised the
        incident. A full queue drops the incident and counts it
        (:meth:`report_status`). Local sinks (stdout, file) run inline.

        Args:
            payload: The incident payload dict (``agent_id``,
                ``enforcement_point``,
                ``action``, ``risk_score``, ``violations``, optional
                ``task_id``/``action_id``/``step_name``/``kind``,
                ``timestamp``). It must be I-JSON: it is checked here, before
                it reaches any sink (OTLP included), and a payload that is not
                is dropped with a warning rather than altered.
        """
        exporter = self._incident_exporter
        if exporter is None:
            return
        def checked(value: dict[str, Any]) -> dict[str, Any]:
            result: dict[str, Any] = to_ijson(value, "incident")
            return result

        def private(value: dict[str, Any]) -> dict[str, Any]:
            return self._build_incident_payload(checked(value), remote=True, payloads="metadata_only")

        try:
            if getattr(exporter, "runs_inline", False):
                exporter.export_incident(self._build_incident_payload(checked(payload)))
                return
            self._arm_exit_flush()
            self._dispatcher.submit_factory(lambda: self._prepare_remote_report(
                payload, redact=private, copy=checked,
                deliver=exporter.export_incident,
            ))
        except ValueError as exc:
            logger.warning("incident payload is not I-JSON, dropped: %s", exc)

    def _build_incident_payload(self, payload: dict[str, Any], *, remote: bool = False, payloads: str | None = None) -> dict[str, Any]:
        """Prepare an incident at the same privacy boundary as a trace batch."""
        exported = dict(payload)
        if payloads is None:
            payloads = self._settings._remote_payloads if remote else self._settings.log_payloads
        if payloads == "metadata_only":
            if "step_name" in exported:
                exported["step_name"] = exported.get("kind", "step")
            exported["violations"] = [
                {**violation, "details": self._incident_details(violation.get("details"), payloads=payloads)}
                for violation in exported.get("violations", [])
            ]
        return exported

    def _maybe_report_registration_incident(
        self,
        agent_id: str,
        result: EvalResult,
        *,
        redact_details: bool = False,
    ) -> None:
        """Report a registration incident when violations are present.

        ``details`` follow ``log_payloads`` redaction, as a step incident's
        do; ``redact_details`` (registration ``store_metadata=False``) drops
        them entirely.
        """
        violated = [p for p in result.policies if p.violated]
        if not violated:
            return

        payload = {
            "agent_id": agent_id,
            "enforcement_point": "agent_registration",
            "action": result.action.value,
            "risk_score": result.risk_score,
            "violations": [
                {
                    "policy_name": p.name,
                    **({"policy_id": p.policy_id} if p.policy_id is not None else {}),
                    **({"manifest_id": p.manifest_id} if p.manifest_id is not None else {}),
                    **({"manifest_name": p.manifest_name} if p.manifest_name is not None else {}),
                    "rule_type": p.rule_type,
                    "severity": p.severity,
                    "details": None if redact_details else p.violation_details,
                }
                for p in violated
            ],
            "timestamp": utc_timestamp(datetime.now(timezone.utc)),
        }
        self.report_incident(payload)

    def _incident_details(self, details: Any, *, payloads: str | None = None) -> Any:
        """Redact a step violation's details as the trace redacts ``kyvvu.eval``.

        ``violation_details`` can copy payload values, so outside ``full``
        mode the incident carries the same redacted form as the trace.
        """
        if details is None or (payloads or self._settings.log_payloads) == "full":
            return details
        return _redact_details(details, "metadata_only")

    def _maybe_report_incident(self, intended: Behavior, result: EvalResult) -> None:
        """Report a step incident when violations are present."""
        violated = [p for p in result.policies if p.violated]
        if not violated:
            return

        payload = {
            "agent_id": intended.agent_id,
            "enforcement_point": "step_execution",
            "task_id": intended.task_id,
            **({"action_id": result.action_id} if result.action_id is not None else {}),
            "step_name": intended.step_name,
            "kind": intended.kind.value,
            "action": result.action.value,
            "risk_score": result.risk_score,
            "violations": [
                {
                    "policy_name": p.name,
                    **({"policy_id": p.policy_id} if p.policy_id is not None else {}),
                    **({"manifest_id": p.manifest_id} if p.manifest_id is not None else {}),
                    **({"manifest_name": p.manifest_name} if p.manifest_name is not None else {}),
                    "rule_type": p.rule_type,
                    "severity": p.severity,
                    "details": p.violation_details,
                }
                for p in violated
            ],
            "timestamp": utc_timestamp(datetime.now(timezone.utc)),
        }
        self.report_incident(payload)
