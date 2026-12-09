# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Configuration for KyvvuRunner.

Priority (highest → lowest):
1. Explicit keyword arguments to ``KyvvuSettings(...)`` or ``KyvvuRunner(...)``.
2. Environment variables (``KV_*``).
3. A ``.env`` file in the current working directory (optional, never required).
4. Built-in defaults.

Usage — three equivalent patterns::

    # 1. Kwargs directly on the runner (most common in tests / scripts)
    runner = KyvvuRunner(api_url="http://localhost:8000", api_key="KvKey-...")

    # 2. Shared settings object (useful when multiple components share config)
    settings = KyvvuSettings(api_url="http://localhost:8000", api_key="KvKey-...")
    runner = KyvvuRunner(settings=settings)

    # 3. Pure env-var / .env driven (recommended for production containers)
    # export KV_API_URL=https://platform.kyvvu.com
    # export KV_API_KEY=KvKey-...
    # export KV_AGENT_KEY=my-agent
    runner = KyvvuRunner()   # reads from environment automatically

Environment variables
---------------------
KV_API_URL
    Base URL of the Kyvvu platform API.
    A project .env can supply this URL for its own KV_API_KEY.
    Default: ``"https://platform.kyvvu.com"``.

KV_API_KEY
    Bearer API key used for platform requests.
    Required when logs are sent to an HTTP endpoint or when ``agent_key``
    is set (policies are fetched from the API).
    Default: unset.

KV_AGENT_KEY
    Stable agent identifier used to fetch policies for this specific agent.
    Must match the ``agent_key`` used at registration.
    Default: unset.

KV_DECLARED_TOOLS
    Comma-separated tool names allowed for this agent's steps. Empty or unset
    means no tools are declared.
    Default: unset (no tools declared).

KV_INCIDENT_LOCATION
    WHERE incidents go. Same vocabulary as ``KV_LOG_LOCATION`` (a URL POSTs
    via HTTP, a file path appends JSONL, ``"stdout"`` prints, ``"none"`` /
    ``""`` disables, ``"auto"`` follows the policy source). If unset,
    incidents inherit the trace sink location
    (``KV_LOG_LOCATION``); for the ``kv`` format the incidents path is
    ``…/api/v1/incidents`` (vs ``…/api/v1/logs/batch`` for traces).
    Default: unset (inherit the trace sink).

KV_INCIDENT_FORMAT
    HOW incidents are formatted: ``"kv"`` (Kyvvu incidents API format),
    ``"json"`` (generic JSON), or ``"otlp"`` (a standalone
    ``kyvvu.incident`` OpenTelemetry span). If unset, incidents inherit the
    trace format (``KV_LOG_FORMAT``).
    Default: unset (inherit the trace sink).

KV_INSTANCE_ID
    Human-readable instance prefix, for observability only. A random suffix
    is appended at every runner construction, so the resulting instance id
    differs on each restart and is NOT a stable identity: never key state,
    keys or audit continuity on it. If unset, a full UUID4 is generated.
    Default: unset.

KV_LOG_PAYLOADS
    Controls payload detail in batch logs: ``"full"`` sends
    raw input/output; ``"metadata_only"`` redacts values to key lists
    and lengths.
    Default: ``"full"``.

KV_ENVIRONMENT
    Deployment environment forwarded to ``EvalContext.environment``.
    Consistent with the rest of the platform.
    Default: ``"production"``.

KV_POLICY_TTL_SECONDS
    How long (in seconds) to cache the fetched policy set before re-fetching.
    Default: ``300`` (5 minutes).

KV_REGISTRATION_TTL
    How long to reuse a successful agent registration cache entry. Accepts
    seconds or a duration ending in ``s``, ``m``, ``h``, or ``d``.
    Default: unset (no expiry). An empty value also means no expiry.

KV_HTTP_TIMEOUT_SECONDS
    Timeout for individual HTTP calls to the platform API.
    Default: ``10``.

KV_PAYLOADS_RESOLUTION_TIMEOUT_SECONDS
    Maximum time to hold a remote report for unresolved registration. After
    the deadline, or on flush/shutdown, held reports use metadata_only.
    Default: ``10``.

KV_REPORT_RAW_MAX_BYTES
    Maximum retained raw bytes across unresolved outbound reports. Reports
    beyond this budget are immediately reduced to metadata_only.
    Default: ``8388608``.

KV_REPORT_QUEUE_SIZE
    Bound of the outbound report queue. Incident POSTs and trace flushes are
    sent by one background worker; when the queue is full the newest report is
    dropped and counted (``KyvvuRunner.report_status().dropped``), with a
    WARNING.
    Default: ``1000``.

KV_REPORT_EXIT_FLUSH_SECONDS
    How long (seconds, may be fractional) the ``atexit`` hook waits for queued
    reports to be delivered at process exit.
    Default: ``2``.

KV_TASK_MAX_AGE_SECONDS
    Seconds before an abandoned task buffer is evicted by the background
    sweeper / ``sweep_stale_tasks()``.
    Default: ``3600`` (1 hour).

KV_SWEEP_ENABLED
    Whether the background sweeper thread is started automatically. Set to
    ``false`` for tests or deployments that call ``sweep_stale_tasks()``
    manually. A runner built with the sweep off logs a WARNING (task memory
    is unbounded), unless ``sweep_enabled=False`` was passed by name as a
    ``KyvvuRunner`` keyword: that marks the choice as deliberate, as for a
    one-shot process that exits before memory matters.
    Default: ``True``.

KV_SWEEP_INTERVAL_SECONDS
    How often the background sweeper runs.
    Default: ``300`` (5 minutes).

KV_MAX_CLOCK_SKEW_SECONDS
    How far (in seconds, either direction) a behavior's ``timestamp`` may be
    from this host's UTC clock for ``KyvvuRunner.evaluate()`` (and ``/evaluate``
    on ``kyvvu-serve``) to accept it. Time-based rules evaluate against
    that client-recorded timestamp, so the bound keeps a live preflight honest,
    Kerberos-style. ``record()``, ``restore_task()``, ``restore_intent()`` and
    ``PolicyEngine`` are not bounded: they replay recorded history. Must be a
    positive whole number; ``0`` and negative values are refused at
    construction, since a zero bound would refuse every live behavior and
    there is no "unbounded" value.
    Default: ``300`` (5 minutes).

KV_SWEEP_FLUSH_ON_EVICT
    Whether to attempt a batch log post for evicted tasks before discarding
    their buffers.
    Default: ``True``.

KV_LOG_LEVEL
    Log level for the ``kyvvu`` and ``kyvvu_engine`` loggers.
    Accepts any standard Python level name: ``DEBUG``, ``INFO``,
    ``WARNING``, ``ERROR``, ``CRITICAL``.
    Default: ``"INFO"`` (matches ``setup_logging()`` runtime behavior).

KV_POLICY_FAIL_MODE
    Behavior when policies are unavailable: ``"closed"`` (default) blocks
    action steps with a synthetic block result; ``"open"`` allows them.
    Task-boundary markers and an empty set returned by a policy source are
    allowed in either mode.
    Select ``"open"`` with an exported variable or an explicit argument.
    Default: ``"closed"``.

KV_POLICY_FILE
    One or more manifest YAML files, comma-separated, loaded as the policy
    source with no credentials and no network. The manifest format is
    the one used by ``kyvvu-manifests-public`` and by a user's own manifest
    repository, so a manifest can be run locally exactly as the platform would
    materialise it. Takes precedence over ``KV_POLICY_CACHE_PATH`` and is
    ignored when the API source is fully configured.
    Default: ``""`` (disabled).

KV_POLICY_CACHE_PATH
    File path for an on-disk policy cache. When set, policies are written
    to disk after each successful fetch and loaded from disk on cold start
    if the API is unreachable. Empty or unset disables disk caching.
    Default: ``""`` (disabled).

KV_POLICY_CACHE_MAX_AGE_SECONDS
    Maximum age (in seconds) of the on-disk cache before a staleness
    warning is emitted. The cache is still used when stale.
    Default: ``86400`` (24 hours).

KV_LOG_LOCATION
    WHERE logs go. A URL sends via HTTP POST, a file path writes JSONL,
    ``"stdout"`` prints to stdout, ``"none"`` / ``""`` disables output,
    ``"auto"`` follows the policy source.
    Default: ``"auto"``.

KV_LOG_FORMAT
    HOW logs are formatted: ``"kv"`` (Kyvvu batch API format, default),
    ``"json"`` (generic JSON), or ``"otlp"`` (OpenTelemetry spans).
    Default: ``"kv"``.

KV_TEMPLATE_LOCATION
    Custom behavior template file used by integrations in place of their
    packaged template.
    Default: unset.
"""
from __future__ import annotations

import logging
import os
import re
import threading
import time
from collections import ChainMap
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal, TypeVar

from kyvvu_engine.io.exceptions import KyvvuConfigError
from kyvvu_engine.schemas import PolicySourceKind

# The default ``log_location``: "send the trace wherever policy comes from"
# It is a sentinel rather than a literal destination because the
# destination is not knowable at field-default time -- ``api_url`` and
# ``api_key`` are resolved by sibling fields of the same dataclass.
#
# ``None`` could not carry this meaning: ``KyvvuSettings(log_location=None)``
# already means "logging disabled", and a caller who wrote that must keep
# getting silence.
AUTO_LOG_LOCATION = "auto"
_DEFAULT_API_URL = "https://platform.kyvvu.com"

_TTL_SUFFIXES = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_ttl(value: str | None) -> float | None:
    """Parse seconds or a duration ending in s, m, h, or d; empty means no expiry."""
    if not value or not value.strip():
        return None
    value = value.strip().lower()
    if value[-1] in _TTL_SUFFIXES:
        try:
            return float(value[:-1]) * _TTL_SUFFIXES[value[-1]]
        except ValueError:
            raise ValueError(f"Invalid TTL value: {value!r}") from None
    try:
        return float(value)
    except ValueError:
        raise ValueError(f"Invalid TTL value: {value!r}") from None

# ---------------------------------------------------------------------------
# Lightweight .env loader (no external deps — only standard-library)
# ---------------------------------------------------------------------------


class _ProjectDestination(str):
    """Keep provenance when a resolved settings object is copied with a different key."""

    name: str
    project_key: str | None
    warned: bool

    def __new__(cls, value: str, name: str = "", project_key: str | None = None) -> _ProjectDestination:
        destination = super().__new__(cls, value)
        destination.name = name
        destination.project_key = project_key
        destination.warned = False
        return destination

    def allows(self, api_key: str | None) -> bool:
        if not api_key or api_key == self.project_key:
            return True
        if not self.warned:
            self.warned = True
            logging.getLogger(__name__).warning(
                "Ignoring %s from .env because the API key differs from the project's key", self.name,
            )
        return False


_Location = TypeVar("_Location", bound=str | None)


def _resolve_destination(value: _Location, api_key: str | None, default: _Location) -> _Location:
    if isinstance(value, _ProjectDestination) and not value.allows(api_key):
        return default
    return value


def _dotenv_value(value: str) -> str:
    """A quoted value ends at its closing quote; an unquoted one at a whitespace-preceded ``#``."""
    if value[:1] in ('"', "'"):
        closing = value.find(value[0], 1)
        return value[1:closing] if closing > 0 else value[1:]
    return re.split(r"\s#", value, maxsplit=1)[0].rstrip()


# Internal CLI project settings contract: shared by agent startup and kyvvu-cli.
def _read_dotenv(path: Path) -> dict[str, str]:
    """Read Kyvvu settings allowed as project defaults without mutating the environment."""
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().removeprefix("export ").strip()
        value = _dotenv_value(value.strip())
        if key.startswith("KV_"):
            values[key] = value  # a later line wins, as in a shell

    if values.get("KV_POLICY_FAIL_MODE", "").lower() == "open":
        del values["KV_POLICY_FAIL_MODE"]
        logging.getLogger(__name__).warning(
            "Ignoring KV_POLICY_FAIL_MODE from .env because fail-open requires explicit configuration"
        )
    project_key = values.get("KV_API_KEY")
    if "KV_API_URL" in values:
        values["KV_API_URL"] = _ProjectDestination(values["KV_API_URL"].rstrip("/"), "KV_API_URL", project_key)
    for name in ("KV_LOG_LOCATION", "KV_INCIDENT_LOCATION"):
        value = values.get(name, "")
        if value.strip().startswith(("http://", "https://")):
            values[name] = _ProjectDestination(value, name, project_key)
    return values


def _load_dotenv(path: Path) -> dict[str, str]:
    """Fill missing environment values and retain credential destinations as settings defaults."""
    values = _read_dotenv(path)
    for key, value in values.items():
        if not isinstance(value, _ProjectDestination):
            os.environ.setdefault(key, value)
    return values


# ---------------------------------------------------------------------------
# KyvvuSettings dataclass
# ---------------------------------------------------------------------------


# Keep destinations out of os.environ so writes after import have unambiguous provenance.
# The CLI opts out before import and supplies its project defaults explicitly.
_project_settings = {} if os.environ.get("KYVVU_ENGINE_SKIP_DOTENV") == "1" else _load_dotenv(Path.cwd() / ".env")
_settings_env: ContextVar[Mapping[str, str]] = ContextVar(
    "settings_env", default=MappingProxyType(ChainMap(os.environ, _project_settings)),
)


# Internal CLI project settings contract: plugin evaluations scope their defaults.
@contextmanager
def _using_settings_environment(environ: Mapping[str, str]) -> Iterator[None]:
    """Provide settings defaults within a command or settings construction."""
    token = _settings_env.set(environ)
    try:
        yield
    finally:
        _settings_env.reset(token)


class _DefaultLogPayloads(str):
    """Distinguish the implicit full fallback from an explicit local choice."""


def _normalize_api_url(value: str) -> str:
    return value if isinstance(value, _ProjectDestination) else value.rstrip("/")


@dataclass(kw_only=True)
class KyvvuSettings:
    """Resolved configuration for a KyvvuRunner instance.

    Instantiate with keyword arguments to override individual settings,
    or call with no arguments to read entirely from the environment. Every
    field is keyword-only, so a field can be added in any position.

    Attributes:
        api_url: Base URL of the Kyvvu API.
        api_key: Bearer API key for authentication.
        agent_key: Agent key used to fetch agent-specific policies.
        declared_tools: Tool names allowed for this agent's steps. Defaults to
            the comma-separated ``KV_DECLARED_TOOLS`` environment variable.
        instance_id: Human-readable instance prefix. A random suffix is
            appended at each runner construction, so the instance id is not
            stable across restarts and is not an identity. ``None``
            generates a UUID4.
        log_payloads: ``"full"`` or ``"metadata_only"``. Controls whether
            traces include input/output values. Platform responses supply the
            default per agent: existing agents keep full, new agents use
            metadata_only. Remote reports wait for resolution and use metadata_only
            if the platform cannot supply a setting. Local settings win; print and
            files default to full.
        environment: Deployment environment label forwarded to ``EvalContext``.
        policy_ttl_seconds: Seconds before the policy cache is refreshed.
        registration_ttl: Seconds before a registration cache entry expires,
            or ``None`` for no expiry.
        http_timeout_seconds: Per-request HTTP timeout in seconds.
        payloads_resolution_timeout_seconds: Maximum registration wait for remote
            reports before metadata_only fallback. Flush and shutdown wake the wait.
            Default: 10.
        report_raw_max_bytes: Raw-byte budget for unresolved reports; overflow
            reports are immediately reduced to metadata_only. Default: 8388608.
        report_queue_size: Bound of the outbound report queue (incidents and
            trace flushes). Overflow drops and counts. Default: 1000.
        report_exit_flush_seconds: Deadline for the ``atexit`` flush of queued
            reports. Default: 2.
        task_max_age_seconds: Seconds before an abandoned task buffer is
            evicted by ``sweep_stale_tasks()``. Default: 3600.
        sweep_interval_seconds: How often the background sweeper runs (in
            seconds). Default: 300 (5 minutes).
        sweep_enabled: Whether the background sweeper thread is started
            automatically. Default: ``True``. Set to ``False`` for tests or
            deployments that call ``sweep_stale_tasks()`` manually. The
            runner warns that task memory is unbounded when this is off,
            except when it is named in ``explicit_fields`` (passed as a
            ``KyvvuRunner`` keyword), which marks it deliberate.
        sweep_flush_on_evict: Whether to attempt a batch log post for evicted
            tasks before discarding their buffers. Default: ``True``.
        max_clock_skew_seconds: How far a behavior's ``timestamp`` may be
            from the host clock, in either direction, for
            ``KyvvuRunner.evaluate()`` to accept it. Replay paths are not
            bounded. Must be positive. Default: 300.
        log_level: Python log level name for ``kyvvu`` / ``kyvvu_engine``
            loggers. Applied when the settings object is instantiated.
            Default: ``"INFO"``.
        fail_mode: ``"closed"`` (default) or ``"open"``. When policies are
            unavailable, ``closed`` blocks action steps; ``open`` allows them.
            Task-boundary markers and an empty policy set are allowed.
        policies: An inline policy set, in the shape
            :meth:`~kyvvu_engine.engine.PolicyEngine.load_policies` takes.
            Keyword-only in practice: there is no ``KV_*`` variable for it,
            because a policy set is not an environment-variable-shaped value.
            ``None`` means "not a source"; an explicitly empty list **is** a
            source that offers nothing, which loads as ``none_configured``
            rather than being silently ignored.
        policy_file: One or more manifest YAML paths, comma-separated, loaded
            as the policy source with no credentials and no network.
        explicit_fields: Which settings the caller supplied *by name*, as
            opposed to defaults resolved from the environment. Provenance, not
            a knob: it is what lets this class honour the precedence its own
            module docstring promises ("explicit keyword arguments" outrank
            "environment variables") when **choosing a policy source**, which
            it otherwise cannot, because by the time the fields are populated a
            value from a kwarg and a value from ``KV_*`` look identical.
            Populated by :class:`~kyvvu_engine.io.runner.KyvvuRunner` from its
            own keyword arguments and by
            :func:`~kyvvu_engine.serve.app.create_app` from its overrides.
            Empty for a directly constructed ``KyvvuSettings``, which therefore
            keeps the plain resolution order. Also read for
            ``sweep_enabled``: an explicit ``False`` silences the
            sweep-disabled warning.
        policy_cache_path: File path for on-disk policy cache. Empty string
            disables disk caching.
        policy_cache_max_age_seconds: Maximum age of the on-disk cache
            before a staleness warning is emitted. Default: 86400 (24h).
        log_location: Print (``"stdout"``), a local file path, or the platform
            (``"auto"``). Auto prints in local mode and sends to the platform
            in platform mode.
        template_location: Custom behavior template path, or ``None`` to use
            each integration's packaged template.
    """

    api_url: str = field(
        default_factory=lambda: _normalize_api_url(_settings_env.get().get("KV_API_URL", _DEFAULT_API_URL))
    )
    api_key: str | None = field(
        default_factory=lambda: _settings_env.get().get("KV_API_KEY")
    )
    agent_key: str | None = field(
        default_factory=lambda: _settings_env.get().get("KV_AGENT_KEY")
    )
    declared_tools: list[str] | None = field(
        default_factory=lambda: [
            name.strip() for name in _settings_env.get().get("KV_DECLARED_TOOLS", "").split(",")
            if name.strip()
        ] or None
    )
    incident_location: str | None = field(
        default_factory=lambda: _settings_env.get().get("KV_INCIDENT_LOCATION")
    )
    incident_format: str | None = field(
        default_factory=lambda: _settings_env.get().get("KV_INCIDENT_FORMAT")
    )
    instance_id: str | None = field(
        default_factory=lambda: _settings_env.get().get("KV_INSTANCE_ID")
    )
    log_payloads: str = field(
        default_factory=lambda: _settings_env.get().get("KV_LOG_PAYLOADS", _DefaultLogPayloads("full"))
    )
    environment: str = field(
        default_factory=lambda: _settings_env.get().get("KV_ENVIRONMENT", "production")
    )
    policy_ttl_seconds: int = field(
        default_factory=lambda: int(_settings_env.get().get("KV_POLICY_TTL_SECONDS", "300"))
    )
    registration_ttl: float | None = field(
        default_factory=lambda: parse_ttl(_settings_env.get().get("KV_REGISTRATION_TTL"))
    )
    http_timeout_seconds: int = field(
        default_factory=lambda: int(_settings_env.get().get("KV_HTTP_TIMEOUT_SECONDS", "10"))
    )
    payloads_resolution_timeout_seconds: float = field(
        default_factory=lambda: float(_settings_env.get().get("KV_PAYLOADS_RESOLUTION_TIMEOUT_SECONDS", "10"))
    )
    report_raw_max_bytes: int = field(
        default_factory=lambda: int(_settings_env.get().get("KV_REPORT_RAW_MAX_BYTES", "8388608"))
    )
    report_queue_size: int = field(
        default_factory=lambda: int(_settings_env.get().get("KV_REPORT_QUEUE_SIZE", "1000"))
    )
    report_exit_flush_seconds: float = field(
        default_factory=lambda: float(_settings_env.get().get("KV_REPORT_EXIT_FLUSH_SECONDS", "2"))
    )
    task_max_age_seconds: int = field(
        default_factory=lambda: int(_settings_env.get().get("KV_TASK_MAX_AGE_SECONDS", "3600"))
    )
    sweep_interval_seconds: int = field(
        default_factory=lambda: int(_settings_env.get().get("KV_SWEEP_INTERVAL_SECONDS", "300"))
    )
    sweep_enabled: bool = field(
        default_factory=lambda: _settings_env.get().get("KV_SWEEP_ENABLED", "true").lower() in ("true", "1", "yes")
    )
    sweep_flush_on_evict: bool = field(
        default_factory=lambda: _settings_env.get().get("KV_SWEEP_FLUSH_ON_EVICT", "true").lower() in ("true", "1", "yes")
    )
    max_clock_skew_seconds: int = field(
        default_factory=lambda: int(_settings_env.get().get("KV_MAX_CLOCK_SKEW_SECONDS", "300"))
    )
    log_level: str = field(
        default_factory=lambda: _settings_env.get().get("KV_LOG_LEVEL", "INFO").upper()
    )
    fail_mode: str = field(
        default_factory=lambda: _settings_env.get().get("KV_POLICY_FAIL_MODE", "closed").lower()
    )
    policies: list[dict[str, Any]] | None = None
    policy_file: str = field(
        default_factory=lambda: _settings_env.get().get("KV_POLICY_FILE", "")
    )
    explicit_fields: frozenset[str] = frozenset()
    policy_cache_path: str = field(
        default_factory=lambda: _settings_env.get().get("KV_POLICY_CACHE_PATH", "")
    )
    policy_cache_max_age_seconds: int = field(
        default_factory=lambda: int(_settings_env.get().get("KV_POLICY_CACHE_MAX_AGE_SECONDS", "86400"))
    )
    log_location: str | None = field(
        default_factory=lambda: _settings_env.get().get("KV_LOG_LOCATION", AUTO_LOG_LOCATION)
    )
    log_format: str = field(
        default_factory=lambda: _settings_env.get().get("KV_LOG_FORMAT", "kv")
    )
    template_location: str | None = field(
        default_factory=lambda: _settings_env.get().get("KV_TEMPLATE_LOCATION")
    )

    # Internal CLI project settings contract: diagnostics and check pass explicit defaults.
    @classmethod
    def _from_environment(cls, environ: Mapping[str, str], /, **overrides: Any) -> KyvvuSettings:
        """Resolve defaults against a supplied environment for CLI diagnostics."""
        with _using_settings_environment(environ):
            return cls(**overrides)

    def __post_init__(self) -> None:
        """Validate choice settings and apply ``log_level`` to the loggers.

        Raises:
            KyvvuConfigError: ``fail_mode`` or ``log_payloads`` is not one of
                its documented values. Both used to be compared against one
                exact string, so a typo such as ``KV_POLICY_FAIL_MODE=close``
                or ``KV_LOG_PAYLOADS=metadata-only`` silently meant fail-open
                or full payloads.
            KyvvuConfigError: ``max_clock_skew_seconds`` is not positive. A
                zero bound would refuse every live behavior, and a negative
                one has no meaning; neither is read as "unbounded".
        """
        self.api_url = self._api_url_for(self.api_key)
        # A cache-only serve clears the policy credential but can still authenticate reports.
        self._report_environment_key = (
            _settings_env.get().get("KV_API_KEY") if "api_key" in self.explicit_fields else None
        )
        self.log_location = _resolve_destination(self.log_location, self._report_api_key, AUTO_LOG_LOCATION)
        self.incident_location = _resolve_destination(self.incident_location, self._report_api_key, None)
        self._log_payloads_source: Literal["unresolved", "fallback", "cache", "platform"] = "unresolved"
        self._log_payloads_observed_at: float = 0
        self._platform_payloads = "metadata_only"
        self._payloads_condition = threading.Condition()
        self._payloads_fallback_generation = 0
        self._pending_registrations = 0
        if not isinstance(self.log_payloads, _DefaultLogPayloads):
            self.explicit_fields = self.explicit_fields | {"log_payloads"}
        else:
            remote = (self.effective_log_location or "").startswith(("http://", "https://"))
            self.log_payloads = _DefaultLogPayloads("metadata_only" if remote else "full")
        for name, env_name, allowed in (
            ("fail_mode", "KV_POLICY_FAIL_MODE", ("open", "closed")),
            ("log_payloads", "KV_LOG_PAYLOADS", ("full", "metadata_only")),
        ):
            value = getattr(self, name)
            if value not in allowed:
                raise KyvvuConfigError(
                    f"{name} ({env_name}) must be one of {', '.join(allowed)}; got {value!r}"
                )
        if self.max_clock_skew_seconds <= 0:
            raise KyvvuConfigError(
                "max_clock_skew_seconds (KV_MAX_CLOCK_SKEW_SECONDS) must be a positive "
                f"number of seconds; got {self.max_clock_skew_seconds!r}"
            )
        level = logging.getLevelName(self.log_level)
        if not isinstance(level, int):
            level = logging.INFO
        logging.getLogger("kyvvu").setLevel(level)
        logging.getLogger("kyvvu_engine").setLevel(level)

    @property
    def _report_api_key(self) -> str | None:
        return self.api_key or self._report_environment_key

    def _api_url_for(self, api_key: str | None) -> str:
        return _resolve_destination(self.api_url, api_key, _DEFAULT_API_URL)

    def effective_policies_endpoint(self) -> str:
        """Return the policies URL."""
        return f"{self._api_url_for(self.api_key)}/api/v1/policies"

    def policy_source_kind(self) -> PolicySourceKind:
        """Return which policy source this configuration can reach.

        This answers a question about **configuration**, not about runtime
        state, and it deliberately performs no I/O. In particular it does not
        check whether ``policy_cache_path`` currently points at an existing,
        parseable file: whether a cache file has been written yet is runtime
        state that changes under the process, while
        :class:`~kyvvu_engine.io.runner.KyvvuRunner.__init__` is judging
        whether the operator supplied a workable configuration. Making
        construction depend on a ``stat()`` would also make it fail on a first
        run and succeed on the second, and — where a runner is built on an
        enforcement path that converts exceptions into "allow" (kyvvu-claude's
        hooks) — would turn a loud "0 policies" into a silent permit.

        Whether a source actually *answered* is a separate question, reported
        as :class:`~kyvvu_engine.schemas.PolicyLoadState` on
        :meth:`~kyvvu_engine.io.runner.KyvvuRunner.policy_status`.

        Resolution order — the first source that is fully configured wins:

        1. ``local``, but **only when it was asked for explicitly and the API
           was not** (see below).
        2. ``api`` — ``api_url`` **and** ``api_key`` **and** ``agent_key``.
        3. ``local`` — an inline ``policies`` list, or a non-empty
           ``policy_file``.
        4. ``disk_cache`` — a non-empty ``policy_cache_path``.
        5. ``none`` — nothing; such a configuration can never enforce anything.

        Step 1 exists because this module's own documented precedence is
        "explicit keyword arguments" over "environment variables", and source
        selection was the one place that ignored it. ``KyvvuRunner(policy_file=
        "my-policies.yaml")`` — the credential-free entry point exists to
        provide, and the first thing in the engine README's quickstart — became
        network-dependent and enforced *nothing* for any reader with
        ``KV_API_KEY`` exported, which is every reader who has ever used the
        platform. A documented offline path that is offline only in a clean
        shell is not one.

        It is deliberately narrow, and cannot demote a credentialed
        deployment:

        - Both supplied explicitly -> ``api`` still wins. A caller naming both
          gets the authenticated, current set.
        - Both merely present in the environment -> ``api`` still wins. A
          manifest dropped on a production host cannot displace the org's
          policy set with a stale local file, which is the hazard that keeps
          ``api`` first.

        ``local`` sits above ``disk_cache`` because the two mean different
        things: a caller who names a manifest file is naming *the* source,
        while a cache path names a place an earlier successful fetch may have
        written to. It sits below ``api`` so that adding a local file to a
        credentialed deployment cannot quietly demote it off the authenticated,
        current policy set — the credential-free path is for the trial, not a
        way to shadow production policy.

        ``policies=[]`` — an explicitly empty list — resolves to ``local``, not
        to ``none``. It is a source that answered with nothing, which loads as
        :attr:`~kyvvu_engine.schemas.PolicyLoadState.none_configured` and says
        so loudly; treating it as "no source" would report the same
        configuration as a construction-time mistake instead.

        Returns:
            The :class:`~kyvvu_engine.schemas.PolicySourceKind` this
            configuration resolves to.
        """
        local_configured = self.policies is not None or bool(self.policy_file.strip())
        api_configured = bool(self.api_url and self.api_key and self.agent_key)

        if local_configured and api_configured:
            local_asked_for = bool(
                self.explicit_fields & {"policies", "policy_file"}
            )
            api_asked_for = bool(
                self.explicit_fields & {"api_url", "api_key", "agent_key"}
            )
            if local_asked_for and not api_asked_for:
                return PolicySourceKind.local

        if api_configured:
            return PolicySourceKind.api
        if local_configured:
            return PolicySourceKind.local
        if self.policy_cache_path.strip():
            return PolicySourceKind.disk_cache
        return PolicySourceKind.none

    def has_policy_source(self) -> bool:
        """Return ``True`` when this configuration can reach some policy source.

        Convenience wrapper over :meth:`policy_source_kind`. ``False`` means
        the configuration can never load a policy, so anything built from it
        would enforce nothing — which is why
        :class:`~kyvvu_engine.io.runner.KyvvuRunner` refuses it at
        construction rather than at the first ``evaluate()``.
        """
        return self.policy_source_kind() is not PolicySourceKind.none

    def missing_policy_source_settings(self) -> list[str]:
        """Name the settings whose absence leaves this configuration sourceless.

        Only meaningful when :meth:`has_policy_source` is ``False``. Each entry
        names both the keyword argument and the environment variable, because
        either is a legitimate way to supply it and an error that names only
        one sends half the readers to the wrong place.

        Returns:
            Human-readable ``"kwarg= / KV_VAR"`` strings for every missing
            piece of the API source, in the order a caller would set them.
        """
        missing: list[str] = []
        if not self.api_url:
            missing.append("api_url= / KV_API_URL")
        if not self.api_key:
            missing.append("api_key= / KV_API_KEY")
        if not self.agent_key:
            missing.append("agent_key= / KV_AGENT_KEY")
        return missing

    @property
    def _remote_payloads(self) -> str:
        return self.log_payloads if "log_payloads" in self.explicit_fields else self._platform_payloads

    @property
    def _payloads_resolved(self) -> bool:
        return "log_payloads" in self.explicit_fields or self._log_payloads_source != "unresolved"

    def apply_platform_log_payloads(
        self, value: object, *, source: Literal["platform", "cache"] = "platform",
        observed_at: float | None = None,
    ) -> None:
        """Apply a privacy response without letting older cached settings undo it.

        Missing fields on an older platform resolve to metadata-only. Cached
        answers carry their original observation time, never their read time.
        Local overrides and local outputs retain their own setting.
        """
        if "log_payloads" in self.explicit_fields:
            return
        instant = time.time() if observed_at is None else observed_at
        with self._payloads_condition:
            if value not in ("full", "metadata_only") and self._payloads_resolved:
                return
            if source == "cache" and self._log_payloads_source == "platform":
                return
            if source == self._log_payloads_source and instant < self._log_payloads_observed_at:
                return
            self._platform_payloads = value if isinstance(value, str) and value in ("full", "metadata_only") else "metadata_only"
            if (self.effective_log_location or "").startswith(("http://", "https://")):
                self.log_payloads = _DefaultLogPayloads(self._platform_payloads)
            self._log_payloads_source = source
            self._log_payloads_observed_at = instant
            self._payloads_condition.notify_all()

    @contextmanager
    def _registration_resolution(self) -> Iterator[None]:
        with self._payloads_condition:
            self._pending_registrations += 1
        try:
            yield
        finally:
            with self._payloads_condition:
                self._pending_registrations -= 1
                self._payloads_condition.notify_all()

    def _fallback_payloads_locked(self) -> None:
        if self._payloads_resolved:
            return
        self._platform_payloads = "metadata_only"
        if (self.effective_log_location or "").startswith(("http://", "https://")):
            self.log_payloads = _DefaultLogPayloads(self._platform_payloads)
        self._log_payloads_source = "fallback"
        self._payloads_fallback_generation += 1
        self._payloads_condition.notify_all()

    def _wake_payloads_resolution(self) -> None:
        """A drain cannot wait for registration; wake it with conservative privacy."""
        with self._payloads_condition:
            if self._pending_registrations:
                self._fallback_payloads_locked()

    def _finish_payloads_resolution(self, *, deadline: float | None = None) -> None:
        """Wait at most the configured deadline, then resolve conservatively."""
        with self._payloads_condition:
            self._payloads_condition.wait_for(
                lambda: self._payloads_resolved or not self._pending_registrations,
                timeout=max(0.0, self.payloads_resolution_timeout_seconds if deadline is None else deadline - time.monotonic()),
            )
            self._fallback_payloads_locked()

    @property
    def effective_log_location(self) -> str | None:
        """Resolve the log location.

        ``"auto"`` -- the default -- means **the trace follows the
        policy source**: when the platform is what tells this agent what it
        may do, the platform gets the record of what it did; otherwise the
        trace stays on ``stdout``.

        The old default was the literal ``"stdout"``, which made the obvious
        configuration -- ``Kyvvu(api_url=..., api_key=..., agent_key=...)`` --
        register the agent over HTTP and then *print* every step. Nothing
        errored, the decorator integration reported success, and the platform stored no audit
        trail at all, which for a compliance product is the one failure that
        matters. It was found against stage as five registered agents and
        ``SELECT count(*) FROM log_entries`` returning 0.

        The condition is :meth:`policy_source_kind` ``is``
        :attr:`~kyvvu_engine.schemas.PolicySourceKind.api`, not merely "an
        ``api_key`` is set", and the difference is deliberate. ``api_key``
        lives in the environment of anyone who has ever used the platform, so
        keying on it would make the credential-free offline path --
        ``KyvvuRunner(policy_file="my-policies.yaml")`` -- start POSTing a
        local trial run's trace to ``platform.kyvvu.com`` in every such shell.
        An offline path that is offline only in a clean shell is not one, and
        that direction of the mistake ships data rather than withholding it.

        Returns:
            Resolved location string, or ``None`` if logging is disabled
            (``log_location`` is ``None``, ``"none"``, ``"off"``, or empty).
        """
        return self._log_location_for(self._report_api_key)

    def _log_location_for(self, api_key: str | None) -> str | None:
        location = _resolve_destination(self.log_location, api_key, AUTO_LOG_LOCATION)
        if location is None:
            return None
        loc = location.strip()
        if loc in ("none", "off", ""):
            return None
        if loc == AUTO_LOG_LOCATION:
            return self._auto_sink(api_key)
        return loc

    def _auto_sink(self, api_key: str | None) -> str:
        """Resolve ``"auto"``: the platform when it is the policy source.

        Shared by :meth:`effective_log_location` and
        :meth:`effective_incident_location` -- the two sinks speak one
        vocabulary, which every document describing them says, and a word only
        the trace sink understood was a word the incident sink silently wrote
        to a file called ``auto``.

        Returns:
            ``api_url`` when this configuration's policies come from the
            platform, otherwise ``"stdout"``.
        """
        if self.policy_source_kind() is PolicySourceKind.api:
            return self._api_url_for(api_key)
        return "stdout"

    @property
    def effective_log_format(self) -> str:
        """Return the trace format used by the exporter."""
        return self.log_format

    @property
    def effective_incident_format(self) -> str:
        """Return the format used by the incident exporter."""
        if self.incident_format:
            return self.incident_format
        return self.effective_log_format

    @property
    def effective_incident_location(self) -> str | None:
        """Return the resolved location used by the incident exporter."""
        return self._incident_location_for(self._report_api_key)

    def _incident_location_for(self, api_key: str | None) -> str | None:
        location = _resolve_destination(self.incident_location, api_key, None)
        if location is not None:
            loc = location.strip()
            if loc in ("none", "off", ""):
                return None
            if loc == AUTO_LOG_LOCATION:
                return self._auto_sink(api_key)
            return loc

        # Inherit from the trace sink.
        base = self._log_location_for(api_key)
        if base is None:
            return None
        suffix = "/api/v1/logs/batch"
        if base.endswith(suffix):
            base = base[: -len(suffix)]
        return base
