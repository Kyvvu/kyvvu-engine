# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Client/platform version compatibility.

Two halves, both small:

- **The client announces itself.** :func:`client_headers` is sent on every
  request the engine, the decorator integration and the integrations make to the platform -- the
  registration, the policy fetch, the log batch and the incident. It names the
  engine, the decorator integration when there is one, the integration package, and the
  :data:`POLICY_SCHEMA_VERSION` this engine understands. Headers, so that it
  costs nothing on the hot path.
- **The client understands a refusal.** A platform that can no longer serve
  this client answers ``426`` with ``code: client_upgrade_required``.
  :func:`parse_refusal` turns that body into a :class:`ClientUpgradeInfo`, and
  :func:`warn_upgrade_required` says so -- once per hour, not once per request.

The integration name is process-global on purpose. The decorator integration, kyvvu-claude and
the framework adapters each build their own HTTP requests, and threading a
"who am I" argument through every one of them is how one of them ends up
announcing nothing. Instead each integration calls :func:`register_client`
once, at import or construction, and every request reads the same value.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from kyvvu_engine.__version__ import __version__ as ENGINE_VERSION

logger = logging.getLogger(__name__)

#: The shape of policy this engine can load. Distinct from the log wire
#: version (``X-Kyvvu-Wire-Version``): that one describes what the client
#: SENDS, this one what it can RECEIVE. Raise it when a change to the policy
#: payload means an older engine would refuse or misread the set -- a renamed
#: field, a new required param -- and raise ``MIN_POLICY_SCHEMA`` in VERSIONS
#: when the platform starts serving that shape.
POLICY_SCHEMA_VERSION = 1

HEADER_ENGINE_VERSION = "X-Kyvvu-Engine-Version"
HEADER_SDK_VERSION = "X-Kyvvu-SDK-Version"
HEADER_CLIENT = "X-Kyvvu-Client"
HEADER_POLICY_SCHEMA = "X-Kyvvu-Policy-Schema"

#: The ``code`` of the platform's typed refusal.
CLIENT_UPGRADE_REQUIRED = "client_upgrade_required"
#: The ``code`` the log batch and incident endpoints use for a wire version
#: they cannot store. Same remedy, so the exporters treat it the same way.
UNSUPPORTED_WIRE_VERSION = "unsupported_wire_version"

#: How often the upgrade warning may repeat. A long-lived agent refused on
#: every refresh would otherwise log the same line every TTL window.
UPGRADE_WARNING_INTERVAL_SECONDS = 3600.0

_lock = threading.Lock()
_client: str | None = None
_sdk_version: str | None = None
_upgrade_command: str | None = None
_warning_modules: set[str] = set()
_last_warned: dict[str, float] = {}


def register_client(
    name: str, version: str, *, sdk_version: str | None = None,
    upgrade_command: str | None = None, warning_modules: tuple[str, ...] = (),
) -> None:
    """Name the integration this process is, for ``X-Kyvvu-Client``.

    The decorator integration registers ``kyvvu/<version>`` when it is imported; an integration
    built on it (kyvvu-langchain, kyvvu-crewai) registers itself afterwards and
    wins, because the integration package is the one a person would upgrade.
    kyvvu-claude, which uses the engine without the decorator integration, registers itself.

    Args:
        name: The distribution name, such as ``kyvvu-claude``.
        version: Its installed version.
        sdk_version: The decorator integration's version, when it is present. Left as
            it is when ``None``, so an integration does not erase what the
            decorator integration set.
        upgrade_command: Display-only command for upgrading this distribution.
            None or blank uses an installer-neutral hint. Each registration
            replaces the previous command, including when omitted.
        warning_modules: Adapter/framework module prefixes to skip when locating
            the user code responsible for a policy warning. Registrations accumulate
            prefixes for this process; each prefix includes its submodules.
    """
    global _client, _sdk_version, _upgrade_command
    with _lock:
        _client = f"{name}/{version}"
        _upgrade_command = upgrade_command.strip() if upgrade_command and upgrade_command.strip() else None
        _warning_modules.update(warning_modules)
        if sdk_version is not None:
            _sdk_version = sdk_version


def _reset_client() -> None:
    """Forget the registered client and the warning ledger (tests only)."""
    global _client, _sdk_version, _upgrade_command
    with _lock:
        _client = None
        _sdk_version = None
        _upgrade_command = None
        _warning_modules.clear()
        _last_warned.clear()


def client_name() -> str:
    """The ``X-Kyvvu-Client`` value: the registered integration, or the engine."""
    with _lock:
        return _client or f"kyvvu-engine/{ENGINE_VERSION}"


def sdk_version() -> str | None:
    """The decorator integration version registered in this process, if the decorator integration is present."""
    with _lock:
        return _sdk_version


def client_headers() -> dict[str, str]:
    """The headers that announce this client to the platform.

    Returns:
        ``X-Kyvvu-Engine-Version``, ``X-Kyvvu-Policy-Schema`` and
        ``X-Kyvvu-Client`` always; ``X-Kyvvu-SDK-Version`` when the decorator integration is present.
    """
    with _lock:
        client = _client or f"kyvvu-engine/{ENGINE_VERSION}"
        sdk = _sdk_version
    headers = {
        HEADER_ENGINE_VERSION: ENGINE_VERSION,
        HEADER_POLICY_SCHEMA: str(POLICY_SCHEMA_VERSION),
        HEADER_CLIENT: client,
    }
    if sdk is not None:
        headers[HEADER_SDK_VERSION] = sdk
    return headers


@dataclass(frozen=True)
class ClientUpgradeInfo:
    """What the platform said when it refused this client.

    Attributes:
        code: ``client_upgrade_required`` or ``unsupported_wire_version``.
        detail: The platform's own sentence.
        min_engine_version: The oldest engine the platform serves, if stated.
        min_policy_schema: The oldest policy schema it serves, if stated.
        upgrade: The command that fixes it, as the platform phrased it.
    """

    code: str
    detail: str = ""
    min_engine_version: str | None = None
    min_policy_schema: int | None = None
    upgrade: str = "pip install -U kyvvu"

    def as_dict(self) -> dict[str, Any]:
        """A JSON-ready copy, for a status report."""
        return {
            "code": self.code,
            "detail": self.detail,
            "min_engine_version": self.min_engine_version,
            "min_policy_schema": self.min_policy_schema,
            "upgrade": self.upgrade,
        }


def parse_refusal(status: int, body: bytes | str | None) -> ClientUpgradeInfo | None:
    """Recognise the platform's version refusal in an HTTP error response.

    Two shapes are recognised: ``426`` with ``code: client_upgrade_required``
    at the top level (the policy fetch and registration), and ``400`` with
    ``code: unsupported_wire_version`` nested under ``detail`` (the log batch
    and incident endpoints). A bare ``426`` with an unreadable body is still a
    refusal: the status alone means "upgrade", and saying nothing because the
    body was malformed would be the generic failure this replaces.

    Args:
        status: The HTTP status code.
        body: The raw response body.

    Returns:
        The refusal, or ``None`` when the response is something else.
    """
    if status not in (400, 426):
        return None
    payload: Any = None
    if body:
        try:
            payload = json.loads(body if isinstance(body, str) else body.decode("utf-8", "replace"))
        except ValueError:
            payload = None
    if not isinstance(payload, dict):
        payload = {}
    nested = payload.get("detail")
    code = payload.get("code")
    if code is None and isinstance(nested, dict):
        code = nested.get("code")
    if status == 400 and code != UNSUPPORTED_WIRE_VERSION:
        return None
    if status == 426 and code not in (None, CLIENT_UPGRADE_REQUIRED):
        return None

    detail = nested.get("message", "") if isinstance(nested, dict) else nested
    schema = payload.get("min_policy_schema")
    upgrade = payload.get("upgrade")
    min_engine = payload.get("min_engine_version")
    return ClientUpgradeInfo(
        code=str(code or CLIENT_UPGRADE_REQUIRED),
        detail=str(detail or ""),
        min_engine_version=str(min_engine) if min_engine else None,
        min_policy_schema=schema if isinstance(schema, int) and not isinstance(schema, bool) else None,
        upgrade=str(upgrade) if isinstance(upgrade, str) and upgrade.strip() else "pip install -U kyvvu",
    )


def recorded_refusal() -> ClientUpgradeInfo:
    """A refusal known only from a record, without the platform's own words.

    A process that loads a set some earlier process was refused over -- a
    kyvvu-claude hook reading the cache a ``SessionStart`` recorded the
    refusal in -- knows *that* the platform refused this client, not what it
    said. Its notice still names the refusal and the upgrade rather
    than a generic "could not be loaded"; the upgrade names the registered
    integration and uses its registered upgrade command, or installer-neutral
    guidance when an older caller has not supplied one.

    Returns:
        A ``client_upgrade_required`` refusal with no stated floor.
    """
    with _lock:
        name = (_client or f"kyvvu-engine/{ENGINE_VERSION}").partition("/")[0]
        upgrade = _upgrade_command or f"Upgrade {name} using its installer; see https://docs.kyvvu.com/"
    return ClientUpgradeInfo(code=CLIENT_UPGRADE_REQUIRED, upgrade=upgrade)


def _is_registered_module(name: str) -> bool:
    """Whether a registered adapter or framework owns this warning frame."""
    with _lock:
        return any(name == prefix or name.startswith(prefix + ".") for prefix in _warning_modules)


def _installed() -> str:
    """Name what is installed, the way a person would upgrade it."""
    name, _, version = client_name().partition("/")
    if name == "kyvvu-engine":
        return f"kyvvu-engine {ENGINE_VERSION}"
    return f"{name} {version} (kyvvu-engine {ENGINE_VERSION})"


def _needs(info: ClientUpgradeInfo) -> str:
    parts = []
    if info.min_engine_version:
        parts.append(f"kyvvu-engine>={info.min_engine_version}")
    if info.min_policy_schema is not None and info.min_policy_schema > POLICY_SCHEMA_VERSION:
        parts.append(f"policy schema {info.min_policy_schema}")
    return ", ".join(parts) or "a newer client"


def upgrade_message(
    info: ClientUpgradeInfo,
    fetched_at: datetime | None,
    *,
    enforcing: int | None = None,
    source: str | None = None,
) -> str:
    """The one line that tells a person what happened and what to do.

    The middle clause says what is still in effect, and there are exactly
    three answers: the platform's own set -- held in memory from the
    last fetch, or read back from the on-disk policy cache -- a configured
    inline set, or nothing. Each state gets one of them and never two, so a
    caller that does not yet know what it will hold must not print this line
    before it does.

    Args:
        info: The refusal.
        fetched_at: When the set still being enforced was fetched, or ``None``
            when that is not known (or nothing is being enforced).
        enforcing: How many policies are in effect. ``0`` means nothing is,
            whatever *fetched_at* says; ``None`` means the caller did not say.
        source: Where the set in effect came from, as
            :attr:`~kyvvu_engine.schemas.PolicyStatus.source` names it --
            ``api`` or ``disk_cache`` for the platform's set, ``local`` for a
            configured inline set. ``None`` keeps the previous inference: with
            no fetch time, a non-zero count is an inline set.

    Returns:
        ``kyvvu 0.23.0 (kyvvu-engine 0.12.0) is too old for this platform
        (needs kyvvu-engine>=0.13.0); still enforcing the policies fetched at
        <ts>; pip install -U ...``
    """
    if enforcing == 0 or (fetched_at is None and not enforcing):
        held = "no policies are cached, so nothing can be enforced"
    elif source == "local" or (source is None and fetched_at is None):
        held = f"still enforcing the {enforcing} configured inline policies, not the platform's"
    elif fetched_at is not None:
        held = f"still enforcing the policies fetched at {fetched_at.isoformat(timespec='seconds')}"
    elif source == "disk_cache":
        held = f"still enforcing the {enforcing} policies in the on-disk policy cache"
    else:
        held = f"still enforcing the {enforcing} policies last fetched from the platform"
    return f"{_installed()} is too old for this platform (needs {_needs(info)}); {held}; {info.upgrade}"


def batch_refusal_message(info: ClientUpgradeInfo) -> str:
    """The line an exporter logs when the platform refuses what it sends."""
    return (
        f"{_installed()} is too old for this platform (needs {_needs(info)}); "
        f"the platform refused this client's report and it was not stored; {info.upgrade}"
    )


def warn_upgrade_required(message: str, *, signature: str | None = None) -> bool:
    """Log *message* as a WARNING, at most once per hour per *signature*.

    Never raises: it is called from exporters and the policy refresh, neither
    of which may fail because a log handler did.

    Args:
        message: The line to log.
        signature: What makes two warnings the same one. Defaults to the
            message; the policy path passes a stable key, because its message
            names a timestamp that would otherwise make every line unique.

    Returns:
        Whether the warning was emitted this time.
    """
    key = signature or message
    now = time.monotonic()
    try:
        with _lock:
            last = _last_warned.get(key)
            if last is not None and now - last < UPGRADE_WARNING_INTERVAL_SECONDS:
                return False
            if len(_last_warned) >= 256:
                _last_warned.clear()
            _last_warned[key] = now
        logger.warning("%s", message)
        return True
    except Exception as exc:  # noqa: BLE001 - must never break the caller
        logger.debug("warn_upgrade_required(): suppressed %r", exc)
        return False
