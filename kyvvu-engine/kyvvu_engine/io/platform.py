# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Platform registration and policy traffic with their on-disk caches."""

from __future__ import annotations

import base64
import hashlib
import http.client
import io
import json
import logging
import os
import socket
import ssl
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, unquote, urlsplit

from kyvvu_engine.__version__ import __version__ as ENGINE_VERSION
from kyvvu_engine._ijson import dumps_ijson
from kyvvu_engine.compat import client_headers, parse_refusal, upgrade_message
from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.errors import KyvvuClientUpgradeRequired, KyvvuConfigError, PolicyLoadError
from kyvvu_engine.io.disk_cache import (
    PolicyCacheEnvelope,
    read_policy_cache,
    served_agent_id_of,
    usable_agent_id,
    write_policy_cache,
)
from kyvvu_engine.io.instance import resolve_instance_id
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import AgentProfile

logger = logging.getLogger(__name__)
_POLICY_PAGE_SIZE = 1000
_POLICY_MAX_PAGES = 20
_AGENT_ID_HEADER = "X-Kyvvu-Agent-Id"
# Sent with registration from the profile or client configuration. The
# platform's record is authoritative for evaluation (an administrator may have
# classified the agent higher); caller values stand in only where the response
# does not say.
_CLIENT_FIELDS = ("risk_classification", "environment")
_REPORT_HEADERS = {"User-Agent": f"kyvvu-engine/{ENGINE_VERSION}", "X-Kyvvu-Wire-Version": "1"}


def _http_failure_label(code: int, api_url: str) -> str:
    """Name an HTTP refusal as a platform verdict, not a network failure."""
    if code == 401:
        return f"HTTP 401: {api_url} rejected the API key"
    if code == 403:
        return f"HTTP 403: {api_url} does not permit this API key to fetch policies"
    if code == 404:
        return f"HTTP 404: {api_url} knows no agent with this agent_key under this API key"
    if code >= 500:
        return f"HTTP {code}: {api_url} answered with a server error"
    return f"HTTP {code} from {api_url}"


@dataclass(frozen=True)
class PolicyFetchResult:
    """A complete answer, including the identity it was served for."""

    policies: list[dict[str, Any]]
    agent_id: str | None
    persisted: bool
    log_payloads: str | None = None


class PolicyFetchError(Exception):
    """A policy request failed before yielding a usable answer."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        """Keep the HTTP status when the platform answered."""
        super().__init__(message)
        self.status_code = status_code


class KyvvuAPIError(Exception):
    """A registration request failed; ``status_code`` is absent for network errors."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        """Keep the failure message and HTTP status when the platform answered."""
        super().__init__(message)
        self.status_code = status_code


class KyvvuKeyRevokedError(KyvvuAPIError):
    """The platform rejected the agent API key."""

    def __init__(self, message: str) -> None:
        """Mark an authentication refusal as HTTP 401."""
        super().__init__(message, status_code=401)


class KyvvuRateLimitError(KyvvuAPIError):
    """The platform refused registration because of a rate limit."""

    def __init__(self, message: str, retry_after: int | None = None) -> None:
        """Keep the server's optional retry delay alongside HTTP 429."""
        super().__init__(message, status_code=429)
        self.retry_after = retry_after


class KyvvuTimeoutError(KyvvuAPIError):
    """A registration request timed out."""


@dataclass(frozen=True)
class Registration:
    """An agent identity and the fields used to evaluate registration policies."""

    agent_id: str
    source: Literal["platform", "cache", "stale_cache"]
    response: dict[str, Any]
    evaluation_data: dict[str, Any]


@dataclass(frozen=True)
class _CachedRegistration:
    agent_id: str
    response: dict[str, Any]
    payload_hash: str
    api_url: str
    api_key_hash: str
    registered_at: datetime


def _cache_path(agent_key: str) -> Path:
    return Path.home() / ".kyvvu" / "registrations" / f"{quote(agent_key, safe='')}.json"


def _read_cache(path: Path) -> _CachedRegistration | None:
    try:
        data: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    agent_id = data.get("agent_id")
    response = data.get("response")
    payload_hash = data.get("payload_hash")
    api_url = data.get("api_url")
    api_key_hash = data.get("api_key_hash")
    registered_at = data.get("registered_at")
    if not (
        isinstance(agent_id, str) and agent_id
        and isinstance(response, dict) and response.get("agent_id") == agent_id
        and all(isinstance(key, str) for key in response)
        and isinstance(payload_hash, str)
        and isinstance(api_url, str)
        and isinstance(api_key_hash, str)
        and isinstance(registered_at, str)
    ):
        return None
    try:
        timestamp = datetime.fromisoformat(registered_at)
    except ValueError:
        return None
    if timestamp.tzinfo is None:
        return None
    return _CachedRegistration(agent_id, response, payload_hash, api_url, api_key_hash, timestamp)


def _write_cache(path: Path, cache: _CachedRegistration) -> None:
    """Replace a private cache file atomically, including on repeated writes."""
    payload = {
        "agent_id": cache.agent_id,
        "payload_hash": cache.payload_hash,
        "api_url": cache.api_url,
        "api_key_hash": cache.api_key_hash,
        "registered_at": cache.registered_at.isoformat(),
        "response": cache.response,
    }
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, temp_path = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                os.fchmod(handle.fileno(), 0o600)
                json.dump(payload, handle)
            os.replace(temp_path, path)
        finally:
            if os.path.exists(temp_path):
                os.unlink(temp_path)
    except OSError as exc:
        logger.warning("Could not write registration cache: %s", exc)


class _NestedTls:
    """TLS to the platform inside the TLS session with an ``https://`` proxy.

    ``SSLContext.wrap_socket`` cannot layer on an ``SSLSocket``, so the inner
    session runs on memory buffers fed from and drained into the outer one. It
    offers what ``http.client`` uses of a socket, including a socket's rule that
    ``close()`` waits until the reader from ``makefile`` is closed too.
    """

    def __init__(self, outer: ssl.SSLSocket, context: ssl.SSLContext, hostname: str) -> None:
        self._outer = outer
        self._incoming = ssl.MemoryBIO()
        self._outgoing = ssl.MemoryBIO()
        self._tls = context.wrap_bio(self._incoming, self._outgoing, server_hostname=hostname)
        self._readers = 0
        self._closed = False
        self._run(self._tls.do_handshake)

    def _run(self, operation: Any, *args: Any) -> Any:
        while True:
            try:
                result = operation(*args)
            except ssl.SSLWantReadError:
                self._outer.sendall(self._outgoing.read())
                data = self._outer.recv(65536)
                if data:
                    self._incoming.write(data)
                else:
                    self._incoming.write_eof()
                continue
            self._outer.sendall(self._outgoing.read())
            return result

    def sendall(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            view = view[self._run(self._tls.write, view):]

    def recv_into(self, buffer: Any) -> int:
        try:
            return int(self._run(self._tls.read, len(buffer), buffer))
        except ssl.SSLZeroReturnError:
            return 0

    def makefile(self, mode: str) -> io.BufferedReader:
        self._readers += 1
        return io.BufferedReader(_NestedTlsReader(self))

    def release_reader(self) -> None:
        self._readers -= 1
        if self._closed:
            self.close()

    def close(self) -> None:
        self._closed = True
        if self._readers <= 0:
            self._outer.close()


class _NestedTlsReader(io.RawIOBase):
    def __init__(self, stream: _NestedTls) -> None:
        super().__init__()
        self._stream = stream

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        return self._stream.recv_into(buffer)

    def close(self) -> None:
        if not self.closed:
            self._stream.release_reader()
        super().close()


@dataclass(frozen=True)
class _Proxy:
    """The forward proxy that carries registration, as urllib would choose it."""

    host: str
    port: int
    tls: bool
    authorization: str | None = field(default=None, repr=False)

    @classmethod
    def from_environment(cls, scheme: str, authority: str) -> _Proxy | None:
        """Read ``<scheme>_proxy`` and ``no_proxy``; ``None`` means connect directly.

        ``authority`` is the platform's host with any explicit port, so a
        port-qualified ``no_proxy`` entry matches as it does for urllib.
        """
        url = urllib.request.getproxies().get(scheme)
        if not url or urllib.request.proxy_bypass(authority):
            return None
        try:
            parsed = urlsplit(url if "://" in url else f"http://{url}")
            port = parsed.port
        except ValueError:
            raise KyvvuConfigError(f"The {scheme} proxy URL has an invalid port") from None
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise KyvvuConfigError(f"The {scheme} proxy URL must be an http:// or https:// URL with a host")
        authorization = None
        if parsed.username is not None:
            credentials = f"{unquote(parsed.username)}:{unquote(parsed.password or '')}"
            authorization = "Basic " + base64.b64encode(credentials.encode()).decode("ascii")
        tls = parsed.scheme == "https"
        return cls(parsed.hostname, port or (443 if tls else 80), tls, authorization)

    def connect(self, tunnel_to: tuple[str, int] | None, timeout: float) -> socket.socket | _NestedTls:
        """Open a connection through the proxy, spoken to only in TLS when it is ``https://``.

        With ``tunnel_to`` the connection is a CONNECT tunnel carrying TLS to that
        host; without it the caller sends absolute-form HTTP to the proxy.
        """
        context = ssl.create_default_context()
        sock: socket.socket = socket.create_connection((self.host, self.port), timeout)
        try:
            if self.tls:
                sock = context.wrap_socket(sock, server_hostname=self.host)
            if tunnel_to is None:
                return sock
            host, port = tunnel_to
            authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            head = [f"CONNECT {authority} HTTP/1.1", f"Host: {authority}"]
            if self.authorization is not None:
                head.append(f"Proxy-Authorization: {self.authorization}")
            sock.sendall(("\r\n".join(head) + "\r\n\r\n").encode("ascii"))
            with http.client.HTTPResponse(sock, method="CONNECT") as answer:
                answer.begin()
                if answer.status != 200:
                    raise OSError(f"proxy refused the tunnel: {answer.status} {answer.reason}")
            if isinstance(sock, ssl.SSLSocket):
                return _NestedTls(sock, context, host)
            return context.wrap_socket(sock, server_hostname=host)
        except BaseException:
            sock.close()
            raise


class PlatformClient:
    """Own agent registration and policy traffic, with their disk caches.

    Registration error types are available on this class for callers that
    translate transport failures into their own public exceptions.
    """

    APIError = KyvvuAPIError
    KeyRevokedError = KyvvuKeyRevokedError
    RateLimitError = KyvvuRateLimitError
    TimeoutError = KyvvuTimeoutError

    def __init__(
        self, settings: KyvvuSettings, *, instance_id: str | None = None,
        allow_anonymous_reports: bool = False,
    ) -> None:
        """Validate and retain the platform connection settings."""
        api_key = settings.api_key or ""
        api_url = settings._api_url_for(api_key)
        if not api_url:
            raise KyvvuConfigError("api_url is required to register an agent")
        if not api_key and not allow_anonymous_reports:
            raise KyvvuConfigError("api_key is required to register an agent")
        self._api_url = api_url.rstrip("/")
        self.settings = settings
        try:
            parsed = urlsplit(self._api_url)
            port = parsed.port
        except ValueError as exc:
            raise KyvvuConfigError(f"Invalid api_url: {exc}") from exc
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise KyvvuConfigError("api_url must be an HTTP(S) base URL without credentials, query or fragment")
        self._scheme = parsed.scheme
        self._host = parsed.hostname
        self._port = port
        self._netloc = parsed.netloc
        self._path =f"{parsed.path.rstrip('/')}/api/v1/agents"
        self._api_key = api_key
        self._agent_key = settings.agent_key or ""
        self._timeout = settings.http_timeout_seconds
        self._ttl = settings.registration_ttl
        self._environment = settings.environment
        self._instance_id = instance_id if instance_id is not None else resolve_instance_id(settings.instance_id)
        self._policy_lock = threading.Lock()

    @property
    def instance_id(self) -> str:
        """The instance identity sent with platform policy requests."""
        return self._instance_id

    @staticmethod
    def registration_cache_directory() -> Path:
        """Return the directory used for cached agent registrations."""
        return _cache_path("").parent

    @staticmethod
    def cached_registration_info(agent_key: str) -> tuple[str, datetime] | None:
        """Return a cached agent's ID and registration time, when available."""
        cache = _read_cache(_cache_path(agent_key))
        return (cache.agent_id, cache.registered_at) if cache is not None else None

    def cached_registration_response(self) -> dict[str, Any] | None:
        """Return this connection's cached platform response, if one matches."""
        cache = _read_cache(_cache_path(self._agent_key))
        if cache is None or cache.api_url != self._api_url or cache.api_key_hash != hashlib.sha256(self._api_key.encode()).hexdigest():
            return None
        return cache.response.copy()

    def send_steps(
        self, agent_id: str, task_id: str, steps: list[dict[str, Any]],
        *, idempotency_key: str | None = None, endpoint: str | None = None,
        require_created: bool = True,
    ) -> dict[str, Any]:
        """Send one batch and return its acknowledgement on the expected HTTP status."""
        return self._send_report(
            endpoint or f"{self._api_url}/api/v1/logs/batch",
            {"agent_id": agent_id, "task_id": task_id, "steps": steps},
            idempotency_key=idempotency_key, require_created=require_created,
        )

    def send_incident(
        self, incident: dict[str, Any], *, endpoint: str | None = None,
        require_created: bool = True,
    ) -> None:
        """Send an incident through the platform connection."""
        self._send_report(
            endpoint or f"{self._api_url}/api/v1/incidents", incident,
            require_created=require_created,
        )

    def _send_report(
        self, url: str, payload: dict[str, Any], *,
        idempotency_key: str | None = None, require_created: bool = True,
    ) -> dict[str, Any]:
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise KyvvuConfigError("report endpoint must be an HTTP(S) URL without credentials or fragment")
        headers = {
            "Content-Type": "application/json",
            "X-Kyvvu-Instance-Id": self._instance_id,
            **_REPORT_HEADERS,
            **client_headers(),
        }
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        request = urllib.request.Request(  # noqa: S310 - configured platform URL
            url, data=dumps_ijson(payload).encode("utf-8"), headers=headers, method="POST"
        )
        with urllib.request.urlopen(request, timeout=self._timeout) as response:  # noqa: S310 - configured platform URL
            status = response.status
            body = response.read()
            if (status != 201 if require_created else not 200 <= status < 300):
                raise urllib.error.HTTPError(url, status, "report was not accepted", response.headers, None)
        result: object = json.loads(body) if body else {}
        return result if isinstance(result, dict) else {}

    def fetch_policies(self) -> PolicyFetchResult:
        """Fetch the complete agent set and record the result in one cache envelope."""
        if not self._agent_key:
            raise KyvvuConfigError("agent_key is required to fetch policies")
        if not self._api_key:
            raise KyvvuConfigError("api_key is required to fetch policies")
        with self._policy_lock:
            path = self.settings.policy_cache_path
            cached = read_policy_cache(path) if path else None
            if cached is not None and (
                cached.agent_key not in ("", self._agent_key)
                or cached.api_url not in ("", self._api_url)
            ):
                cached = None
            attempted_at = datetime.now(timezone.utc).isoformat()
            try:
                self._policy_log_payloads: str | None = None
                policies, agent_id, etag = self._fetch_policy_pages(cached)
                # Only a loadable answer can replace the last good set.
                PolicyEngine().load_policies(policies)
            except KyvvuClientUpgradeRequired:
                self._record_policy_fetch(path, cached, "client_upgrade_required", attempted_at)
                raise
            except PolicyLoadError:
                self._record_policy_fetch(path, cached, "failed", attempted_at)
                raise
            except (urllib.error.HTTPError, urllib.error.URLError) as exc:
                self._record_policy_fetch(path, cached, "failed", attempted_at)
                if isinstance(exc, urllib.error.HTTPError):
                    label = _http_failure_label(exc.code, self._api_url)
                else:
                    label = "network"
                raise PolicyFetchError(
                    f"Policy fetch failed ({label}): {exc}",
                    exc.code if isinstance(exc, urllib.error.HTTPError) else None,
                ) from exc
            except Exception as exc:
                self._record_policy_fetch(path, cached, "failed", attempted_at)
                raise PolicyFetchError(f"Policy fetch failed (unexpected): {exc}") from exc

            self.settings.apply_platform_log_payloads(self._policy_log_payloads)
            persisted = True
            if path:
                persisted = write_policy_cache(path, PolicyCacheEnvelope(
                    policies=policies,
                    written_at=time.time(),
                    fetch_outcome="success",
                    fetch_attempted_at=attempted_at,
                    etag=etag,
                    api_url=self._api_url,
                    agent_id=agent_id,
                    agent_key=self._agent_key,
                    log_payloads=self._policy_log_payloads,
                ))
            return PolicyFetchResult(policies, agent_id, persisted, self._policy_log_payloads)

    def _record_policy_fetch(
        self, path: str, cached: PolicyCacheEnvelope | None,
        outcome: str, attempted_at: str,
    ) -> None:
        if not path:
            return
        write_policy_cache(path, PolicyCacheEnvelope(
            policies=cached.policies if cached is not None else [],
            written_at=cached.written_at if cached is not None else None,
            fetch_outcome=outcome,
            fetch_attempted_at=attempted_at,
            etag=cached.etag if cached is not None else "",
            api_url=self._api_url,
            agent_id=cached.agent_id if cached is not None else None,
            agent_key=self._agent_key,
            log_payloads=cached.log_payloads if cached is not None else None,
        ))

    def _fetch_policy_pages(
        self, cached: PolicyCacheEnvelope | None,
    ) -> tuple[list[dict[str, Any]], str | None, str]:
        """GET all pages; use a matching cached ETag only for the first page."""
        policies: list[dict[str, Any]] = []
        agent_id: str | None = None
        etag = ""
        for page in range(_POLICY_MAX_PAGES):
            url = (
                f"{self._api_url}/api/v1/policies"
                f"?agent_key={urllib.parse.quote(self._agent_key)}"
                f"&enabled=true&limit={_POLICY_PAGE_SIZE}"
                f"&skip={page * _POLICY_PAGE_SIZE}"
                f"&instance={urllib.parse.quote(self._instance_id)}"
                f"&policy_ttl={self.settings.policy_ttl_seconds}"
            )
            headers = {
                "Authorization": f"Bearer {self._api_key}",
                **client_headers(),
                "X-Kyvvu-Instance-Id": self._instance_id,
            }
            if page == 0 and cached is not None and cached.etag:
                headers["If-None-Match"] = cached.etag
            req = urllib.request.Request(url, headers=headers)  # noqa: S310 - configured platform URL
            try:
                with urllib.request.urlopen(req, timeout=self._timeout) as resp:  # noqa: S310 - configured platform URL
                    batch: object = json.loads(resp.read().decode())
                    if page == 0:
                        try:
                            agent_id = usable_agent_id(resp.headers.get(_AGENT_ID_HEADER))
                            value = resp.headers.get("X-Kyvvu-Log-Payloads")
                            self._policy_log_payloads = value if value in ("full", "metadata_only") else None
                            etag_value = resp.headers.get("ETag")
                            etag = etag_value if isinstance(etag_value, str) else ""
                        except AttributeError:
                            pass
            except urllib.error.HTTPError as exc:
                if exc.code == 304 and page == 0 and cached is not None and cached.etag:
                    # A 304 revalidates the policy set, not an old privacy value.
                    # Only a response header can update the platform setting.
                    value = exc.headers.get("X-Kyvvu-Log-Payloads")
                    self._policy_log_payloads = value if value in ("full", "metadata_only") else None
                    return cached.policies, cached.agent_id or served_agent_id_of(cached.policies), cached.etag
                if exc.code == 426:
                    info = parse_refusal(exc.code, exc.read())
                    if info is not None:
                        raise KyvvuClientUpgradeRequired(upgrade_message(info, None), info) from exc
                raise
            if not isinstance(batch, list) or not all(isinstance(item, dict) for item in batch):
                raise PolicyLoadError(
                    "The platform returned an invalid policy page; nothing was loaded",
                    errors=["invalid policy page"],
                )
            policies.extend(batch)
            if len(batch) < _POLICY_PAGE_SIZE:
                break
        else:
            raise PolicyLoadError(
                f"The policy set for agent_key={self._agent_key!r} exceeds "
                f"{_POLICY_MAX_PAGES * _POLICY_PAGE_SIZE} policies; nothing was loaded",
                errors=["policy set too large"],
            )
        if page > 0:
            ids = [p.get("id") for p in policies if p.get("id") is not None]
            if len(ids) != len(set(ids)):
                raise PolicyLoadError(
                    "The policy set changed while it was being fetched page by page "
                    "(a policy id repeated); nothing was loaded",
                    errors=["policy set changed during paging"],
                )
        return policies, agent_id or served_agent_id_of(policies), etag

    def register_agent(
        self, profile: AgentProfile, *, risk_classification: str | None = None,
    ) -> Registration:
        """Register *profile*, or return a matching cached identity.

        *risk_classification* is the agent's EU AI Act class (``high``,
        ``limited``, ``minimal``). When supplied, it overrides the profile
        classification. Otherwise the profile supplies it. The environment comes from the settings; both
        fields are sent with registration and seen by registration policies.
        """
        with self.settings._registration_resolution():
            return self._register_agent(profile, risk_classification=risk_classification)

    def _register_agent(
        self, profile: AgentProfile, *, risk_classification: str | None = None,
    ) -> Registration:
        if not self._agent_key:
            raise KyvvuConfigError("agent_key is required to register an agent")
        if not self._api_key:
            raise KyvvuConfigError("api_key is required to register an agent")
        caller_fields = self._caller_fields(profile, risk_classification)
        payload = {key: value for key, value in caller_fields.items() if key != "declared_tools"}
        payload["agent_key"] = self._agent_key
        if profile.declared_tools is not None:
            payload["declared_tools"] = profile.declared_tools
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        payload_hash = f"sha256:{hashlib.sha256(encoded).hexdigest()}"
        api_key_hash = hashlib.sha256(self._api_key.encode()).hexdigest()
        path = _cache_path(self._agent_key)
        cache = _read_cache(path)
        if cache is not None and (
            cache.payload_hash != payload_hash
            or cache.api_url != self._api_url
            or cache.api_key_hash != api_key_hash
        ):
            cache = None
        if cache is not None and (
            self._ttl is None
            or (datetime.now(timezone.utc) - cache.registered_at).total_seconds() <= self._ttl
        ):
            return self._accepted_registration(cache.response, caller_fields, "cache", observed_at=cache.registered_at.timestamp())

        try:
            response = self._register_agent_http(encoded)
        except KyvvuClientUpgradeRequired:
            if cache is None:
                raise
            return self._accepted_registration(cache.response, caller_fields, "stale_cache", observed_at=cache.registered_at.timestamp())
        except KyvvuAPIError as exc:
            if cache is None or not (self._transient(exc) or exc.status_code == 426):
                raise
            return self._accepted_registration(cache.response, caller_fields, "stale_cache", observed_at=cache.registered_at.timestamp())

        _write_cache(path, _CachedRegistration(
            response["agent_id"], response, payload_hash, self._api_url, api_key_hash,
            datetime.now(timezone.utc),
        ))
        return self._accepted_registration(response, caller_fields, "platform")

    def _caller_fields(self, profile: AgentProfile, risk_classification: str | None) -> dict[str, Any]:
        """What the caller registers: the profile plus the client's classification."""
        return {
            **profile.model_dump(),
            "risk_classification": risk_classification if risk_classification is not None else profile.risk_classification,
            "environment": self._environment,
        }

    def _accepted_registration(
        self, response: dict[str, Any], caller_fields: dict[str, Any],
        source: Literal["platform", "cache", "stale_cache"], *, observed_at: float | None = None,
    ) -> Registration:
        self.settings.apply_platform_log_payloads(
            response.get("log_payloads") if source != "stale_cache" else None,
            source="platform" if source == "platform" else "cache", observed_at=observed_at,
        )
        return self._registration(response, caller_fields, source)

    @staticmethod
    def _registration(
        response: dict[str, Any], caller_fields: dict[str, Any],
        source: Literal["platform", "cache", "stale_cache"],
    ) -> Registration:
        sent = {key: value for key, value in caller_fields.items() if value is not None}
        return Registration(
            response["agent_id"], source, response,
            {
                **{key: sent[key] for key in _CLIENT_FIELDS if key in sent},
                **response,
                **{key: value for key, value in sent.items() if key not in _CLIENT_FIELDS},
            },
        )

    @staticmethod
    def _transient(error: KyvvuAPIError) -> bool:
        return error.status_code is None or error.status_code >= 500

    def _register_agent_http(self, body: bytes) -> dict[str, Any]:
        """Retry transient failures three times with exponential backoff."""
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._api_key}",
            **client_headers(),
        }
        attempt = 0
        while True:
            try:
                return self._post_once(body, headers)
            except KyvvuAPIError as exc:
                attempt += 1
                if not self._transient(exc) or attempt >= 3:
                    raise
                time.sleep(3 ** (attempt - 1))

    def _post_once(self, body: bytes, headers: dict[str, str]) -> dict[str, Any]:
        proxy = _Proxy.from_environment(self._scheme, self._netloc)
        target = self._path
        if proxy is None:
            connection_class = http.client.HTTPSConnection if self._scheme == "https" else http.client.HTTPConnection
        else:
            # The proxied socket below already carries any TLS to the platform.
            connection_class = http.client.HTTPConnection
            if self._scheme == "http":
                target = f"http://{self._netloc}{self._path}"
                if proxy.authorization is not None:
                    headers = {**headers, "Proxy-Authorization": proxy.authorization}
        connection = connection_class(self._host, self._port, timeout=self._timeout)
        try:
            if proxy is not None:
                tunnel_to = (self._host, self._port or 443) if self._scheme == "https" else None
                connection.sock = proxy.connect(tunnel_to, self._timeout)
            connection.request("POST", target, body=body, headers=headers)
            response = connection.getresponse()
            raw = response.read()
            status = response.status
            retry_after = response.getheader("Retry-After")
        except (OSError, http.client.HTTPException) as exc:
            if isinstance(exc, TimeoutError) or "timed out" in str(exc).lower():
                raise KyvvuTimeoutError(f"register_agent timed out: {exc}") from exc
            raise KyvvuAPIError(f"register_agent connection error: {exc}") from exc
        finally:
            connection.close()

        if status >= 400:
            refusal = parse_refusal(status, raw) if status == 426 else None
            if refusal is not None:
                raise KyvvuClientUpgradeRequired(upgrade_message(refusal, None), refusal)
            detail = raw.decode("utf-8", "replace")
            if status == 401:
                raise KyvvuKeyRevokedError(f"API key revoked or rejected: {detail}")
            if status == 429:
                seconds = int(retry_after) if retry_after and retry_after.isdigit() else None
                raise KyvvuRateLimitError(f"Rate limit exceeded: {detail}", seconds)
            raise KyvvuAPIError(f"register_agent failed (HTTP {status}): {detail}", status)

        try:
            data: object = json.loads(raw)
        except ValueError as exc:
            raise KyvvuAPIError("registration response is not JSON", 200) from exc
        if not isinstance(data, dict) or not isinstance(data.get("agent_id"), str) or not data["agent_id"]:
            raise KyvvuAPIError("registration response missing agent_id", 200)
        if not all(isinstance(key, str) for key in data):
            raise KyvvuAPIError("registration response has invalid keys", 200)
        return data
