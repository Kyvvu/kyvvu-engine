"""The public platform client registers agents and preserves their cached identity."""

from __future__ import annotations

import base64
import http.server
import json
import logging
import select
import shutil
import socket
import socketserver
import ssl
import stat
import subprocess
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

import kyvvu_engine
from kyvvu_engine import AgentProfile, KyvvuClientUpgradeRequired, KyvvuSettings

AGENT_KEY = "research-bot"
API_KEY = "KvKey-registration-test"


def _response(agent_id: str = "agent_research", **fields: Any) -> dict[str, Any]:
    return {"agent_id": agent_id, "agent_key": AGENT_KEY, **fields}


class _Platform:
    """Local HTTP endpoint with observable requests and replaceable replies."""

    def __init__(self, ssl_context: ssl.SSLContext | None = None) -> None:
        self.requests: list[dict[str, Any]] = []
        self.replies: list[tuple[int, dict[str, Any]]] = [(200, _response())]
        self.delay_seconds = 0.0
        platform = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - http.server's request handler API
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length))
                request = {
                    "path": self.path,
                    "authorization": self.headers.get("Authorization"),
                    "engine_version": self.headers.get("X-Kyvvu-Engine-Version"),
                    "policy_schema": self.headers.get("X-Kyvvu-Policy-Schema"),
                    "client": self.headers.get("X-Kyvvu-Client"),
                    "payload": payload,
                    "received_at": time.monotonic(),
                }
                platform.requests.append(request)
                status, body = platform.replies[min(len(platform.requests) - 1, len(platform.replies) - 1)]
                if platform.delay_seconds:
                    time.sleep(platform.delay_seconds)
                data = json.dumps(body).encode()
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    request["responded_at"] = time.monotonic()
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass  # The timeout test deliberately closes the client socket.

            def log_message(self, *args: Any) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if ssl_context is not None:
            # The handshake runs on the handler thread's first read, so one
            # stalled client cannot block the accept loop.
            self.server.socket = ssl_context.wrap_socket(
                self.server.socket, server_side=True, do_handshake_on_connect=False,
            )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.closed = False

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    @property
    def address(self) -> tuple[str, int]:
        return ("127.0.0.1", self.server.server_address[1])

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=2)


@pytest.fixture
def platform() -> Iterator[_Platform]:
    server = _Platform()
    yield server
    server.close()


@pytest.fixture(autouse=True)
def isolated_registration_cache(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))


_PROXY_VARIABLES = ("http_proxy", "https_proxy", "all_proxy", "no_proxy")


@pytest.fixture(autouse=True)
def no_ambient_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each test decides whether a proxy exists; the machine running it does not."""
    for name in _PROXY_VARIABLES:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)


def _client(url: str, *, api_key: str = API_KEY, ttl: float | None = 3600, timeout: float = 1) -> Any:
    assert "PlatformClient" in kyvvu_engine.__all__, "PlatformClient must be available from the public engine API"
    settings = KyvvuSettings(
        api_url=url,
        api_key=api_key,
        agent_key=AGENT_KEY,
        registration_ttl=ttl,
        http_timeout_seconds=timeout,
    )
    return kyvvu_engine.PlatformClient(settings)


def _cache_file() -> Path:
    return Path.home() / ".kyvvu" / "registrations" / f"{AGENT_KEY}.json"


def test_registration_preserves_platform_owner_when_profile_omits_it(platform: _Platform) -> None:
    platform.replies = [(200, _response(owner_id="alice@acme.com"))]

    registered = _client(platform.url).register_agent(AgentProfile(name="Research assistant"))

    assert registered.agent_id == "agent_research"
    assert registered.source == "platform"
    assert registered.evaluation_data["owner_id"] == "alice@acme.com"
    assert len(platform.requests) == 1
    request = platform.requests[0]
    assert request["path"] == "/api/v1/agents"
    assert request["authorization"] == f"Bearer {API_KEY}"
    assert request["engine_version"] == kyvvu_engine.__version__
    assert request["policy_schema"] == str(kyvvu_engine.POLICY_SCHEMA_VERSION)
    assert request["client"] == kyvvu_engine.client_headers()["X-Kyvvu-Client"]
    assert request["payload"]["agent_key"] == AGENT_KEY
    assert request["payload"]["name"] == "Research assistant"


def test_registration_sends_and_evaluates_the_risk_classification(platform: _Platform) -> None:
    # The response omits it on purpose: the registration policies must see the
    # class the caller registered with, not depend on the platform echoing it.
    platform.replies = [(200, _response())]

    registered = _client(platform.url).register_agent(
        AgentProfile(name="Research assistant"), risk_classification="limited",
    )

    assert platform.requests[0]["payload"]["risk_classification"] == "limited"
    assert registered.evaluation_data["risk_classification"] == "limited"
    assert registered.evaluation_data["environment"] == platform.requests[0]["payload"]["environment"]


def test_registration_uses_supplied_purpose_and_explicit_empty_owner(platform: _Platform) -> None:
    platform.replies = [(200, _response(purpose="[redacted]", owner_id="alice@acme.com"))]

    registered = _client(platform.url).register_agent(AgentProfile(purpose="Find cited answers", owner_id=""))

    assert registered.evaluation_data["purpose"] == "Find cited answers"
    assert registered.evaluation_data["owner_id"] == ""
    assert platform.requests[0]["payload"]["purpose"] == "Find cited answers"
    assert platform.requests[0]["payload"]["owner_id"] == ""


def test_registration_uses_caller_name_and_preserves_server_description_when_unsupplied(platform: _Platform) -> None:
    platform.replies = [(200, _response(name="[redacted]", description="Registered by the platform"))]

    registered = _client(platform.url).register_agent(AgentProfile(name="Research assistant", description=None))

    assert registered.evaluation_data["name"] == "Research assistant"
    assert registered.evaluation_data["description"] == "Registered by the platform"


def test_second_registration_reuses_matching_cache_without_a_request(platform: _Platform) -> None:
    platform.replies = [(200, _response(owner_id="alice@acme.com"))]
    profile = AgentProfile(name="Research assistant")
    first = _client(platform.url).register_agent(profile)

    second = _client(platform.url).register_agent(profile)

    assert first.source == "platform"
    assert second.agent_id == first.agent_id
    assert second.source == "cache"
    assert second.evaluation_data["owner_id"] == "alice@acme.com"
    assert len(platform.requests) == 1


def test_registration_cache_file_is_private(platform: _Platform) -> None:
    registered = _client(platform.url).register_agent(AgentProfile(name="Research assistant"))

    cache_file = _cache_file()
    assert registered.agent_id == "agent_research"
    assert cache_file.is_file()
    assert stat.S_IMODE(cache_file.stat().st_mode) == 0o600
    assert API_KEY not in cache_file.read_text(encoding="utf-8")


def test_changed_profile_refreshes_registration(platform: _Platform) -> None:
    platform.replies = [(200, _response("agent_first")), (200, _response("agent_refreshed"))]
    client = _client(platform.url)
    first = client.register_agent(AgentProfile(purpose="Answer questions"))

    second = client.register_agent(AgentProfile(purpose="Summarize documents"))

    assert first.agent_id == "agent_first"
    assert second.agent_id == "agent_refreshed"
    assert second.source == "platform"
    assert len(platform.requests) == 2


def test_changed_profile_cannot_use_previous_cache_when_platform_fails(platform: _Platform) -> None:
    client = _client(platform.url)
    first = client.register_agent(AgentProfile(purpose="Answer questions"))
    assert first.source == "platform"
    assert _cache_file().is_file()
    platform.replies = [(503, {"detail": "temporarily unavailable"})]

    with pytest.raises(Exception) as unavailable:
        client.register_agent(AgentProfile(purpose="Summarize documents"))

    assert getattr(unavailable.value, "status_code", None) == 503
    assert len(platform.requests) >= 2


def test_changed_platform_url_refreshes_registration(platform: _Platform) -> None:
    first = _client(platform.url).register_agent(AgentProfile(name="Research assistant"))
    other = _Platform()
    try:
        other.replies = [(200, _response("agent_other_platform"))]
        second = _client(other.url).register_agent(AgentProfile(name="Research assistant"))
    finally:
        other.close()

    assert first.agent_id == "agent_research"
    assert second.agent_id == "agent_other_platform"
    assert second.source == "platform"
    assert len(other.requests) == 1


def test_changed_platform_url_cannot_use_previous_cache_when_platform_fails(platform: _Platform) -> None:
    first = _client(platform.url).register_agent(AgentProfile(name="Research assistant"))
    assert first.source == "platform"
    assert _cache_file().is_file()
    other = _Platform()
    try:
        other.replies = [(503, {"detail": "temporarily unavailable"})]

        with pytest.raises(Exception) as unavailable:
            _client(other.url).register_agent(AgentProfile(name="Research assistant"))
    finally:
        other.close()

    assert getattr(unavailable.value, "status_code", None) == 503
    assert len(other.requests) >= 1


def test_changed_api_key_refreshes_registration(platform: _Platform) -> None:
    platform.replies = [(200, _response("agent_first")), (200, _response("agent_current_key"))]
    profile = AgentProfile(name="Research assistant")
    first = _client(platform.url).register_agent(profile)

    second = _client(platform.url, api_key="KvKey-rotated-test").register_agent(profile)

    assert first.agent_id == "agent_first"
    assert second.agent_id == "agent_current_key"
    assert second.source == "platform"
    assert len(platform.requests) == 2
    assert platform.requests[1]["authorization"] == "Bearer KvKey-rotated-test"


def test_changed_api_key_cannot_use_previous_cache_when_platform_fails(platform: _Platform) -> None:
    profile = AgentProfile(name="Research assistant")
    first = _client(platform.url).register_agent(profile)
    assert first.source == "platform"
    assert _cache_file().is_file()
    platform.replies = [(503, {"detail": "temporarily unavailable"})]

    with pytest.raises(Exception) as unavailable:
        _client(platform.url, api_key="KvKey-rotated-test").register_agent(profile)

    assert getattr(unavailable.value, "status_code", None) == 503
    assert len(platform.requests) >= 2
    assert all(request["authorization"] == "Bearer KvKey-rotated-test" for request in platform.requests[1:])


def test_expired_registration_refreshes_from_platform(platform: _Platform) -> None:
    platform.replies = [(200, _response("agent_first")), (200, _response("agent_refreshed"))]
    profile = AgentProfile(name="Research assistant")
    first = _client(platform.url, ttl=0.01).register_agent(profile)
    time.sleep(0.05)

    second = _client(platform.url, ttl=0.01).register_agent(profile)

    assert first.agent_id == "agent_first"
    assert second.agent_id == "agent_refreshed"
    assert second.source == "platform"
    assert len(platform.requests) == 2


def test_unreachable_platform_uses_expired_cached_identity(platform: _Platform) -> None:
    platform.replies = [(200, _response(owner_id="alice@acme.com"))]
    profile = AgentProfile(name="Research assistant")
    first = _client(platform.url, ttl=0.01).register_agent(profile)
    time.sleep(0.05)
    platform.close()

    second = _client(platform.url, ttl=0.01).register_agent(profile)

    assert first.source == "platform"
    assert second.agent_id == first.agent_id
    assert second.source == "stale_cache"
    assert second.evaluation_data["owner_id"] == "alice@acme.com"


def test_server_errors_use_cached_identity_after_retries(platform: _Platform) -> None:
    profile = AgentProfile(name="Research assistant")
    first = _client(platform.url, ttl=0.01).register_agent(profile)
    time.sleep(0.05)
    platform.replies = [(503, {"detail": "temporarily unavailable"})]

    second = _client(platform.url, ttl=0.01).register_agent(profile)

    assert second.agent_id == first.agent_id
    assert second.source == "stale_cache"
    assert len(platform.requests) == 4
    failures = platform.requests[1:]
    assert all(
        current["received_at"] - previous["responded_at"] >= 0.25
        for previous, current in pairwise(failures)
    )


def test_client_upgrade_refusal_uses_cached_identity(platform: _Platform) -> None:
    profile = AgentProfile(name="Research assistant")
    first = _client(platform.url, ttl=0.01).register_agent(profile)
    time.sleep(0.05)
    platform.replies = [(426, {
        "code": "client_upgrade_required",
        "detail": "Upgrade the client",
        "min_engine_version": "9.0.0",
        "min_policy_schema": 2,
        "upgrade": "pip install -U kyvvu-engine",
    })]

    second = _client(platform.url, ttl=0.01).register_agent(profile)

    assert second.agent_id == first.agent_id
    assert second.source == "stale_cache"
    assert len(platform.requests) == 2


def test_client_upgrade_refusal_without_cache_reports_required_version(platform: _Platform) -> None:
    platform.replies = [(426, {
        "code": "client_upgrade_required",
        "detail": "Upgrade the client",
        "min_engine_version": "9.0.0",
        "min_policy_schema": 2,
        "upgrade": "pip install -U kyvvu-engine",
    })]
    client = _client(platform.url)

    with pytest.raises(KyvvuClientUpgradeRequired) as refusal:
        client.register_agent(AgentProfile(name="Research assistant"))

    assert refusal.value.info.min_engine_version == "9.0.0"
    assert len(platform.requests) == 1


def test_revoked_api_key_raises_even_with_cached_identity(platform: _Platform) -> None:
    client = _client(platform.url, ttl=0.01)
    profile = AgentProfile(purpose="Answer questions")
    cached = client.register_agent(profile)
    time.sleep(0.05)
    platform.replies = [(401, {"detail": "API key revoked"})]

    with pytest.raises(Exception) as rejected:
        client.register_agent(profile)

    assert cached.agent_id == "agent_research"
    assert type(rejected.value).__name__ == "KyvvuKeyRevokedError"
    assert getattr(rejected.value, "status_code", None) == 401
    assert "revoked" in str(rejected.value).lower()
    assert len(platform.requests) == 2


def test_rate_limit_raises_even_with_cached_identity(platform: _Platform) -> None:
    client = _client(platform.url, ttl=0.01)
    profile = AgentProfile(purpose="Answer questions")
    cached = client.register_agent(profile)
    time.sleep(0.05)
    platform.replies = [(429, {"detail": "Rate limit exceeded"})]

    with pytest.raises(Exception) as rejected:
        client.register_agent(profile)

    assert cached.agent_id == "agent_research"
    assert type(rejected.value).__name__ == "KyvvuRateLimitError"
    assert getattr(rejected.value, "status_code", None) == 429
    assert len(platform.requests) == 2


def test_transient_server_error_is_retried_before_success(platform: _Platform) -> None:
    platform.replies = [
        (503, {"detail": "temporarily unavailable"}),
        (200, _response("agent_after_retry")),
    ]

    client = _client(platform.url)
    registered = client.register_agent(AgentProfile(name="Research assistant"))

    assert registered.agent_id == "agent_after_retry"
    assert registered.source == "platform"
    assert len(platform.requests) == 2
    assert platform.requests[1]["received_at"] - platform.requests[0]["responded_at"] >= 0.25


def test_timed_out_registration_reports_timeout_without_cache(platform: _Platform) -> None:
    platform.delay_seconds = 0.1
    client = _client(platform.url, timeout=0.01)

    with pytest.raises(Exception) as timed_out:
        client.register_agent(AgentProfile(name="Research assistant"))

    assert type(timed_out.value).__name__ == "KyvvuTimeoutError"
    assert "timed out" in str(timed_out.value).lower()
    assert len(platform.requests) >= 1


def test_timed_out_registration_uses_expired_cached_identity(platform: _Platform) -> None:
    profile = AgentProfile(name="Research assistant")
    first = _client(platform.url, ttl=0.01).register_agent(profile)
    assert _cache_file().is_file()
    time.sleep(0.05)
    platform.delay_seconds = 0.2

    second = _client(platform.url, ttl=0.01, timeout=0.02).register_agent(profile)

    assert first.source == "platform"
    assert second.agent_id == first.agent_id
    assert second.source == "stale_cache"
    assert len(platform.requests) >= 2


# ---------------------------------------------------------------------------
# Registration behind a forward proxy
#
# Where egress goes only through a proxy, a direct connection to the platform
# never completes. Registration has to honour HTTP(S)_PROXY and NO_PROXY the way
# urllib does: tunnel with CONNECT, speak TLS to an https:// proxy (default
# port 443) and plain HTTP to an http:// one (default port 80), and fail fast
# when the proxy refuses.
# ---------------------------------------------------------------------------

PLATFORM_HOST = "platform.kyvvu.test"
PROXY_HOST = "proxy.kyvvu.test"


@dataclass(frozen=True)
class _TlsMaterial:
    ca: Path
    cert: Path
    key: Path

    def server_context(self) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert, self.key)
        return context


@pytest.fixture(scope="module")
def tls_material(tmp_path_factory: pytest.TempPathFactory) -> _TlsMaterial:
    """A private CA and one server certificate for the platform and the proxy."""
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl is needed to issue the test certificates")
    directory = tmp_path_factory.mktemp("tls")
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]

    def run(*args: str) -> None:
        subprocess.run([openssl, *args], cwd=directory, check=True, capture_output=True, timeout=30)  # noqa: S603 - fixed openssl invocation

    run(
        "req", "-x509", *ec, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=Kyvvu test CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    )
    run("req", *ec, "-keyout", "server.key", "-out", "server.csr", "-subj", f"/CN={PLATFORM_HOST}")
    (directory / "server.ext").write_text(
        f"subjectAltName=DNS:{PLATFORM_HOST},DNS:{PROXY_HOST},IP:127.0.0.1\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid\n",
        encoding="utf-8",
    )
    run(
        "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
        "-out", "server.pem", "-days", "2", "-extfile", "server.ext",
    )
    return _TlsMaterial(directory / "ca.pem", directory / "server.pem", directory / "server.key")


@pytest.fixture
def trusted_tls(tls_material: _TlsMaterial, monkeypatch: pytest.MonkeyPatch) -> _TlsMaterial:
    """Make the test CA the client's only trust anchor, as an operator's SSL_CERT_FILE would."""
    monkeypatch.setenv("SSL_CERT_FILE", str(tls_material.ca))
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    return tls_material


@pytest.fixture
def tls_platform(trusted_tls: _TlsMaterial) -> Iterator[_Platform]:
    server = _Platform(ssl_context=trusted_tls.server_context())
    yield server
    server.close()


@pytest.fixture
def names(monkeypatch: pytest.MonkeyPatch) -> dict[tuple[str, int], tuple[str, int]]:
    """Name resolution for the test hosts.

    ``*.kyvvu.test`` resolves only through this map, so nothing leaves the
    machine; a name that is not mapped fails at once, as an unreachable platform
    behind a proxy-only egress would.
    """
    mapping: dict[tuple[str, int], tuple[str, int]] = {}
    real_getaddrinfo = socket.getaddrinfo

    def getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
        name = host.decode() if isinstance(host, bytes) else str(host)
        number = int(port) if str(port).isdigit() else socket.getservbyname(str(port)) if port else 0
        if (name.lower(), number) in mapping:
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", mapping[(name.lower(), number)])]
        if name.lower().endswith(".kyvvu.test"):
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return real_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    return mapping


def _read_head(conn: socket.socket) -> tuple[bytes, bytes] | None:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(65536)
        if not chunk:
            return None
        data += chunk
        if len(data) > 65536:
            return None
    head, _, rest = data.partition(b"\r\n\r\n")
    return head, rest


def _relay(client: socket.socket, upstream: socket.socket) -> None:
    peers = {client: upstream, upstream: client}
    while True:
        if isinstance(client, ssl.SSLSocket) and client.pending():
            readable = [client]
        else:
            readable, _, _ = select.select(list(peers), [], [], 5)
            if not readable:
                return
        for source in readable:
            data = source.recv(65536)
            if not data:
                return
            peers[source].sendall(data)


class _Proxy:
    """Local forward proxy: CONNECT tunnels and absolute-form requests, over TCP or TLS.

    ``routes`` maps the host and port a client asks for to the local server that
    plays it. Every request head the proxy reads is recorded, so a test can see
    what reached the proxy, and a TLS proxy counts the clients that spoke
    plaintext to it.
    """

    def __init__(
        self, routes: dict[tuple[str, int], tuple[str, int]], *,
        ssl_context: ssl.SSLContext | None = None, refuse_with: int | None = None,
    ) -> None:
        self.routes = routes
        self.ssl_context = ssl_context
        self.refuse_with = refuse_with
        self.requests: list[dict[str, Any]] = []
        self.handshake_failures = 0
        proxy = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                conn: socket.socket = self.request
                conn.settimeout(5)
                if proxy.ssl_context is not None:
                    try:
                        conn = proxy.ssl_context.wrap_socket(conn, server_side=True)
                    except (ssl.SSLError, OSError):
                        proxy.handshake_failures += 1  # e.g. a plaintext CONNECT
                        return
                try:
                    proxy._serve(conn)
                except OSError:
                    pass
                finally:
                    conn.close()

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def port(self) -> int:
        return int(self.server.server_address[1])

    def _serve(self, conn: socket.socket) -> None:
        received = _read_head(conn)
        if received is None:
            return
        head, rest = received
        request_line, *header_lines = head.decode("latin-1").split("\r\n")
        method, target, _ = request_line.split(" ", 2)
        headers = {
            name.strip().lower(): value.strip()
            for name, _, value in (line.partition(":") for line in header_lines)
        }
        self.requests.append({
            "method": method,
            "target": target,
            "proxy_authorization": headers.get("proxy-authorization"),
            "over_tls": isinstance(conn, ssl.SSLSocket),
        })
        if self.refuse_with is not None:
            conn.sendall(f"HTTP/1.1 {self.refuse_with} Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            return
        if method == "CONNECT":
            host, _, port = target.rpartition(":")
            route = self.routes.get((host.strip("[]").lower(), int(port)))
            if route is None:
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return
            upstream = socket.create_connection(route, timeout=5)
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        else:
            parts = urlsplit(target)
            route = self.routes.get(((parts.hostname or "").lower(), parts.port or 80))
            if route is None:
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return
            upstream = socket.create_connection(route, timeout=5)
            forwarded = [
                line for line in header_lines
                if line.partition(":")[0].strip().lower() not in ("proxy-authorization", "proxy-connection")
            ]
            path = parts.path or "/"
            if parts.query:
                path = f"{path}?{parts.query}"
            upstream.sendall("\r\n".join([f"{method} {path} HTTP/1.1", *forwarded]).encode("latin-1") + b"\r\n\r\n")
        try:
            if rest:
                upstream.sendall(rest)
            _relay(conn, upstream)
        finally:
            upstream.close()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


@pytest.fixture
def proxies() -> Iterator[list[_Proxy]]:
    started: list[_Proxy] = []
    yield started
    for proxy in started:
        proxy.close()


def _start_proxy(proxies: list[_Proxy], routes: dict[tuple[str, int], tuple[str, int]], **options: Any) -> _Proxy:
    proxy = _Proxy(routes, **options)
    proxies.append(proxy)
    return proxy


def test_https_platform_is_registered_through_a_connect_tunnel_of_an_http_proxy(
    tls_platform: _Platform, proxies: list[_Proxy], names: dict[tuple[str, int], tuple[str, int]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy = _start_proxy(proxies, {(PLATFORM_HOST, 443): tls_platform.address})
    monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{proxy.port}")

    registered = _client(f"https://{PLATFORM_HOST}").register_agent(AgentProfile(name="Research assistant"))

    assert registered.agent_id == "agent_research"
    assert registered.source == "platform"
    assert [(r["method"], r["target"]) for r in proxy.requests] == [("CONNECT", f"{PLATFORM_HOST}:443")]
    assert len(tls_platform.requests) == 1
    assert tls_platform.requests[0]["path"] == "/api/v1/agents"
    assert tls_platform.requests[0]["authorization"] == f"Bearer {API_KEY}"


def test_https_proxy_is_spoken_to_in_tls_and_never_sees_a_plaintext_connect(
    tls_platform: _Platform, trusted_tls: _TlsMaterial, proxies: list[_Proxy],
    names: dict[tuple[str, int], tuple[str, int]], monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy = _start_proxy(
        proxies, {(PLATFORM_HOST, 443): tls_platform.address}, ssl_context=trusted_tls.server_context(),
    )
    monkeypatch.setenv("HTTPS_PROXY", f"https://127.0.0.1:{proxy.port}")

    registered = _client(f"https://{PLATFORM_HOST}").register_agent(AgentProfile(name="Research assistant"))

    assert registered.agent_id == "agent_research"
    assert registered.source == "platform"
    assert proxy.handshake_failures == 0, "a client spoke plaintext to the TLS proxy"
    assert [(r["method"], r["target"], r["over_tls"]) for r in proxy.requests] == [
        ("CONNECT", f"{PLATFORM_HOST}:443", True),
    ]
    assert len(tls_platform.requests) == 1
    assert tls_platform.requests[0]["authorization"] == f"Bearer {API_KEY}"


def test_https_proxy_url_without_a_port_is_reached_on_port_443(
    tls_platform: _Platform, trusted_tls: _TlsMaterial, proxies: list[_Proxy],
    names: dict[tuple[str, int], tuple[str, int]], monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy = _start_proxy(
        proxies, {(PLATFORM_HOST, 443): tls_platform.address}, ssl_context=trusted_tls.server_context(),
    )
    names[(PROXY_HOST, 443)] = ("127.0.0.1", proxy.port)
    monkeypatch.setenv("HTTPS_PROXY", f"https://{PROXY_HOST}")

    registered = _client(f"https://{PLATFORM_HOST}").register_agent(AgentProfile(name="Research assistant"))

    assert registered.source == "platform"
    assert proxy.handshake_failures == 0
    assert [(r["method"], r["over_tls"]) for r in proxy.requests] == [("CONNECT", True)]
    assert len(tls_platform.requests) == 1


def test_http_proxy_url_without_a_port_is_reached_on_port_80(
    tls_platform: _Platform, proxies: list[_Proxy], names: dict[tuple[str, int], tuple[str, int]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy = _start_proxy(proxies, {(PLATFORM_HOST, 443): tls_platform.address})
    names[(PROXY_HOST, 80)] = ("127.0.0.1", proxy.port)
    monkeypatch.setenv("HTTPS_PROXY", f"http://{PROXY_HOST}")

    registered = _client(f"https://{PLATFORM_HOST}").register_agent(AgentProfile(name="Research assistant"))

    assert registered.source == "platform"
    assert [(r["method"], r["target"], r["over_tls"]) for r in proxy.requests] == [
        ("CONNECT", f"{PLATFORM_HOST}:443", False),
    ]
    assert len(tls_platform.requests) == 1


def test_http_platform_is_registered_through_the_http_proxy_variable(
    platform: _Platform, proxies: list[_Proxy], names: dict[tuple[str, int], tuple[str, int]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    http_proxy = _start_proxy(proxies, {(PLATFORM_HOST, 80): platform.address})
    https_proxy = _start_proxy(proxies, {}, refuse_with=403)
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{http_proxy.port}")
    monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{https_proxy.port}")

    registered = _client(f"http://{PLATFORM_HOST}").register_agent(AgentProfile(name="Research assistant"))

    assert registered.agent_id == "agent_research"
    assert registered.source == "platform"
    assert https_proxy.requests == []
    assert len(http_proxy.requests) == 1
    assert PLATFORM_HOST in http_proxy.requests[0]["target"]
    assert len(platform.requests) == 1
    assert platform.requests[0]["path"] == "/api/v1/agents"
    assert platform.requests[0]["authorization"] == f"Bearer {API_KEY}"


def test_proxy_credentials_are_percent_decoded_and_sent_only_inside_tls(
    tls_platform: _Platform, trusted_tls: _TlsMaterial, proxies: list[_Proxy],
    names: dict[tuple[str, int], tuple[str, int]], monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    proxy = _start_proxy(
        proxies, {(PLATFORM_HOST, 443): tls_platform.address}, ssl_context=trusted_tls.server_context(),
    )
    monkeypatch.setenv("HTTPS_PROXY", f"https://ops%40acme:s%3Acret%21@127.0.0.1:{proxy.port}")

    registered = _client(f"https://{PLATFORM_HOST}").register_agent(AgentProfile(name="Research assistant"))

    assert registered.source == "platform"
    assert proxy.handshake_failures == 0, "the client spoke plaintext to the TLS proxy"
    expected = "Basic " + base64.b64encode(b"ops@acme:s:cret!").decode()
    assert [(r["method"], r["proxy_authorization"], r["over_tls"]) for r in proxy.requests] == [
        ("CONNECT", expected, True),
    ]
    assert "s:cret!" not in caplog.text
    assert "s%3Acret" not in caplog.text


def test_refused_proxy_tunnel_falls_back_to_the_cached_identity(
    tls_platform: _Platform, proxies: list[_Proxy], names: dict[tuple[str, int], tuple[str, int]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy = _start_proxy(proxies, {(PLATFORM_HOST, 443): tls_platform.address})
    monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{proxy.port}")
    profile = AgentProfile(name="Research assistant")
    first = _client(f"https://{PLATFORM_HOST}", ttl=0.01).register_agent(profile)
    time.sleep(0.05)
    proxy.refuse_with = 502

    second = _client(f"https://{PLATFORM_HOST}", ttl=0.01).register_agent(profile)

    assert first.source == "platform"
    assert second.agent_id == first.agent_id
    assert second.source == "stale_cache"
    assert len(tls_platform.requests) == 1
    assert len(proxy.requests) >= 2
    assert all(r["method"] == "CONNECT" for r in proxy.requests)


def test_registration_behind_a_refusing_proxy_fails_fast_instead_of_hanging(
    proxies: list[_Proxy], names: dict[tuple[str, int], tuple[str, int]], monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Proxy-only egress: a direct connection to the platform is accepted by
    # nothing and answered by nothing, so it can only end in a timeout.
    blackhole = socket.create_server(("127.0.0.1", 0), backlog=16)
    names[(PLATFORM_HOST, 443)] = ("127.0.0.1", blackhole.getsockname()[1])
    proxy = _start_proxy(proxies, {}, refuse_with=502)
    monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{proxy.port}")
    client = _client(f"https://{PLATFORM_HOST}", timeout=5)
    outcome: dict[str, BaseException] = {}

    def register() -> None:
        try:
            client.register_agent(AgentProfile(name="Research assistant"))
        except BaseException as exc:  # noqa: BLE001 - the test inspects whatever the call raised
            outcome["error"] = exc

    started = time.monotonic()
    worker = threading.Thread(target=register, daemon=True)
    worker.start()
    # Three attempts with 1 s and 3 s back-off take about 4 s through a proxy
    # that answers; direct connections that time out take about 19 s.
    worker.join(timeout=12)
    elapsed = time.monotonic() - started
    blackhole.close()

    assert not worker.is_alive(), f"registration was still running after {elapsed:.1f} s"
    error = outcome.get("error")
    assert isinstance(error, kyvvu_engine.PlatformClient.APIError), f"expected a platform API error, got {error!r}"
    assert not isinstance(error, kyvvu_engine.PlatformClient.TimeoutError)
    assert proxy.requests, "registration never asked the proxy for a tunnel"
    assert all((r["method"], r["target"]) == ("CONNECT", f"{PLATFORM_HOST}:443") for r in proxy.requests)


def test_no_proxy_host_is_reached_directly(
    platform: _Platform, proxies: list[_Proxy], monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy = _start_proxy(proxies, {}, refuse_with=403)
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy.port}")
    monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{proxy.port}")
    monkeypatch.setenv("NO_PROXY", "localhost,127.0.0.1")

    registered = _client(platform.url).register_agent(AgentProfile(name="Research assistant"))

    assert registered.source == "platform"
    assert len(platform.requests) == 1
    assert proxy.requests == []


def test_port_qualified_no_proxy_entry_reaches_the_platform_directly(
    platform: _Platform, proxies: list[_Proxy], monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy = _start_proxy(proxies, {}, refuse_with=403)
    host, port = platform.address
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy.port}")
    monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{proxy.port}")
    monkeypatch.setenv("NO_PROXY", f"{host}:{port}")

    registered = _client(platform.url).register_agent(AgentProfile(name="Research assistant"))

    assert registered.source == "platform"
    assert len(platform.requests) == 1
    assert proxy.requests == []


@pytest.mark.parametrize('remote,local,expected', [
    ('full', None, 'full'),
    ('metadata_only', None, 'metadata_only'),
    ('metadata_only', 'full', 'full'),
    ('unknown', None, 'metadata_only'),
    (None, None, 'metadata_only'),
])
def test_registration_payload_default(platform, monkeypatch, tmp_path, remote, local, expected):
    monkeypatch.setenv('XDG_CACHE_HOME', str(tmp_path))
    monkeypatch.delenv('KV_LOG_PAYLOADS', raising=False)
    if local is not None:
        monkeypatch.setenv('KV_LOG_PAYLOADS', local)
    platform.replies = [(200, _response(log_payloads=remote))]
    settings = KyvvuSettings(api_url=platform.url, api_key=API_KEY, agent_key=AGENT_KEY)
    kyvvu_engine.PlatformClient(settings).register_agent(AgentProfile(agent_key=AGENT_KEY))
    assert settings.log_payloads == expected
