"""Loopback-only networking for the engine and CLI pytest suites."""

from __future__ import annotations

import socket
from collections.abc import Iterator
from ipaddress import IPv6Address, ip_address

import pytest


def _is_loopback(host: str) -> bool:
    if host.lower() in {"localhost", "localhost."}:
        return True
    try:
        address = ip_address(host)
    except ValueError:
        return False
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback


@pytest.fixture(scope="session")
def loopback_network() -> Iterator[set[str]]:
    blocked_hosts: set[str] = set()
    getaddrinfo = socket.getaddrinfo
    connect = socket.socket.connect
    connect_ex = socket.socket.connect_ex

    def check_host(host: str | bytes) -> None:
        name = host.decode() if isinstance(host, bytes) else host
        if not _is_loopback(name):
            blocked_hosts.add(name)
            raise AssertionError(f"Test attempted non-loopback network access to {name!r}")

    def check_address(sock, address):
        if sock.family in (socket.AF_INET, socket.AF_INET6):
            check_host(address[0])

    def guarded_getaddrinfo(host, *args, **kwargs):
        if host is not None:
            check_host(host)
        return getaddrinfo(host, *args, **kwargs)

    def guarded_connect(sock, address):
        check_address(sock, address)
        return connect(sock, address)

    def guarded_connect_ex(sock, address):
        check_address(sock, address)
        return connect_ex(sock, address)

    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)
        monkeypatch.setattr(socket.socket, "connect", guarded_connect)
        monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
        yield blocked_hosts


@pytest.fixture(name="fail_on_external_network", autouse=True)
def fail_on_external_network(loopback_network: set[str]) -> Iterator[None]:
    yield
    # A CLI runner or background worker can catch the original exception.
    if loopback_network:
        hosts = ", ".join(repr(host) for host in sorted(loopback_network))
        loopback_network.clear()
        pytest.fail(f"Test attempted non-loopback network access to {hosts}")
