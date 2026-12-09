# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Exporter abstraction for kyvvu-engine log output.

Exporters define where and how task traces are sent. Multiple exporters
can run simultaneously (e.g. ``http,otlp`` sends to both the Kyvvu API
and an OTLP collector).
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from typing import Any, TypeVar

from kyvvu_engine.io.exporters.base import Exporter
from kyvvu_engine.io.exporters.callback import CallbackExporter
from kyvvu_engine.io.exporters.file import FileExporter
from kyvvu_engine.io.exporters.http import HttpExporter
from kyvvu_engine.io.exporters.incident import (
    FileIncidentExporter,
    HttpIncidentExporter,
    IncidentExporter,
    OtlpIncidentExporter,
    StdoutIncidentExporter,
    build_incident_exporter_from_settings,
)
from kyvvu_engine.io.exporters.stdout import StdoutExporter
from kyvvu_engine.io.platform import PlatformClient
from kyvvu_engine.io.settings import KyvvuSettings

__all__ = [
    "Exporter",
    "CallbackExporter",
    "FileExporter",
    "HttpExporter",
    "StdoutExporter",
    "build_exporter_from_settings",
    "IncidentExporter",
    "HttpIncidentExporter",
    "StdoutIncidentExporter",
    "FileIncidentExporter",
    "OtlpIncidentExporter",
    "build_incident_exporter_from_settings",
]


def _is_url(value: str) -> bool:
    """Return ``True`` if *value* looks like an HTTP(S) URL."""
    return value.startswith("http://") or value.startswith("https://")


_S = TypeVar("_S")


def dispatch_sink(
    location: str,
    fmt: str,
    settings: Any,
    instance_id: str,
    *,
    kv_suffix: str,
    make_stdout: Callable[[], _S],
    make_otlp: Callable[[str], _S],
    make_http: Callable[[str], _S],
    make_file: Callable[[str], _S],
) -> _S:
    """Resolve a ``(location, format)`` pair to a sink via shared dispatch.

    Both the trace and incident sinks follow the identical stdout / URL /
    otlp / file decision tree; they differ only in the kv-path suffix
    appended for HTTP+``kv`` (``/api/v1/logs/batch`` vs ``/api/v1/incidents``)
    and in the concrete exporter classes constructed. This helper factors out
    that shared dispatch, parameterized by ``kv_suffix`` and per-kind
    constructors.

    Args:
        location: Resolved sink location (URL, ``"stdout"``, file path).
        fmt: Format (``"kv"``, ``"json"``, ``"otlp"``).
        settings: A ``KyvvuSettings`` instance (provides auth/timeout).
        instance_id: The runner's instance ID.
        kv_suffix: HTTP path appended for the ``kv`` format when absent
            (e.g. ``"/api/v1/logs/batch"`` or ``"/api/v1/incidents"``).
        make_stdout: Builds the stdout sink.
        make_otlp: Builds the OTLP sink from an endpoint URL.
        make_http: Builds the HTTP sink from its URL.
        make_file: Builds the file sink from a path.

    Returns:
        The constructed sink instance.
    """
    if location == "stdout":
        return make_stdout()
    if _is_url(location):
        if fmt == "otlp":
            return make_otlp(location)
        # kv or json over HTTP → HTTP sink
        url = location
        if fmt == "kv" and not location.endswith(kv_suffix):
            url = f"{location.rstrip('/')}{kv_suffix}"
        return make_http(url)
    # Treat as file path
    return make_file(location)


def report_client(
    settings: Any, url: str, platform: PlatformClient | None, instance_id: str = "",
    *, api_key: str | None, allow_anonymous: bool = False,
) -> PlatformClient | None:
    """Use the supplied platform connection or build one for a report URL.

    The caller resolves the destination against the same credential.
    """
    if platform is not None:
        return platform
    if not api_key and not allow_anonymous:
        return None
    base = url.rsplit("/api/v1/", 1)[0] if "/api/v1/" in url else url
    return PlatformClient(
        dataclasses.replace(settings, api_url=base, api_key=api_key), instance_id=instance_id or None,
        allow_anonymous_reports=allow_anonymous,
    )


def _report_api_key(settings: KyvvuSettings, platform: PlatformClient | None) -> str | None:
    """Return the credential the report client will use."""
    return platform._api_key if platform is not None else settings._report_api_key


def _build_exporter_from_pair(
    location: str,
    fmt: str,
    settings: Any,
    instance_id: str,
    platform: PlatformClient | None,
    api_key: str | None,
) -> Exporter | None:
    """Build a single exporter from a ``(location, format)`` pair.

    Args:
        location: Resolved log location (URL, ``"stdout"``, file path).
        fmt: Log format (``"kv"``, ``"json"``, ``"otlp"``).
        settings: A ``KyvvuSettings`` instance (provides auth/timeout).
        instance_id: The runner's instance ID.
        platform: The platform client already owned by the runner, if any.
        api_key: The key used to resolve the location.

    Returns:
        An :class:`Exporter` instance, or ``None`` if the pair is invalid.
    """

    def _make_otlp(endpoint: str) -> Exporter:
        from kyvvu_engine.io.exporters.otlp import OtlpExporter

        return OtlpExporter(endpoint=endpoint)

    return dispatch_sink(
        location,
        fmt,
        settings,
        instance_id,
        kv_suffix="/api/v1/logs/batch",
        make_stdout=StdoutExporter,
        make_otlp=_make_otlp,
        make_http=lambda url: HttpExporter(
            url=url, client=report_client(
                settings, url, platform, instance_id, api_key=api_key, allow_anonymous=fmt == "json"
            ), generic=fmt == "json",
        ),
        make_file=FileExporter,
    )


def build_exporter_from_settings(
    settings: Any, instance_id: str = "", platform: PlatformClient | None = None,
) -> list[Exporter]:
    """Build the exporter list from ``log_location`` / ``log_format``.

    Reads the resolved location and format from the settings object's
    ``effective_log_location`` and ``effective_log_format`` properties.

    Args:
        settings: A ``KyvvuSettings`` instance.
        instance_id: The runner's instance ID (passed to HttpExporter).
        platform: The platform client already owned by the runner, if any.

    Returns:
        List of exporter instances (0 or 1 elements).
    """
    api_key = _report_api_key(settings, platform)
    location = settings._log_location_for(api_key)
    if not location or location in ("none", "off"):
        return []
    fmt = getattr(settings, "effective_log_format", "kv")
    exp = _build_exporter_from_pair(location, fmt, settings, instance_id, platform, api_key)
    return [exp] if exp else []
