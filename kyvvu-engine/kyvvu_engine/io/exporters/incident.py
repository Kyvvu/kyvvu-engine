# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Incident exporters — route policy-violation incidents to a sink.

Incidents follow the same ``location`` + ``format`` sink model as behavioral
traces (see :mod:`kyvvu_engine.io.exporters`). The incident sink defaults to
the trace sink, with one asymmetry: the Kyvvu HTTP path is
``…/api/v1/incidents`` (vs ``…/api/v1/logs/batch`` for traces).

Every exporter's :meth:`IncidentExporter.export_incident` is best-effort — it
catches and logs at WARNING and never raises to the caller. Incident reporting
must never block the agent.

Payloads are serialised strictly, as traces are: I-JSON only, no ``NaN`` or
``Infinity``, and no ``default=str`` fallback that would turn an unexpected
object into whatever its ``str()`` happens to be. A payload that is not I-JSON
is dropped with a WARNING rather than altered.
"""

from __future__ import annotations

import logging
import sys
import urllib.error
from pathlib import Path
from typing import Any

from kyvvu_engine._ijson import dumps_ijson
from kyvvu_engine.io.exporters.http import warn_if_refused_as_too_old
from kyvvu_engine.io.platform import PlatformClient

logger = logging.getLogger(__name__)


def _dumps(payload: dict[str, Any], sink: str, **kwargs: Any) -> str | None:
    """Serialise *payload* strictly, or log (naming *sink*) and return ``None``."""
    try:
        return dumps_ijson(payload, **kwargs)
    except (TypeError, ValueError) as exc:
        logger.warning("%s: incident payload is not I-JSON, dropped: %s", sink, exc)
        return None


class IncidentExporter:
    """Base class for incident exporters.

    Subclasses implement :meth:`export_incident`; the base wrapper is not used
    directly. All implementations must be best-effort (never raise).
    """

    def export_incident(self, payload: dict[str, Any]) -> None:
        """Export a single incident payload. Best-effort, never raises."""
        raise NotImplementedError

    def shutdown(self) -> None:
        """Clean up resources (flush buffers, close files, etc.)."""


class HttpIncidentExporter(IncidentExporter):
    """POST an incident payload as JSON to an HTTP endpoint.

    For the ``kv`` format the location is extended with ``/api/v1/incidents``
    unless already present. For ``json`` the location is used verbatim.
    """

    def __init__(
        self,
        url: str,
        client: PlatformClient | None,
        *, generic: bool = False,
    ) -> None:
        """Configure the HTTP incident sink.

        Args:
            url: Full incident-ingest URL.
            client: Platform connection used to send incidents.
            generic: Send to ``url`` as a generic JSON endpoint.
        """
        self._url = url
        self._client = client
        self._generic = generic

    def export_incident(self, payload: dict[str, Any]) -> None:
        """POST the incident payload as JSON. Best-effort, never raises.

        Sends the same ``User-Agent: kyvvu-engine/<version>``,
        ``X-Kyvvu-Wire-Version: 1`` and client headers as the batch exporter,
        and logs the same upgrade warning on a version refusal.
        """
        text = _dumps(payload, "HttpIncidentExporter")
        if text is None:
            return
        if self._client is None:
            logger.warning("HttpIncidentExporter: platform client not configured, skipping incident")
            return
        try:
            self._client.send_incident(
                payload, endpoint=self._url, require_created=not self._generic,
            )
            logger.debug("HttpIncidentExporter: incident accepted")
        except urllib.error.HTTPError as exc:
            if warn_if_refused_as_too_old(exc):
                return
            logger.warning("HttpIncidentExporter: HTTP error %d: %s", exc.code, exc.reason)
        except urllib.error.URLError as exc:
            logger.warning("HttpIncidentExporter: network error: %s", exc)
        except Exception as exc:
            logger.warning("HttpIncidentExporter: unexpected error: %s", exc)


class StdoutIncidentExporter(IncidentExporter):
    """Print the incident payload as indented JSON to stdout."""

    #: Runs on the caller's thread: no network, so no reason to queue it.
    runs_inline: bool = True

    def export_incident(self, payload: dict[str, Any]) -> None:
        """Print the incident payload as indented JSON. Never raises."""
        try:
            text = _dumps(payload, "StdoutIncidentExporter", indent=2)
            if text is not None:
                print(text, file=sys.stdout, flush=True)
        except Exception as exc:
            logger.warning("StdoutIncidentExporter: unexpected error: %s", exc)


class FileIncidentExporter(IncidentExporter):
    """Append the incident payload as one JSON line (JSONL) to a file."""

    #: Runs on the caller's thread: no network, so no reason to queue it.
    runs_inline: bool = True

    def __init__(self, path: str | Path) -> None:
        """Open the JSONL incident sink, creating parent directories.

        Args:
            path: Destination file path. Incidents are appended.
        """
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)

    def export_incident(self, payload: dict[str, Any]) -> None:
        """Append the incident payload as one JSON line. Never raises."""
        try:
            text = _dumps(payload, "FileIncidentExporter")
            if text is None:
                return
            with self._path.open("a", encoding="utf-8") as f:
                f.write(text + "\n")
        except Exception as exc:
            logger.warning("FileIncidentExporter: unexpected error: %s", exc)


class OtlpIncidentExporter(IncidentExporter):
    """Emit a standalone ``kyvvu.incident`` OpenTelemetry span per incident.

    Span attributes: ``policy_name``, ``severity``, ``risk_score``,
    ``action``, ``enforcement_point``, ``manifest_name`` and ``manifest_id``
    when the first violation has them, the parallel ``policy_names`` and
    ``manifest_names`` lists over every violation, and ``task_id`` when present
    (registration incidents have no task). Reuses :func:`build_otlp_tracer` so OTLP endpoint
    wiring is shared with the trace exporter.
    """

    def __init__(self, endpoint: str | None = None) -> None:
        """Build the OTLP tracer used to emit incident spans.

        Args:
            endpoint: OTLP/HTTP collector endpoint, or ``None`` to use the
                OpenTelemetry decorator integration defaults.
        """
        from kyvvu_engine.io.exporters.otlp import build_otlp_tracer

        self._provider, self._tracer = build_otlp_tracer(endpoint)

    def export_incident(self, payload: dict[str, Any]) -> None:
        try:
            from opentelemetry import trace

            violations = payload.get("violations") or []
            first = violations[0] if violations else {}
            attrs: dict[str, Any] = {
                "kyvvu.incident.policy_name": first.get("policy_name", ""),
                "kyvvu.incident.severity": first.get("severity", ""),
                "kyvvu.incident.risk_score": payload.get("risk_score", 0.0),
                "kyvvu.incident.action": payload.get("action", ""),
                "kyvvu.incident.enforcement_point": payload.get("enforcement_point", ""),
                "kyvvu.incident.violations_count": len(violations),
            }
            if first.get("manifest_name"):
                attrs["kyvvu.incident.manifest_name"] = first["manifest_name"]
            if first.get("manifest_id") is not None:
                attrs["kyvvu.incident.manifest_id"] = first["manifest_id"]
            # Every violation, not only the first, each qualified by its
            # source manifest: same-named policies from two manifests are two
            # policies. Parallel lists; "" marks no manifest.
            attrs["kyvvu.incident.policy_names"] = [
                v.get("policy_name", "") for v in violations
            ]
            attrs["kyvvu.incident.manifest_names"] = [
                v.get("manifest_name") or "" for v in violations
            ]
            if payload.get("agent_id"):
                attrs["kyvvu.incident.agent_id"] = payload["agent_id"]
            if payload.get("task_id"):
                attrs["kyvvu.incident.task_id"] = payload["task_id"]

            with self._tracer.start_as_current_span(
                "kyvvu.incident",
                kind=trace.SpanKind.INTERNAL,
                attributes=attrs,
            ):
                pass  # Span created and immediately ended
        except Exception as exc:
            logger.warning("OtlpIncidentExporter: unexpected error: %s", exc)

    def shutdown(self) -> None:
        try:
            self._provider.shutdown()
        except Exception as exc:
            logger.warning("OtlpIncidentExporter: shutdown error: %s", exc)


def build_incident_exporter_from_settings(
    settings: Any, instance_id: str = "", platform: PlatformClient | None = None,
) -> IncidentExporter | None:
    """Build an incident exporter from ``effective_incident_location`` / ``_format``.

    Parallel to
    :func:`~kyvvu_engine.io.exporters.build_exporter_from_settings`, but for the
    incident sink. Reads the resolved location and format from the settings
    object (which already applies the inherit-from-trace default).

    Args:
        settings: A ``KyvvuSettings`` instance.
        instance_id: The runner's instance ID (passed to the HTTP exporter).

    Returns:
        An :class:`IncidentExporter`, or ``None`` when the incident sink is
        disabled (location resolves to ``None``/``"none"``/``"off"``).
    """
    # Imported lazily: the package __init__ imports this module before it
    # defines dispatch_sink, so a module-level import would be circular.
    from kyvvu_engine.io.exporters import _report_api_key, dispatch_sink, report_client

    api_key = _report_api_key(settings, platform)
    location = settings._incident_location_for(api_key)
    if not location or location in ("none", "off"):
        return None
    fmt = getattr(settings, "effective_incident_format", "kv")

    return dispatch_sink(
        location,
        fmt,
        settings,
        instance_id,
        kv_suffix="/api/v1/incidents",
        make_stdout=StdoutIncidentExporter,
        make_otlp=lambda endpoint: OtlpIncidentExporter(endpoint=endpoint),
        make_http=lambda url: HttpIncidentExporter(
            url=url, client=report_client(
                settings, url, platform, instance_id, api_key=api_key, allow_anonymous=fmt == "json"
            ), generic=fmt == "json",
        ),
        make_file=FileIncidentExporter,
    )
