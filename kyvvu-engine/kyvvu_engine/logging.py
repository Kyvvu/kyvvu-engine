# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Structured logging setup for kyvvu-engine and its callers.

Provides a single ``setup_logging()`` entry point that configures the root
Python logger once.  Call it as early as possible in your application's
startup path — typically at the top of ``main.py`` — before any other
``logging.getLogger()`` calls so that the formatter is applied everywhere.

Usage::

    from kyvvu_engine.logging import setup_logging

    setup_logging()                          # reads KV_LOG_LEVEL from env
    setup_logging(level="DEBUG")             # explicit override
    setup_logging(level="INFO", json=True)   # JSON lines (production)

Design invariants:
- Zero framework dependencies (no FastAPI, SQLAlchemy, httpx).
- Idempotent: calling ``setup_logging()`` more than once is safe; subsequent
  calls are no-ops unless ``force=True`` is passed.
- The ``json`` mode emits one JSON object per line so log-aggregation tools
  (Datadog, CloudWatch, Loki) can parse records without further configuration.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
from datetime import datetime, timezone

_CONFIGURED = False
_CONFIGURED_LOCK = threading.Lock()


class _JsonFormatter(logging.Formatter):
    """Emit one JSON object per log record."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        # Structured extras via logger.debug("...", extra={"fields": {...}})
        fields = getattr(record, "fields", None)
        if fields is not None:
            payload["fields"] = fields
        return json.dumps(payload, ensure_ascii=False)


def setup_logging(
    level: str | None = None,
    json: bool = False,
    force: bool = False,
) -> None:
    """Configure the root logger.

    Args:
        level: Log level string (``"DEBUG"``, ``"INFO"``, ``"WARNING"``,
            ``"ERROR"``).  Defaults to the ``KV_LOG_LEVEL`` environment
            variable, or ``"INFO"`` if that is not set.
        json: Emit JSON-formatted lines when ``True``.  Defaults to
            ``False`` (human-readable plaintext).
        force: Re-configure even if ``setup_logging()`` was already called.
            Useful in tests that need a specific level.
    """
    global _CONFIGURED
    with _CONFIGURED_LOCK:
        if _CONFIGURED and not force:
            return

        level_str = (level or os.getenv("KV_LOG_LEVEL") or "INFO").upper()
        numeric_level = getattr(logging, level_str, logging.INFO)

        handler = logging.StreamHandler(sys.stdout)
        if json:
            handler.setFormatter(_JsonFormatter())
        else:
            handler.setFormatter(
                logging.Formatter("%(asctime)s %(name)s %(levelname)s %(message)s")
            )

        # Root logger stays at WARNING so third-party libraries (httpx, openai,
        # httpcore, sqlalchemy, …) are quiet by default.
        root = logging.getLogger()
        root.setLevel(logging.WARNING)
        # Remove existing handlers so we don't double-emit in reload scenarios.
        root.handlers.clear()
        root.addHandler(handler)

        # Only Kyvvu loggers are set to the requested level.
        for name in ("kyvvu", "kyvvu_engine"):
            logging.getLogger(name).setLevel(numeric_level)

        _CONFIGURED = True
