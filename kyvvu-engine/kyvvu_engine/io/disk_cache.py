# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Atomic on-disk policy cache shared by PlatformClient and KyvvuRunner.

Policies are written to a JSON file after each successful API fetch.
On cold start, if the API is unreachable, the engine loads from this cache.

Thread safety: writes use atomic temp-file + rename so concurrent readers
never see a partial file.
"""
from __future__ import annotations

import json
import logging
import os
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from kyvvu_engine._identifiers import check_agent_id

logger = logging.getLogger(__name__)


def usable_agent_id(value: object) -> str | None:
    """Accept only platform agent ids in the public identifier grammar."""
    if not isinstance(value, str) or not value:
        return None
    try:
        return check_agent_id(value)
    except ValueError:
        return None


def served_agent_id_of(policies: list[dict[str, Any]]) -> str | None:
    """Infer the served agent from an older platform's agent-specific policies."""
    named = {
        agent_id
        for policy in policies
        for agent_id in (usable_agent_id(policy.get("agent_id")),)
        if agent_id is not None
    }
    return next(iter(named)) if len(named) == 1 else None


@dataclass(frozen=True)
class PolicyCacheEnvelope:
    """One cached policy set and the outcome of its most recent fetch."""

    policies: list[dict[str, Any]]
    written_at: float | None = None
    fetch_outcome: str | None = None
    fetch_attempted_at: str | None = None
    etag: str = ""
    api_url: str = ""
    agent_id: str | None = None
    agent_key: str = ""
    log_payloads: str | None = None


def write_policy_cache(path: str, cache: PolicyCacheEnvelope) -> bool:
    """Atomically replace the whole envelope; report whether it reached disk."""
    cache_dir = os.path.dirname(path) or "."
    payload = {
        "written_at": cache.written_at,
        "fetched_at": (
            datetime.fromtimestamp(cache.written_at, timezone.utc).isoformat()
            if cache.written_at is not None else None
        ),
        "fetch_attempted_at": cache.fetch_attempted_at,
        "fetch_outcome": cache.fetch_outcome,
        "policy_count": len(cache.policies),
        "policies": cache.policies,
        "etag": cache.etag,
        "api_url": cache.api_url,
        "agent_id": cache.agent_id,
        "agent_key": cache.agent_key,
        "log_payloads": cache.log_payloads,
    }
    try:
        os.makedirs(cache_dir, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(dir=cache_dir, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                os.fchmod(f.fileno(), 0o600)
                json.dump(payload, f, default=str)
            os.replace(tmp_path, path)
            logger.debug("Disk cache written: %d policies → %s", len(cache.policies), path)
            return True
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
    except Exception as exc:
        logger.warning("Failed to write disk cache to %s: %s", path, exc)
        return False


def write_disk_cache(path: str, policies: list[dict[str, Any]]) -> None:
    """Atomically write policies to the disk cache.

    Writes to a temporary file in the same directory, then renames.
    This ensures readers never see a partially-written file.

    Args:
        path: Target file path for the cache.
        policies: List of policy dicts to persist.
    """
    write_policy_cache(path, PolicyCacheEnvelope(
        policies, written_at=time.time(), fetch_outcome="success",
    ))


def read_policy_cache(path: str) -> PolicyCacheEnvelope | None:
    """Read and validate an envelope once at the filesystem boundary."""
    try:
        with open(path, encoding="utf-8") as f:
            data: object = json.load(f)
    except FileNotFoundError:
        logger.debug("No disk cache at %s", path)
        return None
    except (OSError, ValueError) as exc:
        logger.warning("Failed to read disk cache from %s: %s", path, exc)
        return None
    if not isinstance(data, dict):
        logger.warning("Disk cache at %s has invalid format", path)
        return None
    policies = data.get("policies")
    written_at = data.get("written_at")
    outcome = data.get("fetch_outcome")
    attempted_at = data.get("fetch_attempted_at")
    etag = data.get("etag", "")
    api_url = data.get("api_url", "")
    agent_id = data.get("agent_id")
    agent_key = data.get("agent_key", "")
    if not (
        isinstance(policies, list)
        and all(isinstance(policy, dict) for policy in policies)
        and (written_at is None or isinstance(written_at, (int, float)) and not isinstance(written_at, bool))
        and (outcome is None or outcome in ("success", "failed", "unknown", "client_upgrade_required"))
        and (attempted_at is None or isinstance(attempted_at, str))
        and isinstance(etag, str)
        and isinstance(api_url, str)
        and (agent_id is None or usable_agent_id(agent_id) is not None)
        and isinstance(agent_key, str)
    ):
        logger.warning("Disk cache at %s has invalid format", path)
        return None
    if written_at is not None:
        try:
            datetime.fromtimestamp(written_at, timezone.utc)
        except (OverflowError, OSError, ValueError):
            logger.warning("Disk cache at %s has invalid timestamp", path)
            return None
    logger.debug("Disk cache read: %d policies from %s", len(policies), path)
    return PolicyCacheEnvelope(
        policies, float(written_at) if written_at is not None else None,
        outcome, attempted_at, etag, api_url, agent_id, agent_key,
        data.get("log_payloads") if data.get("log_payloads") in ("full", "metadata_only") else None,
    )


def read_disk_cache(path: str) -> tuple[list[dict[str, Any]] | None, float | None]:
    """Read policies from the disk cache.

    Args:
        path: File path to read from.

    Returns:
        Tuple of (policies, written_at_timestamp). Returns ``(None, None)``
        if the file is missing, unreadable, or contains invalid JSON.
    """
    cache = read_policy_cache(path)
    return (cache.policies, cache.written_at) if cache is not None else (None, None)
