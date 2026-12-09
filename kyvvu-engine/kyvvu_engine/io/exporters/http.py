# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""HTTP exporter — POSTs the Kyvvu batch format to the API."""

from __future__ import annotations

import logging
import threading
import urllib.error
from collections import OrderedDict
from typing import Any

from kyvvu_engine.chain import ChainHead, chain_steps
from kyvvu_engine.compat import batch_refusal_message, parse_refusal, warn_upgrade_required
from kyvvu_engine.io.platform import PlatformClient

logger = logging.getLogger(__name__)

#: Most steps one POST carries. The API refuses a larger batch (422), so a
#: longer task is sent as several batches, in order.
MAX_BATCH_STEPS = 1000

#: Most task chain heads one exporter remembers. The runner exports each task
#: once (split into batches here), so a head is only needed again by a caller
#: that exports one task in several calls; the oldest is forgotten first.
MAX_CHAIN_HEADS = 10_000


def warn_if_refused_as_too_old(exc: urllib.error.HTTPError) -> bool:
    """Log the upgrade warning when *exc* is the platform refusing this client.

    A ``400 unsupported_wire_version`` or a ``426 client_upgrade_required`` on
    a report is not a transient failure, and a generic "HTTP error 400" told
    nobody what to do. The report is not spooled: a too-old client's
    next attempt would be refused the same way. The warning is rate-limited by
    :func:`~kyvvu_engine.compat.warn_upgrade_required`.

    Args:
        exc: The HTTP error the platform answered with.

    Returns:
        ``True`` when it was such a refusal and has been reported.
    """
    try:
        body = exc.read()
    except Exception:  # noqa: BLE001 - an unreadable body is just no body
        body = b""
    info = parse_refusal(exc.code, body)
    if info is None:
        return False
    warn_upgrade_required(batch_refusal_message(info), signature=f"report|{info.code}")
    return True


class HttpExporter:
    """POST steps in Kyvvu batch format to an HTTP endpoint."""

    def __init__(
        self,
        url: str,
        client: PlatformClient | None,
        *, generic: bool = False,
    ) -> None:
        """Configure the HTTP batch sink.

        Args:
            url: Full URL of the batch-ingest endpoint.
            client: Platform connection used to send batches.
            generic: Send to ``url`` as a generic JSON endpoint.
        """
        self._url = url
        self._client = client
        self._generic = generic
        self._auth_warning_emitted = False
        self._heads: OrderedDict[tuple[str, str], ChainHead] = OrderedDict()
        self._heads_lock = threading.Lock()

    def chain_head(self, agent_id: str, task_id: str) -> ChainHead | None:
        """Return the chain head after the last batch the API accepted.

        ``None`` when no batch of this task has been accepted by this
        exporter (or its head was forgotten, see :data:`MAX_CHAIN_HEADS`).
        A caller that outlives the exporter (kyvvu-claude, a process per hook)
        persists this and passes it back as ``chain_from``.
        """
        with self._heads_lock:
            return self._heads.get((agent_id, task_id))

    def _remember_head(self, agent_id: str, task_id: str, head: ChainHead) -> None:
        with self._heads_lock:
            self._heads[(agent_id, task_id)] = head
            self._heads.move_to_end((agent_id, task_id))
            while len(self._heads) > MAX_CHAIN_HEADS:
                self._heads.popitem(last=False)

    def export_task(
        self,
        agent_id: str,
        task_id: str,
        steps: list[dict[str, Any]],
        *,
        idempotency_key: str | None = None,
        chain_from: ChainHead | None = None,
        chained: bool = True,
    ) -> bool:
        """POST the task's steps in Kyvvu batch format.

        More than :data:`MAX_BATCH_STEPS` steps are sent as several batches of
        at most that many, in order, stopping at the first that fails. The
        runner's single report worker calls this, so batches of one task are
        never interleaved.

        Each step is sent with ``seq`` and ``hash`` (the v1 hash chain),
        computed here over the steps exactly as sent by
        :func:`~kyvvu_engine.chain.chain_steps`: ``seq`` continues the task's
        chain head contiguously, whatever the steps carried. The chain starts
        at *chain_from*, else at the head this exporter remembers for the task,
        else at the task's first step. With no head and a first step whose
        ``seq`` is above 1 (a continuation exported elsewhere before), the
        export is sent unchained, as if ``chained=False``. The head advances only when the API
        acknowledges a batch, so a batch that failed is chained identically
        when it is sent again. The API's ``hash_tail`` must equal the head; a
        difference is logged as a warning.

        Sends ``User-Agent: kyvvu-engine/<version>``,
        ``X-Kyvvu-Wire-Version: 1`` (wire format 1: the unsigned batch) and
        the client headers of :func:`~kyvvu_engine.compat.client_headers`.
        A version refusal from the platform logs the upgrade warning.

        Network and HTTP errors are logged and swallowed (a flush failure must
        not crash the host agent); an auth failure (401/403) additionally
        prints a one-time stderr hint.

        Args:
            agent_id: Agent identifier.
            task_id: Task identifier.
            steps: List of step dicts to send.
            idempotency_key: Optional key for retrying this batch. When the
                steps are split, batch *n* (from 1) uses ``"<key>-<n>"``.
            chain_from: The task's chain head when this export began, for a
                caller that keeps it outside this exporter.
            chained: ``False`` sends the steps as given, without ``hash``:
                the API then numbers and hashes them itself, as before.
                For a caller that has lost its chain head mid-task.

        Returns:
            ``True`` when the API accepted every batch, ``False`` otherwise. The
            HTTP and network errors below are caught rather than raised -- a
            telemetry sink must not take its caller down -- which used to make
            a dropped batch indistinguishable from an accepted one.
        """
        if not steps:
            return self._post(agent_id, task_id, steps, idempotency_key)
        head = chain_from if chain_from is not None else self.chain_head(agent_id, task_id)
        first_seq = steps[0].get("seq")
        if chained and head is None and isinstance(first_seq, int) and first_seq > 1:
            # A continuation of a task whose earlier steps were exported
            # elsewhere (another process, a restored task): without the head
            # the previous hash is unknown, so the platform chains this export
            # as it did before client-side hashing. A later export continues from a head this
            # exporter has seen accepted.
            logger.info(
                "HttpExporter: task %s starts at seq %d with no chain head here; "
                "sending it without hashes for the platform to chain",
                task_id, first_seq,
            )
            chained = False
        split = len(steps) > MAX_BATCH_STEPS
        for number, start in enumerate(range(0, len(steps), MAX_BATCH_STEPS), 1):
            key = f"{idempotency_key}-{number}" if idempotency_key is not None and split else idempotency_key
            batch = steps[start:start + MAX_BATCH_STEPS]
            next_head: ChainHead | None = None
            if chained:
                try:
                    batch, next_head = chain_steps(agent_id, task_id, batch, head)
                except ValueError as exc:
                    logger.warning("HttpExporter: task %s has a step that is not I-JSON: %s", task_id, exc)
                    return False
            if not self._post(agent_id, task_id, batch, key, expected_tail=next_head):
                return False
            if next_head is not None:
                head = next_head
                self._remember_head(agent_id, task_id, next_head)
        return True

    def _post(
        self,
        agent_id: str,
        task_id: str,
        steps: list[dict[str, Any]],
        idempotency_key: str | None,
        *,
        expected_tail: ChainHead | None = None,
    ) -> bool:
        """POST one batch of at most :data:`MAX_BATCH_STEPS` steps.

        *expected_tail* is the head the batch leaves the chain at; the API's
        ``hash_tail`` is compared with it.
        """
        client = self._client
        if client is None:
            logger.warning("HttpExporter: platform client not configured, skipping flush for task %s", task_id)
            return False
        try:
            resp_data = client.send_steps(
                agent_id, task_id, steps, idempotency_key=idempotency_key,
                endpoint=self._url, require_created=not self._generic,
            )
            hash_tail = resp_data.get("hash_tail")
            logger.info(
                "HttpExporter: batch accepted task=%s steps=%d hash_tail=%s…",
                task_id, resp_data.get("steps_logged", len(steps)), str(hash_tail or "")[:16],
            )
            if expected_tail is not None and hash_tail != expected_tail.hash:
                logger.warning(
                    "HttpExporter: the API's hash_tail for task %s (%s) is not this client's "
                    "chain head (%s, seq %d); the stored chain differs from what was sent",
                    task_id, str(hash_tail)[:16], str(expected_tail.hash)[:16], expected_tail.seq,
                )
            return True
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403) and not self._auth_warning_emitted:
                import sys

                print(
                    f"[kyvvu] Warning: log flush failed ({exc.code} {exc.reason}). Check your KV_API_KEY.",
                    file=sys.stderr,
                )
                self._auth_warning_emitted = True
            if warn_if_refused_as_too_old(exc):
                return False
            logger.warning("HttpExporter: HTTP error %d for task %s: %s", exc.code, task_id, exc.reason)
            return False
        except urllib.error.URLError as exc:
            logger.warning("HttpExporter: network error for task %s: %s", task_id, exc)
            return False
        except (TypeError, ValueError) as exc:
            logger.warning("HttpExporter: task %s has a step that is not I-JSON: %s", task_id, exc)
            return False
        except Exception as exc:
            logger.warning("HttpExporter: unexpected error for task %s: %s", task_id, exc)
            return False

    def shutdown(self) -> None:
        """No-op — each export opens and closes its own connection."""
        pass
