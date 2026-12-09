# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Bounded, single-worker queue for outbound reports.

Incident POSTs and trace flushes used to run on the agent's own thread, each a
blocking HTTP call with a ``http_timeout_seconds`` timeout. A slow or
unreachable platform therefore added up to that timeout to exactly the step
that mattered (a block) and to ``end_task()``.

:class:`ReportDispatcher` moves that work onto ONE daemon worker thread fed by
ONE bounded FIFO queue:

- **Order.** One worker and a FIFO queue mean a task's entries are delivered in
  the order they were enqueued, so the server-side hash chain (v1) the
  platform computes sees them in order.
- **Bounded, and loud when full.** A full queue drops the new report and
  counts it. The count is readable through :meth:`ReportDispatcher.status` and
  is logged at WARNING. Silent loss is the failure this design refuses.
- **Explicit wait.** :meth:`ReportDispatcher.flush` blocks until everything
  enqueued so far has been attempted, or a deadline passes. Callers that must
  not lose a trace (short-lived scripts, process exit) use it.

A hard kill (``SIGKILL``, power loss) can lose queued reports: they live in
memory only.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

logger = logging.getLogger(__name__)

# Minimum spacing between overflow WARNING lines. Each line carries the
# cumulative drop count, so a sustained outage produces a steady trickle
# rather than one line per dropped report.
_DROP_WARNING_INTERVAL_SECONDS = 5.0

_STOP = object()


@dataclass(frozen=True, kw_only=True)
class ReportStatus:
    """A snapshot of the outbound report queue.

    Keyword-only, so a later release can add a counter without breaking a
    caller; read the fields by name.

    Attributes:
        queued: Reports waiting, plus the one being sent, right now.
        dropped: Reports refused because the queue was full, since start.
        failed: Reports whose delivery raised, or whose sink returned
            ``False`` (an exporter that caught and logged its own error and
            reported the batch as not delivered).
        delivered: Reports handed to their sink without an exception and
            without a ``False`` return.
        capacity: The queue bound.
    """

    queued: int
    dropped: int
    failed: int
    delivered: int
    capacity: int


class ReportDispatcher:
    """One bounded FIFO queue and one lazily started daemon worker."""

    def __init__(self, maxsize: int, name: str = "kyvvu-report-worker") -> None:
        """Create the dispatcher. No thread starts until the first submit.

        Args:
            maxsize: Queue bound. Values below 1 are raised to 1.
            name: Worker thread name.
        """
        self._capacity = max(1, int(maxsize))
        self._name = name
        self._queue: queue.Queue[object] = queue.Queue(maxsize=self._capacity)
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._idle = threading.Condition(self._lock)
        self._pending = 0
        self._dropped = 0
        self._failed = 0
        self._delivered = 0
        self._last_drop_warning = 0.0
        self._stopped = False

    def submit(self, job: Callable[[], object]) -> bool:
        """Enqueue *job* without ever waiting.

        Args:
            job: A no-argument callable run on the worker thread.

        Returns:
            ``True`` when queued, ``False`` when dropped (queue full, or the
            dispatcher has been stopped).
        """
        return self.submit_factory(lambda: job)

    def submit_factory(self, prepare: Callable[[], Callable[[], object]]) -> bool:
        """Reserve queue capacity before preparing an owned report snapshot."""
        with self._lock:
            if self._stopped:
                return False
            self._ensure_thread_locked()
            try:
                if self._queue.full():
                    raise queue.Full
                self._queue.put_nowait(prepare())
            except queue.Full:
                self._dropped += 1
                dropped = self._dropped
                now = time.monotonic()
                warn = (
                    dropped == 1
                    or now - self._last_drop_warning >= _DROP_WARNING_INTERVAL_SECONDS
                )
                if warn:
                    self._last_drop_warning = now
            else:
                self._pending += 1
                return True
        if warn:
            logger.warning(
                "report queue full (capacity=%d): dropped a report, %d dropped in total",
                self._capacity,
                dropped,
            )
        return False

    def flush(self, timeout: float | None = None) -> bool:
        """Wait until every report enqueued so far has been attempted.

        Args:
            timeout: Seconds to wait. ``None`` waits without a deadline.

        Returns:
            ``True`` when the queue drained, ``False`` on timeout.
        """
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        with self._idle:
            while self._pending > 0:
                if deadline is None:
                    self._idle.wait()
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._idle.wait(remaining)
            return True

    def stop(self, timeout: float = 2.0) -> None:
        """Drain for up to *timeout* seconds, then stop the worker.

        Reports still queued after the deadline are abandoned and counted as
        dropped. Safe to call repeatedly and before any thread started.

        Args:
            timeout: Seconds allowed for draining and for the join.
        """
        self.flush(timeout)
        with self._lock:
            self._stopped = True
            thread = self._thread
            self._thread = None
            abandoned = 0
            while True:
                try:
                    item = self._queue.get_nowait()
                except queue.Empty:
                    break
                if item is not _STOP:
                    abandoned += 1
            self._pending = max(0, self._pending - abandoned)
            self._dropped += abandoned
            self._idle.notify_all()
        if abandoned:
            logger.warning(
                "report dispatcher stopped with %d unsent report(s); %d dropped in total",
                abandoned,
                self._dropped,
            )
        if thread is not None:
            try:
                self._queue.put_nowait(_STOP)
            except queue.Full:  # pragma: no cover - just emptied under the lock
                pass
            thread.join(timeout=timeout)

    def status(self) -> ReportStatus:
        """Return a consistent snapshot of the counters."""
        with self._lock:
            return ReportStatus(
                queued=self._pending,
                dropped=self._dropped,
                failed=self._failed,
                delivered=self._delivered,
                capacity=self._capacity,
            )

    def _ensure_thread_locked(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name=self._name, daemon=True)
        self._thread.start()
        logger.debug("Background report worker started (capacity=%d)", self._capacity)

    def _run(self) -> None:
        while True:
            item = self._queue.get()
            if item is _STOP:
                return
            ok = True
            try:
                # A job returns its sink's verdict: ``False`` means the sink
                # caught its own error and did not take the report.
                ok = item() is not False  # type: ignore[operator]
            except Exception as exc:
                ok = False
                logger.warning("report worker: job failed: %s", exc)
            with self._idle:
                self._pending = max(0, self._pending - 1)
                if ok:
                    self._delivered += 1
                else:
                    self._failed += 1
                self._idle.notify_all()
