# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The idle-exit decision is a pure function of the server's activity.

A per-session ``kyvvu serve`` must not leak when the Claude session it was
started for dies without SessionEnd (crash, killed terminal, ephemeral
desktop conversation): after a stretch with no requests, it asks uvicorn to
stop. That decision -- is the server idle enough to exit? -- is decided by a
small pure function taking only the current time, the time of the last
request, the idle threshold and the count of requests still in flight, so it
is unit-tested here without sleeping, sockets or a running server.

The function does not exist yet; these tests import it the way the app's
lifespan monitor will, and assert the three rules the monitor relies on:

- a request still in flight keeps the server alive, however stale the last
  completed request is -- a long tool call must never be killed mid-flight;
- otherwise, once ``now - last_request`` reaches the threshold, the server
  is idle and should exit;
- a threshold of 0 (the default) means "off": the server never exits for
  idleness, however long ago the last request was.
"""

from __future__ import annotations

import pytest

# The predicate the idle monitor delegates to. It lives next to the app the
# monitor serves; it takes no clock of its own so the tests drive it with
# plain numbers and never sleep.
from kyvvu_engine.serve.app import should_exit_for_idle


class TestAPastThresholdMeansExit:
    def test_idle_for_exactly_the_threshold_exits(self) -> None:
        assert should_exit_for_idle(now=100.0, last_request=99.0, idle_seconds=1.0, in_flight=0)

    def test_idle_past_the_threshold_exits(self) -> None:
        assert should_exit_for_idle(now=3600.0, last_request=0.0, idle_seconds=1.0, in_flight=0)

    def test_inside_the_threshold_does_not_exit(self) -> None:
        assert not should_exit_for_idle(now=100.0, last_request=99.5, idle_seconds=1.0, in_flight=0)

    def test_a_request_just_served_means_no_exit(self) -> None:
        assert not should_exit_for_idle(now=100.0, last_request=100.0, idle_seconds=1.0, in_flight=0)


class TestARequestInFlightKeepsTheServerAlive:
    """Requests in flight keep the server alive, however stale the last one."""

    def test_one_request_in_flight_past_the_threshold_does_not_exit(self) -> None:
        assert not should_exit_for_idle(now=3600.0, last_request=0.0, idle_seconds=1.0, in_flight=1)

    def test_many_requests_in_flight_past_the_threshold_do_not_exit(self) -> None:
        assert not should_exit_for_idle(now=3600.0, last_request=0.0, idle_seconds=1.0, in_flight=42)


class TestThresholdZeroIsOff:
    """``--idle-exit 0`` is the default and disables the monitor entirely."""

    @pytest.mark.parametrize("elapsed", [0.0, 1.0, 60.0, 86_400.0, 10_000_000.0])
    def test_zero_never_exits(self, elapsed: float) -> None:
        assert not should_exit_for_idle(
            now=elapsed, last_request=0.0, idle_seconds=0.0, in_flight=0
        )
