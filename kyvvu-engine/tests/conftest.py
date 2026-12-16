"""Test configuration for kyvvu-engine.

Provides lightweight fixtures for testing the standalone engine.
No database, no FastAPI app, no ORM objects.
"""

from __future__ import annotations

import sys
import weakref
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from kyvvu_engine.engine import PolicyEngine
from kyvvu_engine.io.runner import KyvvuRunner

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tests_support.monorepo import skip_outside_monorepo
from tests_support.pytest_network import fail_on_external_network as _network_guard  # noqa: F401
from tests_support.pytest_network import loopback_network  # noqa: F401

from kyvvu_engine.schemas import (
    ActionKind,
    Behavior,
    EvalContext,
    PolicyDefinition,
)

# ---------------------------------------------------------------------------
# Runner isolation
# ---------------------------------------------------------------------------

# Weak, so tracking never keeps a runner alive: test_report_queue drops one on
# purpose to prove the atexit flush does not depend on it.
_live_runners: weakref.WeakSet[KyvvuRunner] = weakref.WeakSet()
_runner_init = KyvvuRunner.__init__


def _tracking_init(self: KyvvuRunner, *args: Any, **kwargs: Any) -> None:
    _runner_init(self, *args, **kwargs)
    # Only after __init__ returns: a runner refused at construction has no
    # threads, and no attributes for stop() to read.
    _live_runners.add(self)


KyvvuRunner.__init__ = _tracking_init  # type: ignore[method-assign]


@pytest.fixture(autouse=True)
def _stop_runners_after_each_test(fail_on_external_network: None) -> Iterator[None]:
    """Stop every :class:`KyvvuRunner` a test built once that test ends.

    A runner owns daemon threads -- the report worker, policy refresh and the
    task sweeper. A test that does not call ``stop()`` leaves them running into
    the tests after it, where a queued export lands on whatever ``urlopen``
    patch the later test installed. Run in file order that happened to be
    harmless; under pytest-xdist, or any other order, it was not: a stub
    platform received another test's batches and its sequence assertions saw
    two chains interleaved.
    """
    yield
    for runner in list(_live_runners):
        runner.stop()
    _live_runners.clear()


# ---------------------------------------------------------------------------
# Engine fixture
# ---------------------------------------------------------------------------


@pytest.fixture
def engine() -> PolicyEngine:
    """Return a fresh :class:`~kyvvu_engine.engine.PolicyEngine` instance."""
    return PolicyEngine()


# ---------------------------------------------------------------------------
# Schema convenience fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_policy() -> PolicyDefinition:
    """Return a minimal :class:`~kyvvu_engine.schemas.PolicyDefinition`."""
    return PolicyDefinition(
        id=1,
        name="Test Policy",
        enforcement_point="step_execution",
        rule_type="field_not_empty",
        params={"field": "kind"},
        severity="high",
    )


@pytest.fixture
def sample_context() -> EvalContext:
    """Return a minimal :class:`~kyvvu_engine.schemas.EvalContext`."""
    return EvalContext(
        agent_id="agent_test123",
        task_id="exec_456",
        environment="development",
    )


@pytest.fixture
def sample_behavior() -> Behavior:
    """Return a minimal :class:`~kyvvu_engine.schemas.Behavior` (step.model)."""
    return Behavior(
        agent_id="agent_test123",
        task_id="task_001",
        timestamp=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        kind=ActionKind.step_model,
        verb=None,
        step_name="llm_call",
    )


@pytest.fixture
def load_policy(engine: PolicyEngine):
    """Return a helper that accumulates and loads policies into *engine*.

    Multiple calls accumulate policies (each call replaces the store with the
    full accumulated list). Useful for tests that build up policies incrementally::

        load_policy(policy_a)
        load_policy(policy_b)
        # engine now has both
    """
    loaded: list = []

    def _load(policy: PolicyDefinition) -> None:
        loaded.append(policy.model_dump())
        engine.load_policies(list(loaded))

    return _load


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    skip_outside_monorepo(items)
