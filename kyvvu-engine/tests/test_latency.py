"""Latency tests for PolicyEngine.evaluate().

Measures p50 / p95 / p99 of the pure in-process evaluation path under
realistic conditions:
- 100 enabled policies cycling through 21 representative rule types
- 50-step task history pre-seeded in the engine
- 200 evaluate() calls (sampled per run)

Target: p99 < 1 ms (in-process, no I/O).

These tests ALWAYS report timing; they only FAIL on hard regressions
(p99 >= 10 ms — an order-of-magnitude over the target, leaving room for
slow CI runners without producing false failures on fast dev machines).
"""
from __future__ import annotations

import statistics
import time
from datetime import datetime, timezone

import pytest

from kyvvu_engine import PolicyEngine
from kyvvu_engine.schemas import (
    Action,
    ActionKind,
    Behavior,
    EvalContext,
    Verb,
)

pytestmark = pytest.mark.latency

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _b(step_type: ActionKind, verb: Verb | None, step_name: str, task_id: str) -> Behavior:
    """Build a Behavior with all property groups populated for latency testing.

    Populates every standard property group so that property-aware rules
    receive realistic input without raising on missing keys.

    Args:
        kind: The atomic step type.
        verb: HTTP verb, or ``None`` for step types that carry no verb.
        step_name: Human-readable step label.
        task_id: Task identifier to group steps.

    Returns:
        A fully populated :class:`~kyvvu_engine.schemas.Behavior`.
    """
    return Behavior(
        agent_id="agent-latency",
        task_id=task_id,
        timestamp=datetime.now(timezone.utc),
        kind=step_type,
        verb=verb,
        step_name=step_name,
        output={"decision": "pass"} if step_type == ActionKind.step_gate else None,
        properties={
            "target": {"host": "api.example.com", "resource_type": "order"},
            "model": "gpt-4o",
            "auth": {"credential_name": "openai_key", "provider": "aws_secrets"},
            **({"kind": "human"} if step_type == ActionKind.step_gate else {}),
            "message": {"channel": "email", "recipient": "user@example.com"},
        },
        input={"prompt": "Hello", "customer_id": "cust-123"},
    )


def _percentile(values: list[float], q: float) -> float:
    """Return the linear-interpolated *q* percentile of *values*.

    This replaces the ``sorted(v)[int(q * len(v))]`` idiom, which does not
    compute a percentile at all when the sample is small: with 50 samples and
    q=0.99 the index is 49, i.e. the maximum. A "p99" that is really "slowest
    single call" fails on one scheduler hiccup, which is why these tests flaked
    on shared CI runners rather than on any real regression.

    Args:
        values: Measured durations. Not modified.
        q: Percentile in [0, 1].

    Returns:
        The interpolated percentile.

    Raises:
        ValueError: If *values* is empty.
    """
    if not values:
        raise ValueError("no samples")
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = q * (len(ordered) - 1)
    low = int(pos)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (pos - low)


def _build_policies(n: int) -> list[dict]:
    """Generate *n* enabled policies cycling through 21 representative rules."""
    rule_catalogue = [
        ("field_not_empty",             {"field": "step_name"}),
        ("field_in_list",               {"field": "kind", "values": ["step.model", "step.resource", "step.gate"]}),
        ("field_matches_regex",         {"field": "step_name", "pattern": r".*"}),
        ("step_directly_preceded_by",   {"required_kind": "step.gate", "target_kinds": ["step.resource"], "target_verb": "POST"}),
        ("step_requires_predecessor",   {"required_kind": "task.start", "target_kinds": ["step.model"]}),
        ("step_preceded_by_without_intervening", {"required_kind": "task.start", "forbidden_intervening": [], "target_kinds": ["step.model"]}),
        ("step_requires_dedicated_predecessor",  {"required_kind": "step.gate", "target_kinds": ["step.resource"]}),
        ("step_requires_gate",          {"target_kinds": ["step.resource"], "gate_kind": "human", "gate_decision": "pass"}),
        ("tainted_path_block",          {"taint_kind": "step.exec", "target_kinds": ["step.resource"]}),
        ("sequence_forbidden",          {"forbidden_sequence": ["step.credential", "step.exec"]}),
        ("step_not_after",              {"target_kinds": ["step.model"], "forbidden_predecessor_kinds": ["step.exec"]}),
        ("conditional_successor_required", {
            "trigger_kinds": ["step.gate"],
            "trigger_condition": {"field": "properties.kind", "op": "equals", "value": "never"},
            "required_kind": "step.resource",
        }),
        ("history_contains",            {"kind": "task.start", "count_attempts": True}),
        ("current_is",                  {"kind": "step.model"}),
        ("execution_max_steps",         {"kind": "step.model", "max_steps": 999}),
        ("max_consecutive_same_type",   {"kind": "step.model", "max_consecutive": 999}),
        ("step_forbidden_for_classification", {"forbidden_kind": "step.exec", "agent_risk_classifications": ["high"]}),
        ("step_name_in_allowlist",      {"agent_field": "declared_tools", "target_kinds": ["step.resource"]}),
        ("working_hours_only",          {"start_hour": 0, "end_hour": 23}),
        ("domain_allowlist",            {"allowed_domains": ["api.example.com", "openai.com"], "target_kinds": ["step.resource"]}),
    ]
    policies = []
    for i in range(n):
        rule_type, params = rule_catalogue[i % len(rule_catalogue)]
        policies.append({
            "id": i + 1,
            "name": f"latency-policy-{i}",
            "enforcement_point": "step_execution",
            "rule_type": rule_type,
            "params": params,
            "severity": "medium",
            "enabled": True,
            "agent_id": None,
            "risk_classification": None,
        })
    return policies


def _build_history(engine: PolicyEngine, task_id: str, n_steps: int) -> None:
    """Pre-seed *n_steps* steps into the engine for a given task."""
    # Always start with task.start
    engine.record(_b(ActionKind.task_start, None, "task_start", task_id))

    types_verbs = [
        (ActionKind.step_model,      None),
        (ActionKind.step_resource,   Verb.GET),
        (ActionKind.step_gate,       None),
        (ActionKind.step_resource,   Verb.POST),
        (ActionKind.step_message,    Verb.POST),
        (ActionKind.step_credential, Verb.GET),
        (ActionKind.step_self,       Verb.GET),
    ]
    for i in range(n_steps - 1):
        st, vb = types_verbs[i % len(types_verbs)]
        engine.record(_b(st, vb, f"step_{i}", task_id))


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestEvaluateLatency:
    """Latency regression tests for PolicyEngine.evaluate()."""

    N_POLICIES = 100
    N_HISTORY = 50
    N_SAMPLES = 200
    P99_HARD_LIMIT_MS = 10.0   # FAIL threshold — 10× the p99 target
    TASK_ID = "latency-task"

    @pytest.fixture(autouse=True)
    def engine(self):
        """Set up engine with 100 policies and 50-step history."""
        self._engine = PolicyEngine()
        self._engine.load_policies(_build_policies(self.N_POLICIES))
        _build_history(self._engine, self.TASK_ID, self.N_HISTORY)

    def _context(self) -> EvalContext:
        return EvalContext(
            agent_id="agent-latency",
            task_id=self.TASK_ID,
            environment="production",
            risk_classification="limited",
            agent_allowed_tools=["fetch_customer", "create_order"],
        )

    def _intended(self) -> Behavior:
        return _b(ActionKind.step_model, None, "call_llm", self.TASK_ID)

    def test_evaluate_p99_under_limit(self) -> None:
        """p99 of evaluate() must be below the hard-limit threshold."""
        intended = self._intended()
        context = self._context()

        # Warm-up: two calls to let caches / JIT settle.
        for _ in range(2):
            self._engine.evaluate(intended, context)

        times_ms: list[float] = []
        for _ in range(self.N_SAMPLES):
            t0 = time.perf_counter()
            result = self._engine.evaluate(intended, context)
            t1 = time.perf_counter()
            times_ms.append((t1 - t0) * 1000)
            assert result.action in (Action.allow, Action.warn, Action.block)

        times_ms.sort()
        p50 = statistics.median(times_ms)
        p95 = _percentile(times_ms, 0.95)
        p99 = _percentile(times_ms, 0.99)

        print(
            f"\nLatency ({self.N_SAMPLES} samples, "
            f"{self.N_POLICIES} policies, {self.N_HISTORY}-step history):\n"
            f"  p50 = {p50:.3f} ms\n"
            f"  p95 = {p95:.3f} ms\n"
            f"  p99 = {p99:.3f} ms  (target < 1 ms, hard limit < {self.P99_HARD_LIMIT_MS} ms)"
        )

        assert p99 < self.P99_HARD_LIMIT_MS, (
            f"p99 {p99:.3f} ms exceeds hard limit {self.P99_HARD_LIMIT_MS} ms. "
            "Check for O(n) loops in evaluate() or rule_functions.py."
        )

    def test_evaluate_p50_reasonable(self) -> None:
        """p50 under 2 ms — a sanity check that no catastrophic regression occurred."""
        intended = self._intended()
        context = self._context()

        times_ms: list[float] = []
        for _ in range(self.N_SAMPLES):
            t0 = time.perf_counter()
            self._engine.evaluate(intended, context)
            times_ms.append((time.perf_counter() - t0) * 1000)

        p50 = statistics.median(times_ms)
        assert p50 < 2.0, f"p50 {p50:.3f} ms is surprisingly high."

    def test_load_policies_fast(self) -> None:
        """load_policies() with 100 policies should complete in < 5 ms.

        The best of five loads, each into a fresh engine. A single sample on a
        shared CI runner can be ten times slower than the same code on a quiet
        machine (one run measured 57 ms against 2 to 3 ms locally), and that
        noise said nothing about the code. A real slowdown raises every sample,
        so the minimum still catches it.
        """
        policies = _build_policies(self.N_POLICIES)

        samples_ms: list[float] = []
        for _ in range(5):
            engine = PolicyEngine()
            t0 = time.perf_counter()
            engine.load_policies(policies)
            samples_ms.append((time.perf_counter() - t0) * 1000)
        elapsed_ms = min(samples_ms)

        print(f"\nload_policies({self.N_POLICIES}): best of 5 {elapsed_ms:.3f} ms")
        assert elapsed_ms < 5.0, f"load_policies took {elapsed_ms:.3f} ms."

    def test_record_fast(self) -> None:
        """record() with 50-step history should be < 1 ms per call."""
        engine = PolicyEngine()
        engine.load_policies(_build_policies(10))
        task_id = "record-bench"
        engine.record(_b(ActionKind.task_start, None, "task_start", task_id))

        times_ms: list[float] = []
        for i in range(self.N_SAMPLES):
            step = _b(ActionKind.step_model, None, f"llm_{i}", task_id)
            t0 = time.perf_counter()
            engine.record(step)
            times_ms.append((time.perf_counter() - t0) * 1000)

        p99 = _percentile(times_ms, 0.99)
        print(f"\nrecord() p99: {p99:.3f} ms")
        assert p99 < 1.0, f"record() p99 {p99:.3f} ms exceeds 1 ms."

    def test_evaluate_zero_policies(self) -> None:
        """evaluate() with zero policies should be near-zero overhead."""
        engine = PolicyEngine()
        engine.load_policies([])
        task_id = "zero-pol"
        intended = _b(ActionKind.step_model, None, "call_llm", task_id)
        ctx = EvalContext(
            agent_id="agent-latency", task_id=task_id,
            environment="production",
        )

        times_ms: list[float] = []
        for _ in range(self.N_SAMPLES):
            t0 = time.perf_counter()
            engine.evaluate(intended, ctx)
            times_ms.append((time.perf_counter() - t0) * 1000)

        p99 = _percentile(times_ms, 0.99)
        print(f"\nevaluate(0 policies) p99: {p99:.3f} ms")
        assert p99 < 1.0, f"Zero-policy p99 {p99:.3f} ms exceeds 1 ms."

    def test_evaluate_10_policies_empty_history(self) -> None:
        """evaluate() with 10 policies and no history."""
        engine = PolicyEngine()
        engine.load_policies(_build_policies(10))
        task_id = "ten-pol"
        intended = _b(ActionKind.step_model, None, "call_llm", task_id)
        ctx = EvalContext(
            agent_id="agent-latency", task_id=task_id,
            environment="production", risk_classification="limited",
            agent_allowed_tools=["fetch_customer"],
        )

        times_ms: list[float] = []
        for _ in range(self.N_SAMPLES):
            t0 = time.perf_counter()
            engine.evaluate(intended, ctx)
            times_ms.append((time.perf_counter() - t0) * 1000)

        p99 = _percentile(times_ms, 0.99)
        print(f"\nevaluate(10 policies, 0 history) p99: {p99:.3f} ms")
        assert p99 < 1.0, f"10-policy empty-history p99 {p99:.3f} ms exceeds 1 ms."
