# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Core policy evaluation engine.

:class:`PolicyEngine` is the single public entry point for the kyvvu-engine.

Conceptual model
----------------
1. **Load policies** — call :meth:`load_policies` once with the policies for
   the agent at hand. The caller (API layer or decorator integration) is responsible for
   fetching them; the engine stores them in memory.

2. **Evaluate intended steps** — call :meth:`evaluate` before executing each
   step. The engine reads the task's history from its internal
   :class:`~kyvvu_engine.path_tracker.PathTracker`, evaluates all applicable
   policies, and returns an :class:`~kyvvu_engine.schemas.EvalResult` with
   an ``allow`` / ``warn`` / ``block`` decision.

3. **Record completed steps** — call :meth:`record` after a step executes.
   The runner registers allowed intents before execution; recording settles
   the matching intent and appends the outcome to completed history.

4. **End tasks** — call :meth:`end_task` when a task finishes. This evicts
   the task's history from memory. Once a task's ``task.end`` or
   ``task.error`` is recorded the task is closing, and after
   :meth:`end_task` it is closed: either way a later :meth:`record` or
   :meth:`register_intent` for it raises
   :class:`~kyvvu_engine.errors.TaskClosedError`.

5. **Get history** — call :meth:`get_history` at any point to read the
   completed steps for a task. Policy rules also see open runner intents.

Design invariants
-----------------
- **Zero I/O** in every method. No SQLAlchemy, no HTTP calls, no file reads.
- **No FastAPI, no SQLAlchemy, no httpx** imports anywhere in this module or
  the modules it imports.
- The engine is a pure in-memory decision machine: give it policies and steps,
  get decisions back.
"""

from __future__ import annotations

import logging
import threading
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from kyvvu_engine._decision import blocked_step, eval_record, policy_label
from kyvvu_engine._ijson import to_ijson
from kyvvu_engine.aggregation import aggregate_max
from kyvvu_engine.errors import AgentBindingError, PolicyLoadError, TaskClosedError, TaskStateError
from kyvvu_engine.path_tracker import PathTracker
from kyvvu_engine.policy_store import PolicyStore
from kyvvu_engine.rules import PolicyRule, RuleContext
from kyvvu_engine.rules._helpers import _get_nested, _get_prop, _resolve_field
from kyvvu_engine.schemas import (
    TASK_BOUNDARY_KINDS,
    Action,
    ActionKind,
    Behavior,
    EvalContext,
    EvalResult,
    PolicyDefinition,
    PolicyLoadReport,
    PolicyLoadState,
    PolicyResult,
)
from kyvvu_engine.views import RegistrationView, RuleView

logger = logging.getLogger("kyvvu_engine.engine")
_eval_logger = logging.getLogger("kyvvu_engine.engine.eval")
_load_logger = logging.getLogger("kyvvu_engine.engine.load")

#: How many closed task ids an engine (and a runner) remembers, to refuse a
#: write into them. Bounded: an older id may be forgotten.
CLOSED_TASK_LIMIT = 100_000

#: Kinds whose recording starts closing a task.
_CLOSING_KINDS = frozenset({ActionKind.task_end, ActionKind.task_error})


@dataclass(frozen=True, slots=True, kw_only=True)
class UnresolvedPath:
    """A policy path absent from every inspected step.

    Keyword-only, so a later release can add a field additively.
    """

    policy_name: str
    param: str
    path: str


def _rule_paths(rule_type: str, params: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Read path-valued params using the rule registry's namespace markers."""
    schema = PolicyRule.get_all_rules()[rule_type]["params_schema"]
    paths: list[tuple[str, str, str]] = []
    for name, spec in schema.items():
        marker = spec.get("path")
        value = params.get(name)
        if marker in ("full", "property", "output"):
            if isinstance(value, str):
                paths.append((name, value, marker))
            elif isinstance(value, dict):
                if name == "trigger_condition":
                    field = value.get("field")
                    if isinstance(field, str):
                        paths.append((name, field, marker))
                else:
                    paths.extend((name, path, marker) for path in value if isinstance(path, str))
    for condition in [params.get("condition"), *(params.get("conditions") or [])]:
        if isinstance(condition, dict) and isinstance(condition.get("params"), dict):
            paths.extend(_rule_paths(condition["rule_type"], condition["params"]))
    return paths


def policy_load_problems(policies: list[dict[str, Any]]) -> list[str]:
    """Every reason a policy set must be refused at load, one message each.

    The single check behind :meth:`PolicyEngine.load_policies` and, through it,
    every entry point that feeds the engine. There is no "dropped policy": each
    of these refuses the whole set.

    Refused: the retired ``scope`` key, an unregistered ``rule_type``,
    ``params`` that do not match the rule's schema (including ``params`` that
    is not a mapping), a duplicate policy ``name`` within one source, a policy
    that fails :class:`~kyvvu_engine.schemas.PolicyDefinition` validation, and
    a regex that does not compile.

    Args:
        policies: Policy dicts in the :class:`PolicyDefinition` shape.

    Returns:
        Messages naming the policy, rule and key; empty when the set is
        acceptable.
    """
    problems: list[str] = []
    first_seen: dict[tuple[str, str, str], int] = {}
    for index, policy in enumerate(policies):
        name = str(policy.get("name", f"<unnamed #{index}>"))
        if "scope" in policy:
            problems.append(
                f"Policy {name!r}: `scope` was renamed to `enforcement_point`. "
                "Rename the key."
            )
        rule_type = policy.get("rule_type", "")
        if not isinstance(rule_type, str) or not PolicyRule.rule_exists(rule_type):
            problems.append(
                f"Policy {name!r}: unknown rule_type {rule_type!r}. "
                "It is not in the engine's rule registry. "
                f"{PolicyRule.unknown_rule_hint(rule_type)}"
            )
        for message in PolicyRule.check_params(
            rule_type, policy.get("params"), policy.get("enforcement_point"),
        ):
            problems.append(f"Policy {name!r}, {message}")
        if "name" in policy:
            if policy.get("manifest_id") is not None:
                source = ("manifest_id", str(policy["manifest_id"]))
            elif policy.get("manifest_name") is not None:
                source = ("manifest_name", str(policy["manifest_name"]))
            else:
                source = ("standalone", "")
            earlier = first_seen.setdefault((*source, name), index)
            if earlier != index:
                problems.append(
                    f"Policy {name!r}: duplicate policy name (also policy #{earlier} "
                    f"in this source; this is #{index}). Names must be unique within a source."
                )
    problems.extend(PolicyStore.load_problems(policies))
    return problems


class PolicyEngine:
    """Stateful, pure-Python policy evaluation engine.

    One engine instance is bound to one agent on its first evaluation or write. The
    engine is safe to use from multiple threads (the internal
    :class:`~kyvvu_engine.path_tracker.PathTracker` uses a lock; the
    :class:`~kyvvu_engine.policy_store.PolicyStore` is replaced atomically on
    :meth:`load_policies`).

    Typical call sequence per agent step::

        engine = PolicyEngine()
        engine.load_policies(policies_from_api)

        # Pre-execution preflight
        result = engine.evaluate(intended_behavior, context)
        if result.action == Action.block:
            raise PolicyBlockedError(result)

        # Execute the step …
        output = run_tool(...)

        # Post-execution recording
        completed = intended_behavior.model_copy(update={"output": output})
        engine.record(completed)

    At task end::

        engine.end_task(task_id)

    Operational notes
    -----------------
    - **Rule exceptions are violations.** If a rule function raises, its policy
      is violated at its configured severity, with the error in the violation
      details. Evaluation continues with the remaining policies.
    - **Regex patterns** in ``field_matches_regex`` policy params use linear-time
      RE2 matching. Unsupported syntax,
      including lookaround and backreferences, is refused at policy load.
    - **One engine per agent.** The engine is not designed to be shared across
      agents. ``KyvvuRunner`` creates a fresh engine and is configured with a
      single ``agent_key``.
    """

    def __init__(
        self,
        aggregator: Callable[[list[PolicyResult]], EvalResult] | None = None,
    ) -> None:
        """Create an empty engine using the supplied or maximum-severity aggregator."""
        self._store = PolicyStore()
        self._tracker = PathTracker()
        self._aggregator = aggregator or aggregate_max
        self._agent_id: str | None = None
        self._agent_lock = threading.Lock()
        # Load bookkeeping. ``_load_lock`` guards these two plus the
        # store's size against a concurrent load, so a reader cannot observe a
        # half-applied load and report ``state=unavailable`` while thousands of
        # policies enforce. The lock is taken only on load and on report;
        # evaluation does not touch it.
        self._load_lock = threading.Lock()
        self._policies_offered: int = 0
        self._loaded_once: bool = False
        # Task lifecycle: ids whose task.start was recorded, ids closing (a
        # task.end/task.error recorded), and ids closed by end_task (bounded).
        self._lifecycle_lock = threading.Lock()
        self._started: set[str] = set()
        self._closing: set[str] = set()
        self._closed: OrderedDict[str, None] = OrderedDict()

    @property
    def agent_id(self) -> str | None:
        """The agent bound by the first evaluation or write, if any."""
        with self._agent_lock:
            return self._agent_id

    def check_agent(self, agent_id: str) -> None:
        """Refuse another agent without binding an empty engine."""
        with self._agent_lock:
            self._check_agent_locked(agent_id)

    def _bind_agent(self, agent_id: str) -> None:
        """Bind the first agent atomically before reading or changing history."""
        with self._agent_lock:
            self._check_agent_locked(agent_id, bind=True)

    def _check_agent_locked(self, agent_id: str, *, bind: bool = False) -> None:
        if self._agent_id is None and bind:
            self._agent_id = agent_id
        elif self._agent_id is not None and self._agent_id != agent_id:
            raise AgentBindingError(
                f"One runner or engine governs one agent: bound to {self._agent_id!r}, "
                f"received {agent_id!r}; run one runner (or one kyvvu-serve) per agent."
            )

    @staticmethod
    def check_context_agent(behavior: Behavior, context: EvalContext) -> None:
        """Refuse a behavior evaluated under another agent's context."""
        if behavior.agent_id != context.agent_id:
            raise AgentBindingError(
                f"Behavior agent_id {behavior.agent_id!r} differs from "
                f"context agent_id {context.agent_id!r}; one runner governs one agent; "
                "run one runner (or one kyvvu-serve) per agent."
            )

    # ------------------------------------------------------------------
    # Policy management
    # ------------------------------------------------------------------

    def load_policies(self, policies: list[dict[str, Any]]) -> None:
        """Replace the engine's policy set with *policies*.

        Transport (fetching from the API, reading from a file) is the caller's
        responsibility. Calling this a second time replaces the first set
        entirely.

        **Every failure raises; nothing is dropped.** An unregistered
        ``rule_type``, a failed schema validation, a duplicate policy ``name``
        within the set, ``params`` that do not match the rule's
        ``params_schema`` (a required key missing, a key the rule does not know,
        a value of the wrong type, ``params`` that is not a mapping), a regex
        that does not compile, and the retired ``scope`` key all refuse the
        load. The whole set is checked before anything changes, so a refused
        load leaves the previous set exactly as it was.

        Args:
            policies: List of dicts matching the
                :class:`~kyvvu_engine.schemas.PolicyDefinition` shape.

        Raises:
            PolicyLoadError: Naming every offending policy, its rule and the
                reason.
        """
        refusals = policy_load_problems(policies)
        if refusals:
            raise PolicyLoadError(
                f"{len(refusals)} policy problem(s); nothing was loaded:\n  - "
                + "\n  - ".join(refusals),
                errors=refusals,
            )
        for p in policies:
            _load_logger.debug(
                "  policy id=%s name=%r rule_type=%s severity=%s enforcement_point=%s",
                p.get("id"),
                p.get("name", "<unnamed>"),
                p.get("rule_type", ""),
                p.get("severity", "medium"),
                p.get("enforcement_point", ""),
            )
        # One critical section: a reader must never see the store swapped but
        # the bookkeeping still describing the previous load.
        with self._load_lock:
            self._store.load(policies)
            self._policies_offered = len(policies)
            self._loaded_once = True
        logger.debug(
            "load_policies(): enforcing %d/%d policies", len(policies), len(policies)
        )

    # ------------------------------------------------------------------
    # Evaluation (preflight)
    # ------------------------------------------------------------------

    def _run_policies(
        self,
        policies: list[PolicyDefinition],
        data: RuleView | RegistrationView,
        ctx: RuleContext,
    ) -> list[PolicyResult]:
        """Run every applicable policy's rule function against *data*.

        Shared by :meth:`evaluate` and :meth:`evaluate_registration` so both
        enforcement points log rule errors and count them as violations at the
        policy's severity while continuing with the remaining policies.

        Args:
            policies: Applicable policies for this enforcement point.
            data: The view passed to each rule function.
            ctx: The shared :class:`RuleContext` for this evaluation. Its
                ``enforcement_point`` (``"step_execution"`` |
                ``"agent_registration"``) is used as the log label, so the
                label can never disagree with what the rules themselves see.

        Returns:
            One :class:`~kyvvu_engine.schemas.PolicyResult` per policy.

        """
        policy_results: list[PolicyResult] = []
        for policy in policies:
            # All policies in _store have already been validated at
            # load_policies() time — rule_type is guaranteed to be in the
            # registry.
            rule_fn = PolicyRule.get_rule_function(policy.rule_type)
            # Inject _policy_id so rule functions can look up pre-compiled
            # regex patterns via context.compiled_params() (C.2).
            params = (
                {**policy.params, "_policy_id": policy.id}
                if policy.id is not None
                else policy.params
            )
            ctx.last_violation_details = None
            try:
                passed = rule_fn(data, params, ctx)
            except Exception as exc:
                logger.error(
                    "Rule %r (%s) raised during %s — treating as violation",
                    policy.name,
                    policy.rule_type,
                    ctx.enforcement_point,
                    exc_info=True,
                )
                passed = False
                # I-JSON forbids lone surrogates; an exception message is the
                # one value here not derived from already-validated data.
                ctx.last_violation_details = {"error": str(exc).encode("utf-8", "replace").decode("utf-8")}
            _eval_logger.debug(
                "  policy %r (%s): rule=%s → %s",
                policy.name,
                ctx.enforcement_point,
                policy.rule_type,
                "pass" if passed else "FAIL",
            )
            details = ctx.last_violation_details if not passed else None
            if details is not None:
                details = self._ijson_details(policy.name, details)
            policy_results.append(
                PolicyResult(
                    policy_id=policy.id,
                    name=policy.name,
                    rule_type=policy.rule_type,
                    rule_params=policy.params,
                    severity=policy.severity,
                    violated=not passed,
                    violation_details=details,
                    manifest_id=policy.manifest_id,
                    manifest_name=policy.manifest_name,
                )
            )
        return policy_results

    @staticmethod
    def _ijson_details(policy_name: str, details: Any) -> dict[str, Any]:
        """Return a rule's ``violation_details`` as I-JSON, or an error record.

        Details reach ``meta["kyvvu.eval"]`` and incidents. A rule that puts a
        tuple, a set or a ``NaN`` there still counts as violated; its details
        are replaced by a record saying why they could not be kept.
        """
        try:
            checked = to_ijson(details, "violation_details")
        except ValueError as exc:
            logger.error(
                "Policy %r returned violation_details that are not I-JSON: %s",
                policy_name, exc,
            )
            message = str(exc).encode("utf-8", "replace").decode("utf-8")
            return {"error": f"violation_details are not I-JSON: {message}"}
        if not isinstance(checked, dict):
            return {"error": "violation_details must be an object", "value": checked}
        return checked

    def evaluate(
        self,
        intended: Behavior,
        context: EvalContext,
    ) -> EvalResult:
        """Evaluate all applicable policies against an intended step.

        Reads completed steps and runner-registered open intents from the
        internal tracker. Evaluates every policy whose enforcement point is
        ``step_execution`` and whose agent/classification filters match
        *context*. Returns an aggregated result.

        The intended step is **not** added to history here. The runner
        registers allowed intents; :meth:`record` settles their outcomes.

        Args:
            intended: The step the agent is about to execute.
            context: Agent identity and execution metadata.

        Returns:
            :class:`~kyvvu_engine.schemas.EvalResult` with aggregate risk
            score, recommended action, and per-policy outcomes.
        """
        self.check_context_agent(intended, context)
        self._bind_agent(intended.agent_id)
        logger.debug(
            "evaluate(): agent_id=%s task_id=%s kind=%s verb=%s",
            context.agent_id,
            intended.task_id,
            intended.kind.value,
            intended.verb.value if intended.verb else None,
        )

        data = RuleView.from_behavior(intended)

        history = self._tracker.get_rule_history(intended.task_id)

        # Every behavior is evaluated against "step_execution" policies.
        policies = self._store.get_applicable(
            "step_execution",
            context.agent_id,
            context.risk_classification,
        )

        # The evaluation time is the behavior's own timestamp, recorded by
        # the client when the intent was formed. The engine reads no
        # clock, so a replay of the recorded behavior reaches the same verdict.
        ctx = RuleContext(
            context=context,
            enforcement_point="step_execution",
            task_history=history,
            policy_store=self._store,
            now=intended.timestamp,
        )

        policy_results = self._run_policies(policies, data, ctx)

        result = self._aggregator(policy_results)
        logger.debug(
            "evaluate(): agent_id=%s kind=%s → action=%s risk_score=%.2f (%d policies)",
            context.agent_id,
            intended.kind.value,
            result.action.value,
            result.risk_score,
            len(policy_results),
        )
        return result

    def evaluate_and_record(
        self,
        intended: Behavior,
        context: EvalContext,
        output: Any = None,
    ) -> EvalResult:
        """Evaluate, then record the step, including a blocked one.

        Convenience wrapper that combines :meth:`evaluate` and :meth:`record`.
        The recorded step carries the decision record in
        ``meta["kyvvu.eval"]``.

        - Not blocked: the step is recorded with *output* attached.
        - Blocked ``step.*`` behavior: the step **is** recorded, in the shape
          :func:`~kyvvu_engine.blocked_step` builds (``output.status =
          "blocked"``), and *output* is ignored (decision D1). The caller
          must not record it again.
        - Blocked task boundary (``task.*``): nothing is recorded. How a
          blocked boundary is represented is not part of the 1.0 contract.

        Args:
            intended: The step the agent is about to execute.
            context: Agent identity and execution metadata.
            output: Optional output to attach to the recorded step.

        Returns:
            :class:`~kyvvu_engine.schemas.EvalResult` from ``evaluate()``,
            with ``recorded_seq`` set to the recorded step's ``seq`` when one
            was recorded.

        Raises:
            TaskClosedError: If the task is closing or closed.
            ValueError: As :meth:`record`.
        """
        result = self.evaluate(intended, context)
        if result.action == Action.block:
            if intended.kind in TASK_BOUNDARY_KINDS:
                return result
            step = blocked_step(intended, result)
        else:
            step = intended.model_copy(update={"output": output})
        meta = {**(step.meta or {}), "kyvvu.eval": eval_record(result)}
        recorded = self.record(step.model_copy(update={"meta": meta}))
        return result.model_copy(update={"recorded_seq": recorded.seq})

    def policy_count(self) -> int:
        """Return the number of currently loaded policies."""
        return len(self._store)

    def unresolved_paths(self, behaviors: list[Behavior]) -> list[UnresolvedPath]:
        """Find step policy paths absent from every supplied behavior."""
        views = [RuleView.from_behavior(behavior) for behavior in behaviors]
        outputs = [b.output if isinstance(b.output, dict) else {} for b in behaviors]
        missing: list[UnresolvedPath] = []
        for policy in self._store._policies:
            if policy.enforcement_point != "step_execution":
                continue
            seen: set[tuple[str, str, str]] = set()
            for param, path, marker in _rule_paths(policy.rule_type, policy.params):
                key = (param, path, marker)
                if key in seen:
                    continue
                seen.add(key)
                if any(
                    (_resolve_field(view, path) if marker == "full"
                     else _get_nested(output, path.split(".")) if marker == "output"
                     else _get_prop(view.properties, path)) is not None
                    for view, output in zip(views, outputs, strict=True)
                ):
                    continue
                missing.append(UnresolvedPath(policy_name=policy.name, param=param, path=path))
        return missing

    def applicable_policy_count(self, agent_id: str) -> int:
        """Return how many loaded policies apply to *agent_id*.

        The companion to :meth:`policy_count` for a caller that has to tell
        "loaded" from "applies to this agent": a set fetched for one agent
        reports its full count whichever ``agent_id`` is evaluated, and every
        agent-specific policy in it is skipped for any other. See
        :meth:`~kyvvu_engine.policy_store.PolicyStore.count_applicable`.

        Args:
            agent_id: Agent string identifier.

        Returns:
            The number of loaded policies that are workspace-wide or name
            *agent_id*.
        """
        with self._load_lock:
            return self._store.count_applicable(agent_id)

    def counts_by_enforcement_point(self) -> dict[str, int]:
        """Return the loaded policy count per enforcement point.

        The companion to :meth:`policy_count` for callers that have to tell
        "gates every step" from "was checked once at registration". Both sets
        report the same total and only one of them governs a running agent.

        Returns:
            Mapping of ``enforcement_point`` to policy count; points with no
            policies are absent.
        """
        with self._load_lock:
            return self._store.counts_by_enforcement_point()

    def registration_policy_digest(self) -> str:
        """Return a digest of the loaded ``agent_registration`` policies.

        Two loads with the same digest would evaluate a registration the same
        way, so a caller holding a registration that was already evaluated
        needs to evaluate it again only when this changes. See
        :meth:`~kyvvu_engine.policy_store.PolicyStore.digest` for what it
        covers.

        Returns:
            A hex SHA-256 digest.
        """
        with self._load_lock:
            return self._store.digest("agent_registration")

    def load_report(self) -> PolicyLoadReport:
        """Describe the outcome of the last :meth:`load_policies` call.

        The engine reports only what it was *given*: it cannot know whether a
        fetch failed or whether a set came from a stale disk cache, so it never
        returns :attr:`~kyvvu_engine.schemas.PolicyLoadState.stale_cache`. The
        transport layer (:class:`~kyvvu_engine.io.runner.KyvvuRunner`) overlays
        that on top of this report.

        State is derived as:

        - never loaded → ``unavailable``
        - at least one policy enforced → ``enforcing``
        - nothing offered → ``none_configured``

        The numbers come from **one snapshot under one lock**, so a report
        never mixes a new policy set with the previous load's accounting.

        Returns:
            A :class:`~kyvvu_engine.schemas.PolicyLoadReport` with the offered
            and enforced counts.
        """
        # One snapshot under one lock. Reading these four independently is how
        # a report ends up claiming ``offered=0, enforcing=4000``.
        with self._load_lock:
            enforcing = len(self._store)
            offered = self._policies_offered
            loaded_once = self._loaded_once

        if not loaded_once:
            state = PolicyLoadState.unavailable
        elif enforcing > 0:
            state = PolicyLoadState.enforcing
        else:
            state = PolicyLoadState.none_configured
        return PolicyLoadReport(
            state=state,
            offered=offered,
            enforcing=enforcing,
        )

    def get_manifests(self) -> list[dict[str, Any]]:
        """Return the distinct manifest provenance records for loaded policies.

        Delegates to :meth:`PolicyStore.get_manifests`. Each record carries
        ``manifest_id`` and ``manifest_name``; the caller (runner) merges the
        fuller origin fields from :attr:`EvalContext.manifests` when present.
        """
        return self._store.get_manifests()

    def explain(self, intended: Behavior, context: EvalContext) -> str:
        """Return a human-readable explanation of the evaluation result.

        Runs :meth:`evaluate` internally and formats the per-policy results
        into a readable summary. Compound-rule failures include nested
        sub-condition results when ``violation_details`` contains ``sub_results``.

        Args:
            intended: The step to explain.
            context: Agent identity and execution metadata.

        Returns:
            Multi-line explanation string.
        """
        result = self.evaluate(intended, context)
        history = self._tracker.get_history(intended.task_id)
        seq_n = len(history)
        verb_str = intended.verb.value if intended.verb else "—"

        lines: list[str] = [
            f'Evaluated {len(result.policies)} policies for '
            f'{intended.kind.value}/{verb_str} "{intended.step_name}" '
            f'(task={intended.task_id} seq={seq_n}):'
        ]

        for pr in result.policies:
            label = policy_label(pr.name, pr.manifest_name)
            if not pr.violated:
                lines.append(f"  \u2713 {label}  ({pr.severity})  passed")
            else:
                details = pr.violation_details or {}
                sub_results = details.get("sub_results")
                if sub_results:
                    lines.append(f"  \u2717 {label}  ({pr.severity})  FAILED:")
                    self._render_sub_results(lines, sub_results, indent=6)
                else:
                    detail_str = details.get("reason", "")
                    suffix = f": {detail_str}" if detail_str else ""
                    lines.append(
                        f"  \u2717 {label}  ({pr.severity})  FAILED{suffix}"
                    )

        lines.append(
            f"\u2192 action={result.action.value} (risk_score={result.risk_score:.2f})"
        )
        return "\n".join(lines)

    @staticmethod
    def _render_sub_results(
        lines: list[str],
        sub_results: list[dict[str, Any]],
        indent: int,
    ) -> None:
        """Recursively render nested sub-condition results."""
        pad = " " * indent
        for sub in sub_results:
            mark = "\u2713" if sub.get("passed") else "\u2717"
            label = sub.get("label", sub.get("rule_type", "?"))
            nested = sub.get("sub_results")
            if nested:
                lines.append(f"{pad}{mark} {label}")
                PolicyEngine._render_sub_results(lines, nested, indent + 4)
            else:
                reason = sub.get("reason", "")
                suffix = f" \u2014 {reason}" if reason else ""
                lines.append(f"{pad}{mark} {label}{suffix}")

    # ------------------------------------------------------------------
    # History management
    # ------------------------------------------------------------------

    def register_intent(self, intended: Behavior) -> None:
        """Expose an allowed runner preflight to later policy evaluations.

        :meth:`evaluate` and :meth:`explain` never register intents themselves.
        The runner calls this after an allowed or warned step evaluation.

        Raises:
            ValueError: If the intent's ``action_id`` is already open or
                settled in its task; ``action_id`` is unique per
                (``agent_id``, ``task_id``).
            TaskClosedError: If the task is closing or closed.
        """
        self._bind_agent(intended.agent_id)
        with self._lifecycle_lock:
            self._check_not_closed_locked(intended.task_id)
            self._tracker.register_intent(intended)

    def action_id_in_use(self, task_id: str, action_id: str) -> bool:
        """Whether *action_id* is already open or recorded in *task_id*.

        ``action_id`` is unique per (``agent_id``, ``task_id``); the one legal
        reuse is recording the completion of an open intent.
        """
        return self._tracker.action_id_in_use(task_id, action_id)

    def get_open_intents(self, task_id: str) -> list[Behavior]:
        """Return the task's still-unsettled runner preflights."""
        return self._tracker.get_open_intents(task_id)

    def record(self, step: Behavior) -> Behavior:
        """Record a completed step in the task's history.

        Call this after a step executes (and, optionally, after its output has
        been captured). The engine settles a matching intent by ``action_id``
        or appends the step directly for replay, and assigns ``seq``. ``seq``
        orders a task's recorded steps: strictly increasing per
        (``agent_id``, ``task_id``), assigned by the recording client.
        Consumers must not assume it is contiguous, starts at a particular
        value, or reflects wall-clock order; a value supplied by the caller
        may be ignored.

        The payload fields are re-checked as I-JSON here, because a step built
        with ``model_copy(update=...)`` skipped validation.

        Args:
            step: The completed Behavior. Set ``output`` before calling this
                to make output data available to history-aware rules.

        Returns:
            The recorded Behavior with ``seq`` assigned.

        Lifecycle: recording ``task.start`` opens the task, and a second
        ``task.start`` for it is refused. Recording ``task.end`` or
        ``task.error`` makes it *closing*: any later record or intent for it
        raises :class:`~kyvvu_engine.errors.TaskClosedError`, and only
        :meth:`end_task` may follow. (Unlike ``KyvvuRunner``, the pure engine
        does not require a ``task.start`` before other steps.)

        Raises:
            ValueError: If a payload value is not I-JSON, the timestamp is
                naive, or the step's ``action_id`` was already recorded in the
                task (``action_id`` is unique per (``agent_id``, ``task_id``);
                completing an open intent is the one legal reuse).
            TaskClosedError: If the task is closing or closed.
            TaskStateError: If *step* is a second ``task.start``.
        """
        checked = step.with_checked_payloads()
        self._bind_agent(checked.agent_id)
        with self._lifecycle_lock:
            self._check_not_closed_locked(checked.task_id)
            if checked.kind is ActionKind.task_start and checked.task_id in self._started:
                raise TaskStateError(
                    f"task {checked.task_id!r} has already started; a task is started once"
                )
            recorded = self._tracker.record(checked)
            if checked.kind is ActionKind.task_start:
                self._started.add(checked.task_id)
            elif checked.kind in _CLOSING_KINDS:
                self._closing.add(checked.task_id)
        logger.debug(
            "record(): task_id=%s seq=%d kind=%s",
            recorded.task_id,
            recorded.seq,
            recorded.kind.value,
        )
        return recorded

    def end_task(self, task_id: str, *, agent_id: str | None = None) -> None:
        """Evict all history for *task_id* from memory and close it.

        Call when a task finishes (on ``task.end`` or ``task.error``). Safe to
        call for unknown task IDs and more than once. Afterwards the engine
        refuses any :meth:`record` or :meth:`register_intent` for *task_id*
        with :class:`~kyvvu_engine.errors.TaskClosedError`; it remembers its
        most recent 100,000 closed ids, so an older one may be forgotten.

        Args:
            task_id: The completed task's identifier.
            agent_id: Optional caller identity, checked without binding an empty engine.
        """
        with self._agent_lock:
            if agent_id is not None:
                self._check_agent_locked(agent_id)
            with self._lifecycle_lock:
                self._tracker.end_task(task_id)
                self._started.discard(task_id)
                self._closing.discard(task_id)
                self._closed[task_id] = None
                self._closed.move_to_end(task_id)
                if len(self._closed) > CLOSED_TASK_LIMIT:
                    self._closed.popitem(last=False)
        logger.debug("end_task(): task_id=%s evicted", task_id)

    def is_task_closed(self, task_id: str) -> bool:
        """Whether *task_id* is closing (``task.end``/``task.error`` recorded) or closed."""
        with self._lifecycle_lock:
            return task_id in self._closing or task_id in self._closed

    def _check_not_closed_locked(self, task_id: str) -> None:
        """Refuse a write into a closing or closed task. Caller holds the lifecycle lock."""
        if task_id in self._closed:
            self._closed.move_to_end(task_id)
            raise TaskClosedError(
                f"Task {task_id} has already ended; a task_id is never reused, start a new task"
            )
        if task_id in self._closing:
            raise TaskClosedError(
                f"Task {task_id} is closing: its task.end or task.error is recorded, "
                "so only end_task() may follow"
            )

    # ------------------------------------------------------------------
    # Agent-registration evaluation
    # ------------------------------------------------------------------

    def evaluate_registration(
        self,
        agent_data: dict[str, Any],
        context: EvalContext,
    ) -> EvalResult:
        """Evaluate agent_registration policies against agent metadata.

        Called immediately after a successful ``register_agent()`` API call.
        Evaluates every policy whose enforcement point is
        ``"agent_registration"`` and whose agent/classification filters match
        *context*.

        Args:
            agent_data: Agent profile dict (fields from the registration
                response: ``purpose``, ``name``, ``risk_classification``, …).
            context: Agent identity and classification metadata.

        Returns:
            :class:`~kyvvu_engine.schemas.EvalResult` with aggregate risk
            score, recommended action, and per-policy outcomes.
        """
        logger.debug(
            "evaluate_registration(): agent_id=%s",
            context.agent_id,
        )

        policies = self._store.get_applicable(
            "agent_registration",
            context.agent_id,
            context.risk_classification,
        )

        # A registration has no behavior and so no recorded time: the context
        # carries none (``now`` is ``None``), and no registration rule reads
        # one. The engine does not fall back to the wall clock.
        ctx = RuleContext(
            context=context,
            enforcement_point="agent_registration",
            task_history=[],
            policy_store=self._store,
        )

        policy_results = self._run_policies(
            policies, RegistrationView.from_agent_data(agent_data), ctx
        )

        result = self._aggregator(policy_results)
        logger.debug(
            "evaluate_registration() done: agent_id=%s action=%s risk_score=%.2f",
            context.agent_id,
            result.action.value,
            result.risk_score,
        )
        return result

    def get_history(self, task_id: str) -> list[Behavior]:
        """Return the completed steps for *task_id*, oldest first.

        Returns an empty list if the task has no recorded steps or has already
        been evicted via :meth:`end_task`.

        Args:
            task_id: The task whose history to retrieve.

        Returns:
            Ordered list of completed :class:`~kyvvu_engine.schemas.Behavior`
            objects (immutable snapshot).
        """
        return self._tracker.get_history(task_id)

    # ------------------------------------------------------------------
    # Rule validation (utility)
    # ------------------------------------------------------------------

    @classmethod
    def validate_rule_params(
        cls, rule_type: str, params: dict[str, Any], enforcement_point: str | None = None
    ) -> tuple[bool, str | None]:
        """Validate that *rule_type* is registered and *params* match its schema.

        The one validator behind every load path: :meth:`load_policies`,
        manifest parsing, the API's manifest validator and the decorator integration's
        ``policy_file`` all reach it (directly, or through
        :meth:`PolicyRule.check_params`, which this wraps). Regex patterns must
        also compile, matching the check made when policies are loaded.

        Args:
            rule_type: Rule name to look up.
            params: The policy's ``params``.
            enforcement_point: View used to validate full field paths, when known.

        Returns:
            ``(True, None)`` when valid; ``(False, error_message)`` otherwise,
            the message listing every problem found.
        """
        if not PolicyRule.rule_exists(rule_type):
            return False, f"Unknown rule type: {rule_type!r}"
        problems = PolicyRule.check_params(rule_type, params, enforcement_point)
        problems.extend(PolicyStore.regex_problems(rule_type, params))
        if problems:
            return False, " ".join(problems)
        return True, None
