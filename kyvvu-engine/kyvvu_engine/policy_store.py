# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""In-memory policy store for kyvvu-engine.

Accepts policies as plain dicts/JSON (no DB required) and provides fast
lookup by enforcement point and agent_id.  Transport (fetching policies from the API or
reading from a file) is handled by ``sync/policy_sync.py``.
"""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

import re2
from pydantic import ValidationError

from kyvvu_engine.author_regex import compile_author_regex
from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.risk import classes_covered_by
from kyvvu_engine.schemas import PolicyDefinition

logger = logging.getLogger(__name__)


class PolicyStore:
    """In-memory store for :class:`~kyvvu_engine.schemas.PolicyDefinition` objects.

    Policies are loaded via :meth:`load` and retrieved via :meth:`get_applicable`.
    The store belongs to a single :class:`~kyvvu_engine.engine.PolicyEngine`
    instance.

    Performance
    -----------
    - **Enforcement-point index** (C.1): policies are indexed by
      ``(enforcement_point,)`` and ``(enforcement_point, risk_classification)``
      at load time so ``get_applicable()``
      avoids a linear scan of the full policy list.
    - **Compiled regex** (C.2): policies whose params contain regex patterns
      are pre-compiled at load time and accessible via :meth:`get_compiled`.
    """

    # Maps rule_type → param key containing a regex pattern to pre-compile.
    _REGEX_PARAM_KEYS: dict[str, str] = {
        "field_matches_regex": "pattern",
    }

    def __init__(self) -> None:
        self._policies: list[PolicyDefinition] = []
        # C.1 — enforcement-point indices
        self._by_enforcement_point: dict[str, list[PolicyDefinition]] = {}
        self._by_enforcement_point_and_classification: dict[
            tuple[str, str | None], list[PolicyDefinition]
        ] = {}
        # C.2 — pre-compiled regex patterns keyed by policy id
        self._compiled: dict[int, dict[str, Any]] = {}

    @classmethod
    def load_problems(cls, policies: list[dict[str, Any]]) -> list[str]:
        """Return every reason the store would refuse *policies*, one message each.

        A policy is refused when :class:`~kyvvu_engine.schemas.PolicyDefinition`
        validation rejects it, or when a regex it carries does not compile.

        Args:
            policies: Policy dicts or :class:`PolicyDefinition` objects.

        Returns:
            Messages naming the policy and the reason; empty when acceptable.
        """
        problems: list[str] = []
        for index, p in enumerate(policies):
            if not isinstance(p, dict):
                continue
            name = str(p.get("name", f"<unnamed #{index}>"))
            try:
                PolicyDefinition(**p)
            except ValidationError as exc:
                reason = "; ".join(
                    f"{'.'.join(str(x) for x in e['loc']) or '<model>'}: {e['msg']}"
                    for e in exc.errors()
                )
                problems.append(f"Policy {name!r}: {reason}")
                continue
            problems.extend(
                f"Policy {name!r}: {m}"
                for m in cls.regex_problems(str(p.get("rule_type", "")), p.get("params"))
            )
        return problems

    @classmethod
    def regex_problems(cls, rule_type: str, params: Any) -> list[str]:
        """Return a message for each unsupported regex in a rule's params."""
        if not isinstance(rule_type, str) or not isinstance(params, dict):
            return []
        if rule_type == "not":
            condition = params.get("condition")
            if isinstance(condition, dict):
                return cls.regex_problems(condition.get("rule_type", ""), condition.get("params"))
        if rule_type in ("all_of", "any_of"):
            conditions = params.get("conditions")
            if not isinstance(conditions, list):
                return []
            return [
                problem
                for condition in conditions
                if isinstance(condition, dict)
                for problem in cls.regex_problems(
                    condition.get("rule_type", ""), condition.get("params")
                )
            ]
        key = cls._REGEX_PARAM_KEYS.get(rule_type)
        if key is None:
            return []
        raw = params.get(key)
        patterns = raw if isinstance(raw, list) else [raw]
        problems: list[str] = []
        for pattern in patterns:
            if not isinstance(pattern, str):
                continue
            try:
                compile_author_regex(pattern)
            except re2.error as exc:
                problems.append(f"param {key!r} has an invalid regex {pattern!r}: {exc}")
        return problems

    def load(self, policies: list[dict[str, Any]]) -> None:
        """Replace the current policy set with the provided list.

        Builds enforcement-point indices and pre-compiles regex patterns.
        The set is held sorted by ``id`` (policies without one last), then by
        ``name``, so the same set evaluates in the same order however its
        source ordered it.

        **All or nothing.** A policy that fails validation, or carries a
        regex that does not compile, raises :class:`PolicyLoadError` naming it,
        and the store is left exactly as it was. There is no "dropped" state:
        a set that loads fewer policies than it names enforces less than it
        claims.

        Args:
            policies: List of policy dicts or :class:`PolicyDefinition` objects.
                Dicts are coerced via ``PolicyDefinition(**p)``.

        Raises:
            PolicyLoadError: When any policy cannot be loaded.
        """
        problems = self.load_problems(policies)
        if problems:
            raise PolicyLoadError(
                f"{len(problems)} policy problem(s); nothing was loaded:\n  - "
                + "\n  - ".join(problems),
                errors=problems,
            )
        # A stable order, independent of the order the source happened to
        # send: by id (policies without one last), then by name. Evaluation
        # results list policies in this order.
        self._policies = sorted(
            (PolicyDefinition(**p) if isinstance(p, dict) else p for p in policies),
            key=lambda d: (d.id is None, d.id if d.id is not None else 0, d.name),
        )
        self._build_indices()
        self._compile_patterns()
        logger.debug("PolicyStore loaded %d policies", len(self._policies))

    def __len__(self) -> int:
        """Return the number of policies currently loaded (enabled or not)."""
        return len(self._policies)

    def count_applicable(self, agent_id: str) -> int:
        """Return how many loaded policies apply to *agent_id*.

        A policy applies to an agent when it names none (``agent_id`` is
        ``None``: workspace-wide) or names that agent, which is the test
        :meth:`get_applicable` makes. Counted over the same population as
        :meth:`__len__`, enabled or not, so the two can be read together: for
        the agent a set was fetched for they are equal, and for any other
        agent the difference is the agent-specific policies that would never
        apply to it.

        Args:
            agent_id: Agent string identifier.

        Returns:
            The number of loaded policies that apply to *agent_id*.
        """
        return sum(1 for p in self._policies if p.agent_id is None or p.agent_id == agent_id)

    def counts_by_enforcement_point(self) -> dict[str, int]:
        """Return how many loaded policies sit at each enforcement point.

        A total policy count cannot distinguish a set that gates every step
        from one that was checked once when the agent registered and governs
        nothing it does afterwards. Both report the same number and only the
        first is enforcing anything at runtime, which is the distinction a
        governance product must not lose.

        Reads the index :meth:`_build_indices` already maintains, so it is a
        dict comprehension and not a scan.

        Returns:
            Mapping of ``enforcement_point`` to policy count. Enforcement
            points with no policies are absent rather than zero.
        """
        return {
            point: len(policies)
            for point, policies in self._by_enforcement_point.items()
        }

    def digest(self, enforcement_point: str) -> str:
        """Return a digest of the loaded policies at *enforcement_point*.

        Covers what decides an evaluation's outcome: each policy's ``id``,
        ``name``, ``rule_type``, ``params``, ``severity`` and ``enabled``,
        plus the ``agent_id`` and ``risk_classification`` that decide whether
        it applies. Disabled policies are included, so enabling or disabling
        one changes the digest. The store's order is already independent of
        the source's, so the same set always gives the same digest.

        Args:
            enforcement_point: ``"agent_registration"`` or
                ``"step_execution"``.

        Returns:
            A hex SHA-256 digest; the digest of an empty list when no policy
            sits at that enforcement point.
        """
        rows = [
            {
                "id": p.id,
                "name": p.name,
                "rule_type": p.rule_type,
                "params": p.params,
                "severity": p.severity,
                "enabled": p.enabled,
                "agent_id": p.agent_id,
                "risk_classification": p.risk_classification,
            }
            for p in self._policies
            if p.enforcement_point == enforcement_point
        ]
        encoded = json.dumps(rows, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(encoded.encode()).hexdigest()

    def get_manifests(self) -> list[dict[str, Any]]:
        """Return the distinct manifest provenance records in the loaded set.

        Derives one record per ``manifest_id`` from the loaded policies, in
        first-seen order. Policies without a ``manifest_id`` (hand-authored) are
        ignored. Each record carries ``manifest_id`` and ``manifest_name``; the
        fuller origin fields (repo/path/sha/assigned_at/assigned_by) are carried
        on :class:`~kyvvu_engine.schemas.EvalContext.manifests` by the caller and
        are not reconstructed here.

        Returns:
            List of ``{"manifest_id": int, "manifest_name": str | None}`` dicts,
            one per distinct manifest, in first-seen order.
        """
        seen: dict[int, dict[str, Any]] = {}
        for p in self._policies:
            if p.manifest_id is None or p.manifest_id in seen:
                continue
            seen[p.manifest_id] = {
                "manifest_id": p.manifest_id,
                "manifest_name": p.manifest_name,
            }
        return list(seen.values())

    def _build_indices(self) -> None:
        """Build enforcement-point and enforcement-point+classification indices."""
        by_ep: dict[str, list[PolicyDefinition]] = {}
        by_ep_cls: dict[tuple[str, str | None], list[PolicyDefinition]] = {}

        for p in self._policies:
            if not p.enabled:
                continue
            by_ep.setdefault(p.enforcement_point, []).append(p)
            # "This class or above": a policy is indexed under every
            # class it covers, so the lookup stays constant time. No class, or
            # one outside the known order, is the one ``None`` bucket: all
            # agents, which is how assignment already reads it.
            keys: tuple[str | None, ...] = classes_covered_by(p.risk_classification) or (None,)
            for key in keys:
                by_ep_cls.setdefault((p.enforcement_point, key), []).append(p)

        self._by_enforcement_point = by_ep
        self._by_enforcement_point_and_classification = by_ep_cls

    def _compile_patterns(self) -> None:
        """Pre-compile regex patterns for rules that use them."""
        compiled: dict[int, dict[str, Any]] = {}
        for p in self._policies:
            if p.id is None:
                continue
            param_key = self._REGEX_PARAM_KEYS.get(p.rule_type)
            if param_key is None:
                continue
            raw = p.params.get(param_key)
            if raw is None:
                continue
            try:
                if isinstance(raw, list):
                    compiled[p.id] = {
                        param_key: [
                            compile_author_regex(pat) for pat in raw if isinstance(pat, str)
                        ]
                    }
                elif isinstance(raw, str):
                    compiled[p.id] = {param_key: compile_author_regex(raw)}
            except re2.error as exc:  # pragma: no cover - load_problems refuses these first
                raise PolicyLoadError(
                    f"Policy {p.name!r}: param {param_key!r} has an invalid regex: {exc}"
                ) from exc
        self._compiled = compiled

    def get_compiled(self, policy_id: int | None) -> dict[str, Any] | None:
        """Return pre-compiled regex data for a policy, or ``None`` on miss."""
        if policy_id is None:
            return None
        return self._compiled.get(policy_id)

    def get_applicable(
        self,
        enforcement_point: str,
        agent_id: str | None = None,
        risk_classification: str | None = None,
    ) -> list[PolicyDefinition]:
        """Return all enabled policies that apply to the given enforcement point and agent.

        Uses pre-built indices for fast lookup instead of scanning all policies.

        Args:
            enforcement_point: Evaluation enforcement point to filter by.
            agent_id: Agent string identifier.
            risk_classification: Agent risk tier.

        Returns:
            List of matching :class:`PolicyDefinition` objects.
        """
        # Start from the narrower index when classification is set.
        if risk_classification is not None:
            # Policies covering this classification (its own class or below)
            # plus global (None) policies.
            candidates = list(
                self._by_enforcement_point_and_classification.get(
                    (enforcement_point, str(risk_classification).lower()), []
                )
            )
            candidates.extend(
                self._by_enforcement_point_and_classification.get(
                    (enforcement_point, None), []
                )
            )
        else:
            candidates = self._by_enforcement_point.get(enforcement_point, [])

        applicable = [
            p for p in candidates
            if (p.agent_id is None or p.agent_id == agent_id)
        ]
        logger.debug(
            "PolicyStore.get_applicable: enforcement_point=%s, agent_id=%s → %d policies",
            enforcement_point,
            agent_id,
            len(applicable),
        )
        return applicable
