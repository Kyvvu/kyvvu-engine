# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The manifest contract of the built-in policy rules, and how it may change.

A 1.x manifest author writes against three things per rule: its **name**, its
**enforcement points**, and its **params** -- each param's name, ``type``,
``required`` flag, ``enum`` values, ``minimum``, ``path`` grammar, and any
``default``, ``items`` or ``properties`` it declares. Those are projected from
the live registry by :func:`project` and frozen in ``rule_contract.v1.json``
next to this module.

``description`` (at any depth) and ``example_params`` are documentation and are
not part of the contract. The display ``name`` the registry derives from the
rule name is not either.

:func:`classify` compares two projections and labels every difference
**breaking** (needs a major version once the engine is 1.0) or **additive**
(allowed in a 1.x minor, but the snapshot must still be regenerated so the
change is reviewed). A key the classifier does not know is treated as
breaking, so an unclassified contract change can never pass as additive.

Regenerate the snapshot with ``uv run python scripts/update-rule-contract.py``
from the repository root. Nothing regenerates it automatically.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SNAPSHOT = Path(__file__).resolve().with_name("rule_contract.v1.json")
CONTRACT_VERSION = 1
REGENERATE = "uv run python scripts/update-rule-contract.py"

BREAKING = "breaking"
ADDITIVE = "additive"

# Keys of a param spec that are documentation, not contract.
_DOC_KEYS = frozenset({"description"})


@dataclass(frozen=True, order=True)
class Change:
    """One difference between two rule contracts."""

    severity: str
    rule: str
    message: str

    def __str__(self) -> str:
        return f"[{self.severity.upper()}] {self.rule}: {self.message}"


def _canonical_enum(values: list[Any]) -> list[Any]:
    return sorted(values, key=lambda value: json.dumps(value, sort_keys=True))


def _project_spec(spec: dict[str, Any]) -> dict[str, Any]:
    """Strip documentation keys from one param spec, recursively.

    Only spec mappings are walked: ``properties`` maps names to specs and
    ``items`` is a spec. A ``default`` or ``enum`` value is data and is kept
    verbatim, even if it happens to contain a ``description`` key.
    """
    projected: dict[str, Any] = {}
    for key, value in spec.items():
        if key in _DOC_KEYS:
            continue
        if key == "properties" and isinstance(value, dict):
            projected[key] = {name: _project_spec(child) for name, child in value.items()}
        elif key == "items" and isinstance(value, dict):
            projected[key] = _project_spec(value)
        elif key == "enum" and isinstance(value, list):
            projected[key] = _canonical_enum(value)
        else:
            projected[key] = value
    return projected


def project(registry: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Project ``PolicyRule.get_all_rules()`` onto its manifest contract."""
    return {
        "contract_version": CONTRACT_VERSION,
        "rules": {
            name: {
                "enforcement_points": sorted(meta["enforcement_points"]),
                "params": {
                    param: _project_spec(spec)
                    for param, spec in meta["params_schema"].items()
                },
            }
            for name, meta in registry.items()
        },
    }


def render(contract: dict[str, Any]) -> str:
    """Serialise a contract in its one canonical, diff-friendly form."""
    return json.dumps(contract, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def load_snapshot(path: Path = SNAPSHOT) -> dict[str, Any]:
    """Read the committed contract."""
    contract: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return contract


def _spec_changes(rule: str, where: str, old: dict[str, Any], new: dict[str, Any]) -> list[Change]:
    """Classify how one param spec changed."""
    changes: list[Change] = []

    def add(severity: str, message: str) -> None:
        changes.append(Change(severity, rule, f"param {where}: {message}"))

    for key in sorted(set(old) | set(new)):
        if old.get(key) == new.get(key):
            continue
        before, after = old.get(key), new.get(key)
        if key == "type":
            add(BREAKING, f"type changed from {before!r} to {after!r}")
        elif key == "required":
            if bool(after) and not bool(before):
                add(BREAKING, "optional param became required")
            elif bool(before) != bool(after):
                add(ADDITIVE, "required param became optional")
        elif key == "enum":
            if before is None:
                add(BREAKING, f"enum constraint added: {after!r}")
            elif after is None:
                add(ADDITIVE, "enum constraint removed (any value accepted)")
            else:
                removed = [v for v in before if v not in after]
                added = [v for v in after if v not in before]
                if removed:
                    add(BREAKING, f"enum value(s) removed: {removed!r}")
                if added:
                    add(ADDITIVE, f"enum value(s) added: {added!r}")
        elif key == "default":
            add(BREAKING, f"default changed from {before!r} to {after!r}")
        elif key == "minimum":
            if after is not None and (before is None or after > before):
                add(BREAKING, f"minimum raised from {before!r} to {after!r}")
            elif after is None:
                add(ADDITIVE, f"minimum {before!r} removed")
            else:
                add(ADDITIVE, f"minimum lowered from {before!r} to {after!r}")
        elif key == "maximum":
            if after is not None and (before is None or after < before):
                add(BREAKING, f"maximum lowered from {before!r} to {after!r}")
            elif after is None:
                add(ADDITIVE, f"maximum {before!r} removed")
            else:
                add(ADDITIVE, f"maximum raised from {before!r} to {after!r}")
        elif key == "path":
            add(BREAKING, f"path grammar changed from {before!r} to {after!r}")
        elif key == "items" and isinstance(before, dict) and isinstance(after, dict):
            changes.extend(_spec_changes(rule, f"{where}[]", before, after))
        elif key == "properties" and isinstance(before, dict) and isinstance(after, dict):
            changes.extend(_params_changes(rule, before, after, prefix=f"{where}."))
        elif key in ("items", "properties") and before is None and isinstance(after, dict):
            # Constraining what an array holds, or which keys an object may
            # carry, refuses values that loaded before.
            add(BREAKING, f"{key} constraint added: {after!r}")
        elif key in ("items", "properties") and isinstance(before, dict) and after is None:
            add(ADDITIVE, f"{key} constraint removed (any {'element' if key == 'items' else 'keys'} accepted)")
        else:
            add(
                BREAKING,
                f"spec key {key!r} changed from {before!r} to {after!r} "
                "(unclassified contract key, treated as breaking)",
            )
    return changes


def _params_changes(
    rule: str, old: dict[str, Any], new: dict[str, Any], prefix: str = "",
) -> list[Change]:
    """Classify the param-level differences of one rule (or nested object)."""
    changes: list[Change] = []
    for param in sorted(set(old) - set(new)):
        changes.append(Change(BREAKING, rule, f"param {prefix}{param} removed (or renamed)"))
    for param in sorted(set(new) - set(old)):
        if new[param].get("required", False):
            changes.append(Change(BREAKING, rule, f"new required param {prefix}{param}"))
        else:
            changes.append(Change(ADDITIVE, rule, f"new optional param {prefix}{param}"))
    for param in sorted(set(old) & set(new)):
        changes.extend(_spec_changes(rule, f"{prefix}{param}", old[param], new[param]))
    return changes


def classify(old: dict[str, Any], new: dict[str, Any]) -> list[Change]:
    """Return every difference from *old* to *new*, each labelled.

    Args:
        old: The committed contract (a :func:`project` result).
        new: The live contract.

    Returns:
        Changes sorted breaking first, then by rule and message. Empty exactly
        when the two contracts are equal.
    """
    changes: list[Change] = []
    if old.get("contract_version") != new.get("contract_version"):
        changes.append(Change(
            BREAKING, "<contract>",
            f"contract_version changed from {old.get('contract_version')!r} "
            f"to {new.get('contract_version')!r}",
        ))
    old_rules: dict[str, Any] = old.get("rules", {})
    new_rules: dict[str, Any] = new.get("rules", {})
    for rule in sorted(set(old_rules) - set(new_rules)):
        changes.append(Change(BREAKING, rule, "rule removed (or renamed)"))
    for rule in sorted(set(new_rules) - set(old_rules)):
        changes.append(Change(ADDITIVE, rule, "new rule"))
    for rule in sorted(set(old_rules) & set(new_rules)):
        before, after = old_rules[rule], new_rules[rule]
        old_points = set(before.get("enforcement_points", []))
        new_points = set(after.get("enforcement_points", []))
        for point in sorted(old_points - new_points):
            changes.append(Change(BREAKING, rule, f"enforcement point {point} removed"))
        for point in sorted(new_points - old_points):
            changes.append(Change(ADDITIVE, rule, f"enforcement point {point} added"))
        changes.extend(_params_changes(rule, before.get("params", {}), after.get("params", {})))
        for key in sorted((set(before) | set(after)) - {"enforcement_points", "params"}):
            if before.get(key) != after.get(key):
                changes.append(Change(
                    BREAKING, rule,
                    f"rule key {key!r} changed (unclassified contract key, treated as breaking)",
                ))
    if not changes and old != new:
        changes.append(Change(
            BREAKING, "<contract>", "contracts differ in a way the classifier does not recognise",
        ))
    return sorted(changes, key=lambda change: (change.severity != BREAKING, change.rule, change.message))


def report(changes: list[Change]) -> str:
    """Explain *changes* to the developer who caused them."""
    breaking = [c for c in changes if c.severity == BREAKING]
    lines = [
        f"The built-in rule contract differs from {SNAPSHOT.name} "
        f"({len(breaking)} breaking, {len(changes) - len(breaking)} additive):",
        "",
        *(f"  {change}" for change in changes),
        "",
    ]
    if breaking:
        lines += [
            "BREAKING changes alter what an existing manifest means or whether it",
            "loads. From kyvvu-engine 1.0 they need a major version (2.0); within",
            "1.x, revert them, or add a new rule or optional param instead.",
            "",
        ]
    lines += [
        "If the change is intended, regenerate the snapshot from the repository root",
        "and commit it with the change, so it is reviewed:",
        "",
        f"    {REGENERATE}",
        "",
        "and record it in kyvvu-engine/CHANGELOG.md (see",
        "https://docs.kyvvu.com/reference/stability#policy-rule-contract).",
    ]
    return "\n".join(lines)
