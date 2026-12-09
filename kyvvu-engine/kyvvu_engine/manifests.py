# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Manifest YAML → policy dicts. The canonical parser, usable without the API.

A *manifest* is the authoring format for a policy set: a YAML mapping with a
``name``, an optional ``description`` and ``version``, and a list of
``policies``. It is what the manifests in ``kyvvu-manifests-public`` are
written in, what a user commits to their own repository, and — via
:func:`parse_manifest` — what the engine can now load with no platform in the
loop.

Usage — a manifest from disk, enforced locally::

    from kyvvu_engine import PolicyEngine
    from kyvvu_engine.manifests import load_manifest_policies

    engine = PolicyEngine()
    engine.load_policies(load_manifest_policies("owasp-agentic-default.yaml"))

Why this lives in the engine and not in ``kyvvu-api`` or the decorator integration
----------------------------------------------------------------------
Manifest-YAML-to-policy conversion previously existed only in
``kyvvu-api/app/repos/manifest_validator.py``, so the manifests could not be
run without the platform. The fix had to be a *move down a layer*, not a second
parser: two independently drifting manifest parsers is a worse outcome than
either location on its own.

The engine is the only layer both consumers can reach. ``kyvvu-api`` depends on
``kyvvu-engine``; the decorator integration (``kyvvu``) depends on ``kyvvu-engine``; neither
depends on the other. A parser in the decorator integration would leave the API unable to import
it, which is how a second copy gets written. So this module is the single
implementation, and ``kyvvu-api``'s ``manifest_validator`` is a thin adapter
over it that keeps its own dataclasses and its own error strings.

This Apache-2.0 module loads policy definitions; it contains no policy content.

What this module does not do
----------------------------
There is no "dropped policy" any more: everything that would make
:meth:`~kyvvu_engine.engine.PolicyEngine.load_policies` refuse a set is
refused here too. It checks that a ``rule_type`` is registered, that policy
names are unique within the manifest, and ``params`` against the rule's
``params_schema`` (a required key missing, a key the rule does not know, a
value of the wrong type, or ``params`` that is not a mapping), through the same
:meth:`~kyvvu_engine.rules.PolicyRule.check_params` that ``load_policies``
uses, and it refuses the retired ``scope`` key. Those
findings are :attr:`ManifestParseResult.load_errors`, and loading a manifest
that has any raises :class:`~kyvvu_engine.errors.PolicyLoadError` rather than
degrading, so the parser, the engine and the API's manifest validator give the
same answer about the same file.

Google Python Style Guide: https://google.github.io/styleguide/pyguide.html
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.rules import PolicyRule
from kyvvu_engine.schemas import unknown_policy_keys

# Every value each categorical manifest field accepts. Mirrors
# ``kyvvu_engine.schemas`` (``Severity`` has no enum there; ``PolicyDefinition``
# validates ``enforcement_point`` itself) and is stated here because a manifest
# is untrusted text from a user-owned repository: it is checked at the parse
# boundary so a caller gets every problem in the file at once, rather than the
# first one as an exception.
VALID_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
VALID_ENFORCEMENT_POINTS = frozenset({"agent_registration", "step_execution"})
VALID_RISK_CLASSIFICATIONS = frozenset({"minimal", "limited", "high", "unacceptable"})

# Separator for a multi-manifest path list (``KV_POLICY_FILE``,
# ``kyvvu-serve --policy-file``). A comma rather than ``os.pathsep``: a colon
# is part of a Windows path (``C:\...``) and a semicolon needs shell quoting,
# while no filesystem in practice puts a comma in a manifest filename. The
# local policy set can span several manifests, so composing them is a normal
# case rather than an exotic one.
PATH_LIST_SEPARATOR = ","

_EXAMPLE_HOST = re.compile(
    r"(?<![a-z0-9.-])(?:[a-z0-9-]+\.)*(?:example\.(?:com|org|net)|[a-z0-9-]+\.example)"
    r"(?![a-z0-9.-])",
    re.IGNORECASE,
)


def placeholder_warnings(policies: Iterable[tuple[str, Any]]) -> list[str]:
    """Name RFC 2606 example hosts found in policy parameters."""
    warnings: list[str] = []

    def hosts(value: Any) -> Iterable[str]:
        if isinstance(value, str):
            yield from (match.group() for match in _EXAMPLE_HOST.finditer(value))
        elif isinstance(value, dict):
            for child in value.values():
                yield from hosts(child)
        elif isinstance(value, (list, tuple)):
            for child in value:
                yield from hosts(child)

    for name, params in policies:
        for host in dict.fromkeys(hosts(params)):
            warnings.append(f"Policy '{name}' contains placeholder host '{host}'; replace it before use.")
    return warnings


class ManifestError(PolicyLoadError):
    """Raised when a manifest cannot be turned into policies.

    A ``ValueError`` rather than a
    :class:`~kyvvu_engine.io.exceptions.KyvvuConfigError`: this module sits
    below ``kyvvu_engine.io`` and must not import from it. Callers on a
    configuration boundary (``KyvvuRunner``, the CLI) translate it into
    whatever their own boundary reports.

    Attributes:
        errors: Every validation error found, not just the first. Empty when
            the failure was structural (an unreadable file).
    """

    def __init__(self, message: str, errors: list[str] | None = None) -> None:
        """Retain the manifest failure message and its individual validation errors."""
        super().__init__(message)
        self.errors = list(errors or [])


@dataclass(frozen=True)
class ManifestPolicy:
    """One policy entry parsed from a manifest.

    Attributes:
        name: Policy name, unique within its manifest.
        rule_type: Key into the engine's rule-function registry. **Not**
            checked against the registry here — see the module docstring.
        severity: ``"low"`` | ``"medium"`` | ``"high"`` | ``"critical"``,
            lower-cased.
        enforcement_point: ``"agent_registration"`` | ``"step_execution"``,
            lower-cased.
        description: Free text, or ``None``.
        params: Rule parameters, or ``None`` when the entry carried none (or
            carried something that was not a mapping).
        risk_classification: Limits the policy to one EU AI Act risk tier, or
            ``None`` for all tiers.
    """

    name: str
    rule_type: str
    severity: str
    enforcement_point: str
    description: str | None = None
    params: dict[str, Any] | None = None
    risk_classification: str | None = None

    def as_policy_dict(self, *, manifest_name: str | None = None) -> dict[str, Any]:
        """Return this entry in the shape ``PolicyEngine.load_policies`` takes.

        Args:
            manifest_name: Recorded as the policy's ``manifest_name`` for
                provenance, so a violation can name the manifest it came from.
                ``manifest_id`` is deliberately never set: it means
                "``Assignment`` row id" to the platform, and a manifest read
                from disk has no assignment behind it, so inventing an integer
                there would fabricate provenance rather than report it.

        Returns:
            A :class:`~kyvvu_engine.schemas.PolicyDefinition`-shaped dict.
        """
        policy: dict[str, Any] = {
            "name": self.name,
            "rule_type": self.rule_type,
            "severity": self.severity,
            "enforcement_point": self.enforcement_point,
            "params": dict(self.params or {}),
        }
        if self.description is not None:
            policy["description"] = self.description
        if self.risk_classification is not None:
            policy["risk_classification"] = self.risk_classification
        if manifest_name is not None:
            policy["manifest_name"] = manifest_name
        return policy


@dataclass
class ManifestParseResult:
    """The outcome of parsing one manifest.

    Errors are collected rather than raised so a caller sees every problem in
    a file at once. ``valid`` is ``False`` if and only if ``errors`` is
    non-empty; warnings never affect it.

    Attributes:
        valid: ``True`` when the manifest produced no errors.
        name: The manifest's ``name``, or ``None`` when absent or not a string.
        description: The manifest's ``description``, verbatim, or ``None``.
        version: The manifest's ``version`` coerced to ``str``, or ``None``.
        policies: Every policy entry that parsed. A manifest with errors can
            still contribute entries — the ones that parsed — which is why
            callers must branch on ``valid`` and not on emptiness.
        errors: Validation errors, in file order.
        load_errors: The subset of ``errors`` that a loader must **raise** on
            and never degrade around: params that do not match the rule's
            schema, and the retired ``scope`` key.
        warnings: Non-fatal findings, in file order.
    """

    valid: bool = True
    name: str | None = None
    description: str | None = None
    version: str | None = None
    policies: list[ManifestPolicy] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    load_errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def policy_count(self) -> int:
        """Number of policy entries that parsed."""
        return len(self.policies)

    def policy_dicts(self) -> list[dict[str, Any]]:
        """Return every parsed entry in ``load_policies()`` shape.

        Each dict carries this manifest's ``name`` as ``manifest_name``.

        Returns:
            One :class:`~kyvvu_engine.schemas.PolicyDefinition`-shaped dict per
            entry, in manifest order.
        """
        return [policy.as_policy_dict(manifest_name=self.name) for policy in self.policies]


def parse_manifest(yaml_content: str) -> ManifestParseResult:
    """Parse and validate a manifest YAML string. Pure: no I/O, no network.

    Validation rules:

    1. The YAML must parse.
    2. Required top-level keys: ``name`` (a string) and ``policies`` (a list).
    3. Optional top-level keys: ``description``, ``version``.
    4. Each policy entry requires ``name``, ``rule_type``, ``severity`` and
       ``enforcement_point``. The retired ``scope`` key is an error that names
       its replacement.
    5. Each policy entry may carry ``description``, ``params`` and
       ``risk_classification``.
    6. ``params`` must match the rule's ``params_schema``: required keys
       present, no unknown keys, values of the declared type.
    7. ``rule_type`` must be registered in the engine's rule registry, and
       policy ``name`` must be unique within the manifest. Both are load
       errors: the engine would refuse the same file.

    Args:
        yaml_content: Raw YAML text.

    Returns:
        A :class:`ManifestParseResult`. Never raises for bad content — a
        malformed manifest comes back with ``valid=False`` and populated
        ``errors``.
    """
    result = ManifestParseResult()

    try:
        data = yaml.safe_load(yaml_content)
    except yaml.YAMLError as exc:
        result.valid = False
        result.errors.append(f"YAML parse error: {exc}")
        return result

    if not isinstance(data, dict):
        result.valid = False
        result.errors.append("Manifest must be a YAML mapping (dict), not a scalar or list.")
        return result

    if "name" not in data:
        result.valid = False
        result.errors.append("Missing required top-level key: 'name'.")
    elif not isinstance(data["name"], str):
        result.valid = False
        result.errors.append("Top-level 'name' must be a string.")
    else:
        result.name = data["name"]

    result.description = data.get("description")
    raw_version = data.get("version")
    result.version = str(raw_version) if raw_version is not None else None

    if "policies" not in data:
        result.valid = False
        result.errors.append("Missing required top-level key: 'policies'.")
        return result

    policies_raw = data["policies"]
    if not isinstance(policies_raw, list):
        result.valid = False
        result.errors.append("Top-level 'policies' must be a list.")
        return result

    if len(policies_raw) == 0:
        result.warnings.append("Manifest contains no policies.")

    seen_names: dict[str, int] = {}
    for index, policy in enumerate(policies_raw):
        prefix = f"policies[{index}]"

        if not isinstance(policy, dict):
            result.valid = False
            result.errors.append(f"{prefix}: must be a mapping, got {type(policy).__name__}.")
            continue

        if "scope" in policy:
            message = (
                f"{prefix} ({policy.get('name', '<unnamed>')}): `scope` was "
                "renamed to `enforcement_point`. Rename the key."
            )
            result.valid = False
            result.errors.append(message)
            result.load_errors.append(message)
            continue

        unknown = unknown_policy_keys(policy)
        for key, suggestion in unknown:
            message = (
                f"{prefix} ({policy.get('name', '<unnamed>')}): "
                f"unknown key '{key}'{suggestion}"
            )
            result.valid = False
            result.errors.append(message)
            result.load_errors.append(message)

        missing = [key for key in ("name", "rule_type", "severity") if key not in policy]
        enforcement_point = (
            str(policy["enforcement_point"]).lower()
            if "enforcement_point" in policy
            else None
        )
        if enforcement_point is None:
            missing.append("enforcement_point")
        # The ``is None`` arm is redundant with ``missing`` at runtime — a None
        # enforcement point always appends to it — but stating it in the guard
        # is what narrows the value to ``str`` for the rest of the loop, which
        # the ``ManifestPolicy`` field requires.
        if missing or enforcement_point is None:
            result.valid = False
            result.errors.append(f"{prefix}: missing required fields: {', '.join(missing)}.")
            continue

        entry_name = policy["name"]
        severity = str(policy["severity"]).lower()

        if severity not in VALID_SEVERITIES:
            result.valid = False
            result.errors.append(
                f"{prefix} ({entry_name}): invalid severity '{severity}'. "
                f"Must be one of: {', '.join(sorted(VALID_SEVERITIES))}."
            )

        if enforcement_point not in VALID_ENFORCEMENT_POINTS:
            result.valid = False
            result.errors.append(
                f"{prefix} ({entry_name}): invalid enforcement_point "
                f"'{enforcement_point}'. Must be one of: "
                f"{', '.join(sorted(VALID_ENFORCEMENT_POINTS))}."
            )

        risk = policy.get("risk_classification")
        if risk is not None and str(risk).lower() not in VALID_RISK_CLASSIFICATIONS:
            result.warnings.append(
                f"{prefix} ({entry_name}): unknown risk_classification '{risk}'."
            )

        rule_type = str(policy["rule_type"])
        if not PolicyRule.rule_exists(rule_type):
            message = (
                f"{prefix} ({entry_name}): unknown rule_type {rule_type!r}. "
                "It is not in the engine's rule registry. "
                f"{PolicyRule.unknown_rule_hint(rule_type)}"
            )
            result.valid = False
            result.errors.append(message)
            result.load_errors.append(message)
        first = seen_names.setdefault(str(entry_name), index)
        if first != index:
            message = (
                f"{prefix} ({entry_name}): duplicate policy name, already used "
                f"by policies[{first}]. Names must be unique within a manifest."
            )
            result.valid = False
            result.errors.append(message)
            result.load_errors.append(message)

        raw_params = policy.get("params")
        param_typo = any("'params'" in suggestion for _, suggestion in unknown)
        for problem in PolicyRule.check_params(
            str(policy["rule_type"]), raw_params,
            enforcement_point=enforcement_point,
        ):
            if param_typo and "missing required param" in problem:
                continue
            message = f"{prefix} ({entry_name}): {problem}"
            result.valid = False
            result.errors.append(message)
            result.load_errors.append(message)
        result.policies.append(
            ManifestPolicy(
                name=str(entry_name),
                rule_type=str(policy["rule_type"]),
                severity=severity,
                enforcement_point=enforcement_point,
                description=policy.get("description"),
                params=raw_params if isinstance(raw_params, dict) else None,
                risk_classification=str(risk).lower() if risk else None,
            )
        )

    return result


def load_manifest(path: str | Path) -> ManifestParseResult:
    """Read and parse one manifest file.

    Args:
        path: Filesystem path to a manifest YAML file.

    Returns:
        The :class:`ManifestParseResult` for the file's content.

    Raises:
        ManifestError: When the file does not exist or cannot be read as
            UTF-8 text. Unreadable-file failures raise, while *content*
            failures are reported on the result — a missing file is the
            caller's configuration mistake, whereas a malformed manifest has a
            list of findings worth showing in full.
    """
    file_path = Path(path)
    try:
        content = file_path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ManifestError(f"Manifest file not found: {file_path}") from exc
    except OSError as exc:
        raise ManifestError(f"Manifest file could not be read: {file_path} ({exc})") from exc
    except UnicodeDecodeError as exc:
        raise ManifestError(f"Manifest file is not valid UTF-8 text: {file_path} ({exc})") from exc
    return parse_manifest(content)


def split_path_list(paths: str) -> list[str]:
    """Split a comma-separated manifest path list, dropping empty entries.

    Args:
        paths: One or more paths joined by :data:`PATH_LIST_SEPARATOR`.

    Returns:
        The non-empty, whitespace-stripped paths, in the order given.
    """
    return [part.strip() for part in paths.split(PATH_LIST_SEPARATOR) if part.strip()]


def load_manifest_policies(paths: str | Path | list[str | Path]) -> list[dict[str, Any]]:
    """Load one or more manifests into policy dicts, refusing an invalid one.

    The convenience form for every caller that wants policies rather than a
    validation report: the local policy source on
    :class:`~kyvvu_engine.io.settings.KyvvuSettings`, ``kyvvu try``, and
    ``kyvvu-serve --policy-file``.

    Args:
        paths: A single path, a comma-separated list of paths (see
            :data:`PATH_LIST_SEPARATOR`), or a list of either — every string
            element is comma-split, so the two spellings behave identically.
            Policies are
            returned in the order the manifests are given, so a later manifest
            never displaces an earlier one — every entry is loaded and the
            engine evaluates all of them.

    Returns:
        Policy dicts ready for
        :meth:`~kyvvu_engine.engine.PolicyEngine.load_policies`, each carrying
        its manifest's ``name`` as ``manifest_name``.

    Raises:
        PolicyLoadError: When a policy's ``params`` do not match its rule's
            schema or it carries the retired ``scope`` key. Never a
            :class:`ManifestError`, so a caller that degrades around an
            unusable file does not degrade around this.
        ManifestError: When a file is unreadable, or when a manifest is
            otherwise invalid. Refusing an invalid manifest rather than loading the
            entries that happened to parse is deliberate: a partially loaded
            policy set is a failure mode where a
            configuration looks populated and enforces less than it claims.
    """
    # A comma-separated list is expanded in BOTH shapes. Splitting only the
    # bare-string branch made ``kyvvu try -m "a.yaml,b.yaml"`` (a one-element
    # list) fail with ``Manifest file not found: a.yaml,b.yaml`` while
    # ``kyvvu-serve --policy-file "a.yaml,b.yaml"`` worked, because that caller
    # happened to split each value itself. One concept, one behavior.
    given: list[str | Path] = (
        [paths] if isinstance(paths, (str, Path)) else list(paths)
    )
    candidates: list[str | Path] = []
    for entry in given:
        if isinstance(entry, str):
            candidates.extend(split_path_list(entry))
        else:
            candidates.append(entry)

    if not candidates:
        raise ManifestError("No manifest path given.")

    policies: list[dict[str, Any]] = []
    for candidate in candidates:
        result = load_manifest(candidate)
        if not result.valid:
            detail = "\n  - ".join(result.errors)
            if result.load_errors:
                # Not a ManifestError: callers degrade around an unusable
                # manifest *file*, and a file whose policies are wrong must
                # refuse to load in every mode.
                raise PolicyLoadError(
                    f"Manifest is invalid and was not loaded: {candidate}\n  - {detail}",
                    errors=result.errors,
                )
            raise ManifestError(
                f"Manifest is invalid and was not loaded: {candidate}\n  - {detail}",
                errors=result.errors,
            )
        policies.extend(result.policy_dicts())
    return policies


__all__ = [
    "PolicyLoadError",
    "PATH_LIST_SEPARATOR",
    "VALID_ENFORCEMENT_POINTS",
    "VALID_RISK_CLASSIFICATIONS",
    "VALID_SEVERITIES",
    "ManifestError",
    "ManifestParseResult",
    "ManifestPolicy",
    "load_manifest",
    "load_manifest_policies",
    "parse_manifest",
    "split_path_list",
]
