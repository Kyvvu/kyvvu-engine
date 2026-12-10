# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Public interface schemas for kyvvu-engine.

All types are pure Pydantic v2 models with zero database or framework
dependencies. These schemas define the contract between the engine and
its callers.

Design invariants:
- No SQLAlchemy, FastAPI, or httpx imports.
- The engine receives data; it does not fetch it.
- ``Behavior`` is the single step type used for both intended steps
  (pre-execution, ``output`` is None) and completed steps (post-execution,
  ``output`` is set). The recording client assigns ``seq`` on recording.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone
from difflib import get_close_matches
from enum import Enum
from typing import Any, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    ValidationInfo,
    computed_field,
    field_validator,
    model_validator,
)

from kyvvu_engine._identifiers import (
    check_aag_version,
    check_action_id,
    check_agent_id,
    check_step_name,
    check_task_id,
)
from kyvvu_engine._ijson import to_ijson


class AgentProfile(BaseModel):
    """Caller supplied agent registration details, without runtime settings."""

    name: str | None = None
    purpose: str | None = None
    owner_id: str | None = None
    maintainer_id: str | None = None
    description: str | None = None
    risk_classification: Literal["minimal", "limited", "high"] | None = None
    declared_tools: list[str] | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    store_metadata: bool = False

    @field_validator("metadata", mode="before")
    @classmethod
    def validate_metadata(cls, value: Any) -> dict[str, Any]:
        """Reject metadata that would change in an I-JSON round trip."""
        checked = to_ijson({} if value is None else value, "metadata")
        if not isinstance(checked, dict):
            raise ValueError("metadata must be an I-JSON object")
        return checked

    @model_validator(mode="after")
    def default_maintainer(self) -> AgentProfile:
        """Use the owner as maintainer when no maintainer was supplied."""
        if self.maintainer_id is None:
            self.maintainer_id = self.owner_id
        return self

# AAG spec/vocabulary.yaml at the vendored pin in conformance/aag/pin.json.
# The conformance test checks this declaration against the pinned vocabulary.
AAG_TASK_START_VERSION = "0.7.0"

# ---------------------------------------------------------------------------
# Step vocabulary — the 12 atomic behaviors
# ---------------------------------------------------------------------------


class Verb(str, Enum):
    """HTTP-style verb describing the direction and mutation intent of a step."""

    GET = "GET"
    POST = "POST"
    PATCH = "PATCH"
    DELETE = "DELETE"


class ActionKind(str, Enum):
    """The 12 atomic behavior types accepted by the engine.

    Two namespaces. The four ``task.*`` types mark task boundaries; the eight
    ``step.*`` types describe agent behavior within a task. The split names a
    real asymmetry rather than a routing difference: a boundary marker carries
    no verb and neither ``input`` nor ``output``, while a behavioral step
    carries the full {properties, input, output} triplet, which is what makes
    an absent ``output`` readable as an *intended* action.

    Both are emitted on one path and evaluated at ``step_execution``.
    ``TASK_BOUNDARY_KINDS`` names the four for callers that need to tell
    them apart — prefer it over matching on the ``task.`` prefix.
    """

    # Task-boundary steps
    task_start = "task.start"
    task_end = "task.end"
    task_error = "task.error"
    task_idle = "task.idle"

    # Action steps
    step_resource = "step.resource"
    step_message = "step.message"
    step_self = "step.self"
    step_model = "step.model"
    step_credential = "step.credential"
    step_exec = "step.exec"
    step_gate = "step.gate"
    step_unknown = "step.unknown"


# The four step types that mark task boundaries. Callers can use membership in
# this frozenset to select boundary events or the eight actions within a task.
TASK_BOUNDARY_KINDS: frozenset[ActionKind] = frozenset({
    ActionKind.task_start,
    ActionKind.task_end,
    ActionKind.task_error,
    ActionKind.task_idle,
})


# ---------------------------------------------------------------------------
# Valid (kind, verb) combinations
#
# The 22 pairs a Behavior may carry. Any (kind, verb) pair not in this set
# is a template bug; the engine validates on construction of Behavior.
#
# A step type fully determines which verbs it admits: the four task-boundary
# types and step.model / step.exec / step.gate / step.unknown take no verb, and each of the
# rest admits a fixed subset of GET / POST / PATCH / DELETE.
# ---------------------------------------------------------------------------

VALID_COMBINATIONS: set[tuple[ActionKind, Verb | None]] = {
    # Task-boundary steps — no verbs
    (ActionKind.task_start, None),
    (ActionKind.task_end,   None),
    (ActionKind.task_error, None),
    (ActionKind.task_idle,  None),

    # step.resource — all four verbs
    (ActionKind.step_resource,   Verb.GET),
    (ActionKind.step_resource,   Verb.POST),
    (ActionKind.step_resource,   Verb.PATCH),
    (ActionKind.step_resource,   Verb.DELETE),

    # step.message — GET (receive) and POST (send)
    (ActionKind.step_message,    Verb.GET),
    (ActionKind.step_message,    Verb.POST),

    # step.self — all four verbs
    (ActionKind.step_self,       Verb.GET),
    (ActionKind.step_self,       Verb.POST),
    (ActionKind.step_self,       Verb.PATCH),
    (ActionKind.step_self,       Verb.DELETE),

    # step.model — no verb; model calls send and receive data
    (ActionKind.step_model,      None),

    # step.credential — all four verbs
    (ActionKind.step_credential, Verb.GET),
    (ActionKind.step_credential, Verb.POST),
    (ActionKind.step_credential, Verb.PATCH),
    (ActionKind.step_credential, Verb.DELETE),

    # step.exec, step.gate, step.unknown — no verb
    (ActionKind.step_exec,       None),
    (ActionKind.step_gate,       None),
    (ActionKind.step_unknown,    None),
}


def valid_verbs_hint(kind: ActionKind) -> str:
    """Say which verbs *kind* admits, derived from :data:`VALID_COMBINATIONS`.

    Args:
        kind: The action kind that was given a verb it does not admit.

    Returns:
        A sentence such as ``"step.resource takes: DELETE, GET, PATCH, POST."`` or
        ``"step.exec takes no verb (omit it)."``.
    """
    verbs = sorted(v.value for t, v in VALID_COMBINATIONS if t is kind and v is not None)
    if not verbs:
        return f"{kind.value} takes no verb (omit it)."
    return f"{kind.value} takes: {', '.join(verbs)}."


# Policy `params` keys whose values are action-kind strings.
#
# Declared explicitly rather than inferred from the key name, because two of
# them do not contain "kind" at all: `forbidden_intervening` (path.py) and
# `forbidden_sequence` (path.py) both hold lists of kinds. A name-based
# heuristic silently skips exactly the keys most likely to be missed by hand.
#
# `tests/test_policy_params_kinds.py` cross-checks this set against every
# registered rule's `params_schema` and `example_params`, so a new rule that
# adds a step-type param cannot quietly bypass validation.
_KIND_PARAM_KEYS: frozenset[str] = frozenset({
    "forbidden_intervening",
    "forbidden_predecessor_kinds",
    "forbidden_sequence",
    "forbidden_kind",
    "forbidden_kinds",
    "required_kind",
    "kind",
    "taint_kind",
    "target_kinds",
    "trigger_kinds",
})


# Policy `params` keys whose values are verb strings. Rule functions compare
# them against ``Behavior.verb.value`` exactly, so ``"post"`` or ``"PUT"`` loads
# and matches nothing, which is the same hole the step-type keys close.
# A value may be one verb or a list of them (`target_verbs`); each entry is
# checked. `tests/test_compound_vocabulary.py` cross-checks this set against
# every registered rule's `params_schema` (any key named `verb`, `*_verb` or
# `*_verbs`) and `tests/test_policy_params_kinds.py` against every rule's
# `example_params` (any value that is a verb).
_VERB_PARAM_KEYS: frozenset[str] = frozenset({
    "forbidden_verb",
    "target_verb",
    "target_verbs",
    "taint_verb",
    "verb",
})


# Built once: rebuilding these from the enums on every call made up most of the
# time `load_policies` spent validating 100 policies (each policy is checked
# several times on the way in).
_KNOWN_KINDS: frozenset[str] = frozenset(s.value for s in ActionKind)
_KNOWN_VERBS: frozenset[str] = frozenset(v.value for v in Verb)

# The same two vocabularies as ``params_schema`` ``enum`` lists. Every param in
# ``_KIND_PARAM_KEYS`` declares ``_KIND_ENUM`` (a list param on its ``items``)
# and every param in ``_VERB_PARAM_KEYS`` declares ``_VERB_ENUM``, so the rule
# contract snapshot freezes which params name a kind or a verb, and which
# values they take. The load-time check stays
# :func:`vocabulary_problems`, whose messages name the vocabulary; the
# registry does not report these enums a second time.
# ``tests/test_rule_contract_gaps.py`` checks the declarations and the sets agree.
_KIND_ENUM: list[str] = sorted(_KNOWN_KINDS)
_VERB_ENUM: list[str] = sorted(_KNOWN_VERBS)
STEP_FIELD_RULES = frozenset({
    "field_not_empty", "field_in_list", "field_matches_regex", "path_within_root",
})


def step_field_path_problem(field: str) -> str | None:
    """Explain an invalid step field path, including the required replacement."""
    if field in {"kind", "verb", "step_name"}:
        return None
    if field.startswith(("input.", "properties.")) and all(field.split(".")[1:]):
        return None
    if field.startswith("input."):
        replacement = "input.<path>"
    elif field.startswith("properties."):
        replacement = "properties.<path>"
    elif not field:
        replacement = "input.<path>"
    elif "." in field:
        replacement = f"properties.{field}"
    else:
        replacement = f"input.{field}"
    return f"field {field!r} is not a step field path; use {replacement!r}"


def field_path_problem(field: str, enforcement_point: str) -> str | None:
    """Validate a full field path against its enforcement view."""
    if enforcement_point == "step_execution":
        return step_field_path_problem(field)
    if enforcement_point == "agent_registration":
        from dataclasses import fields

        from kyvvu_engine.views import RegistrationView

        roots = {item.name for item in fields(RegistrationView)}
        parts = field.split(".")
        if parts[0] in roots and all(parts):
            return None
        return (
            f"field {field!r} is not a registration field path; "
            f"valid roots: {', '.join(sorted(roots))}"
        )
    return None


def vocabulary_problems(params: Any) -> list[str]:
    """Return the step-type and verb values in *params* outside the vocabulary.

    Looks at ONE mapping, the params of one rule. It does not descend into the
    nested conditions of ``all_of`` / ``any_of`` / ``not``: the callers do,
    each in the way its own error reporting needs
    (:meth:`PolicyDefinition._validate_step_params` for the load,
    :meth:`PolicyRule.check_params` for manifest validation).

    Args:
        params: A rule's ``params``. Anything but a mapping yields no finding.

    Returns:
        One message per offending value, beginning ``param '<key>' names``.
        Only strings are checked; ``None`` on an optional param means "unset".
    """
    if not isinstance(params, dict):
        return []
    type_keys = _KIND_PARAM_KEYS & params.keys()
    verb_keys = _VERB_PARAM_KEYS & params.keys()
    if not type_keys and not verb_keys:
        return []
    problems: list[str] = []
    known_types = _KNOWN_KINDS
    known_verbs = _KNOWN_VERBS
    for key in type_keys:
        raw = params[key]
        values = raw if isinstance(raw, (list, tuple, set)) else [raw]
        for v in values:
            if isinstance(v, str) and v not in known_types:
                problems.append(
                    f"param {key!r} names unknown step type {v!r}. "
                    f"Valid types: {', '.join(sorted(known_types))}."
                )
    for key in verb_keys:
        raw = params[key]
        values = raw if isinstance(raw, (list, tuple, set)) else [raw]
        for v in values:
            if isinstance(v, str) and v not in known_verbs:
                problems.append(
                    f"param {key!r} names unknown verb {v!r}. "
                    f"Valid verbs: {', '.join(sorted(known_verbs))} (upper case)."
                )
    return problems


def _nested_conditions(params: Any) -> list[dict[str, Any]]:
    """The ``{rule_type, params}`` conditions directly under a compound rule's params."""
    if not isinstance(params, dict):
        return []
    found: list[Any] = []
    if isinstance(params.get("condition"), dict):
        found.append(params["condition"])
    if isinstance(params.get("conditions"), list):
        found.extend(params["conditions"])
    return [c for c in found if isinstance(c, dict)]


# Retired input keys, mapped to the hint a caller running stale code needs.
# Module-level rather than a class attribute: a leading-underscore name on a
# BaseModel becomes a ModelPrivateAttr, not a dict.
_RETIRED_KEYS: dict[str, str] = {
    "granularity": (
        "granularity is derived from the kind prefix and is never a "
        "field on a behavior. Match on kind instead; "
        "TASK_BOUNDARY_KINDS names the four task-boundary types."
    ),
    "scope": (
        "scope was retired. For a policy's evaluation timing use "
        "enforcement_point; for a behavior's kind use kind."
    ),
    "step_type": "step_type was renamed to kind; use kind.",
    "step": "step was renamed to seq; use seq.",
}


# ---------------------------------------------------------------------------
# Behavior — the single step type
# ---------------------------------------------------------------------------


class Behavior(BaseModel):
    """A single agent step, used for both intended and completed steps.

    Intended steps (pre-execution) have ``output=None`` and ``seq=None``.
    Completed steps (post-execution) have ``output`` populated and a ``seq``
    assigned when the step is recorded.

    ``input``, ``output``, ``properties`` and ``meta`` accept only I-JSON
    (RFC 7493) values, recursively: ``dict`` with ``str`` keys, ``list``,
    ``str``, ``bool``, ``None``, ``int`` with magnitude at most ``2**53 - 1``,
    and finite ``float``. Anything else -- ``NaN``, a larger integer, a tuple,
    set, bytes, datetime or ``Decimal`` -- is refused with a ``ValueError``
    naming its path (``input.items[2]: float NaN is not I-JSON ...``), because
    it could not be exported, hashed or audited without being altered.

    Identifiers are refused with a ``ValueError`` naming the field and the
    rule (``task_id 'run/42': use letters, digits and . _ : - only (1-100
    characters)``), because from 1.1 they are hashed, signed and used in lock
    and storage keys.

    Fields
    ------
    agent_id:
        Registered agent identifier. Letters, digits and ``. _ : -``, 0-255
        characters (empty for an offline, unregistered runner).
    task_id:
        Current task identifier. The engine uses this to key its internal
        history tracker. Letters, digits and ``. _ : -``, 1-100 characters.
        A ``task.start`` may carry ``meta["parent_task_id"]``, which follows
        the same rule.
    action_id:
        Correlates a step outcome with its evaluation. Optional on intent and
        may be absent on task boundary markers. Unique per (``agent_id``,
        ``task_id``): the one legal reuse is pairing an intended step with its
        own completion. A duplicate is refused with ``ValueError``. Letters,
        digits and ``. _ : -``, 1-255 characters.
    aag_version:
        The AAG vocabulary version, on ``task.start`` only. Letters, digits
        and ``. + -``, 1-64 characters.
    timestamp:
        When the agent initiated this step, recorded by the client. Defaults
        to the UTC clock at construction, so build an intended step when the
        intent is formed. It is also the time time-based rules (such as
        ``working_hours_only``) evaluate against: a preflight is judged at the
        time the intent was formed, not when the action later executes. ``KyvvuRunner.evaluate()`` refuses one further than
        ``max_clock_skew_seconds`` from the host clock; ``PolicyEngine`` and
        ``KyvvuRunner.record()`` do not, so recorded history replays as is.
    seq:
        Orders a task's recorded steps: strictly increasing per
        (``agent_id``, ``task_id``), assigned by the recording client.
        Consumers must not assume it is contiguous, starts at a particular
        value, or reflects wall-clock order; a value supplied by the caller
        may be ignored. ``None`` for an intended step.
    kind:
        The atomic behavior category. Set by the template.
    verb:
        Direction/mutation intent. ``None`` for step types that carry no verb
        (``step.exec``, ``step.gate``, ``step.unknown``, and the four
        ``task.*`` boundary types).
    step_name:
        Human-readable label for this step (e.g. ``"chat_gpt-4o"``). Any
        I-JSON text of 1-255 characters with no control characters
        (U+0000-U+001F, U+007F-U+009F).
    input:
        Input data for this step. Visible to rule functions.
    output:
        Output data. Populated for completed steps; ``None`` for intended steps.
        A completed ``step.gate`` carries ``decision`` (``pass`` or ``deny``).
    properties:
        Nested key-value object carrying contextual information. Standard
        groups: ``target``, ``auth``, ``data``, ``model``, ``exec``,
        ``idle``, ``self``, ``message``, ``transport``, ``raw``. A
        ``step.gate`` carries bare ``kind`` (``human`` or ``guardrail``).
        Custom groups are allowed and passed through unchanged.
    meta:
        Correlation and provenance fields outside the behavior itself.
        **Keys starting with ``kyvvu.`` are reserved** for what the engine
        and the decorator integration write (``kyvvu.eval``, ``kyvvu.manifests``); the runner
        refuses a caller-supplied ``kyvvu.*`` meta key in ``evaluate()`` and
        ``record()``.
    """

    model_config = ConfigDict(extra="forbid")

    agent_id: str
    task_id: str
    action_id: str | None = None
    aag_version: str | None = None
    timestamp: AwareDatetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    seq: int | None = None

    kind: ActionKind
    verb: Verb | None = None
    step_name: str

    input: dict[str, Any] | None = None
    output: dict[str, Any] | None = None
    properties: dict[str, Any] = Field(default_factory=dict)
    meta: dict[str, Any] | None = None

    @model_validator(mode="before")
    @classmethod
    def _reject_retired_keys(cls, data: Any) -> Any:
        """Fail loudly, and usefully, on a retired input key.

        ``extra="forbid"`` already rejects these, but only as "Extra inputs are
        not permitted" — which tells a caller that something is wrong without
        telling them what to send. Each key in ``_RETIRED_KEYS`` maps to a hint
        naming the field to match on, so the error is actionable.

        Args:
            data: Raw input passed to the model (only dicts are inspected).

        Returns:
            *data* unchanged.

        Raises:
            ValueError: If a retired key is present.
        """
        if isinstance(data, dict):
            for key, hint in _RETIRED_KEYS.items():
                if key in data:
                    raise ValueError(hint)
            verb, kind = data.get("verb"), data.get("kind")
            if isinstance(verb, str) and verb not in {v.value for v in Verb}:
                try:
                    st = ActionKind(kind)
                except ValueError:
                    return data  # the field error for kind says what is wrong
                raise ValueError(
                    f"Invalid verb {verb!r} for kind={st.value!r} "
                    f"(verbs are upper case). {valid_verbs_hint(st)}"
                )
        return data

    @field_validator("agent_id", mode="after")
    @classmethod
    def _check_agent_id(cls, value: str) -> str:
        """Refuse an ``agent_id`` outside the identifier grammar."""
        return check_agent_id(value)

    @field_validator("task_id", mode="after")
    @classmethod
    def _check_task_id(cls, value: str) -> str:
        """Refuse a ``task_id`` outside the identifier grammar."""
        return check_task_id(value)

    @field_validator("action_id", mode="after")
    @classmethod
    def _check_action_id(cls, value: str | None) -> str | None:
        """Refuse an ``action_id`` outside the identifier grammar."""
        return None if value is None else check_action_id(value)

    @field_validator("aag_version", mode="after")
    @classmethod
    def _check_aag_version(cls, value: str | None) -> str | None:
        """Refuse an ``aag_version`` outside its grammar."""
        return None if value is None else check_aag_version(value)

    @field_validator("step_name", mode="after")
    @classmethod
    def _check_step_name(cls, value: str) -> str:
        """Refuse a ``step_name`` that is too long or holds control characters."""
        return check_step_name(value)

    def _check_identifiers(self) -> None:
        """Re-check every identifier, for a copy made without validation."""
        check_agent_id(self.agent_id)
        check_task_id(self.task_id)
        if self.action_id is not None:
            check_action_id(self.action_id)
        if self.aag_version is not None:
            check_aag_version(self.aag_version)
        check_step_name(self.step_name)
        if self.kind is ActionKind.task_start and self.meta and "parent_task_id" in self.meta:
            check_task_id(self.meta["parent_task_id"], "parent_task_id")

    @field_validator("input", "output", "properties", "meta", mode="after")
    @classmethod
    def _require_ijson(cls, value: dict[str, Any] | None, info: ValidationInfo) -> dict[str, Any] | None:
        """Refuse any payload value that is not I-JSON (RFC 7493)."""
        if value is None:
            return None
        checked: dict[str, Any] = to_ijson(value, str(info.field_name))
        return checked

    _trusted_step_name: str | None = PrivateAttr(default=None)

    def with_trusted_step_name(self, name: str) -> Behavior:
        """Keep a developer-defined identity when exporting a private trace.

        Integrations pass an identity from code or a registry, never from
        runtime input/output. Trust applies only while the step name matches
        that identity, survives model copies, and is never part of the wire.
        """
        step = self.model_copy()
        step._trusted_step_name = name
        return step

    def with_checked_payloads(self) -> Behavior:
        """Re-check the payload fields of a behavior built without validation.

        ``model_copy(update=...)`` does not run validators, so a payload set
        that way (the documented ``intended.model_copy(update={"output": ...})``
        pattern, or an engine-injected ``meta`` entry) has not been checked.
        Recording calls this so that nothing non-I-JSON reaches the audit
        trail by that route.

        Returns:
            A copy whose payloads are plain I-JSON data.

        The timestamp is re-checked too: a naive ``datetime`` set that way
        would otherwise be exported in the host's local time.

        Raises:
            ValueError: If a payload value is not I-JSON, an identifier is
                outside its grammar, or the timestamp has no UTC offset.
        """
        self._check_identifiers()
        if self.timestamp.tzinfo is None or self.timestamp.utcoffset() is None:
            raise ValueError(
                "timestamp must be timezone-aware; a naive datetime cannot be "
                "converted to UTC reliably"
            )
        update = {
            name: to_ijson(value, name)
            for name in ("input", "output", "properties", "meta")
            if (value := getattr(self, name)) is not None
        }
        return self.model_copy(update=update)

    @model_validator(mode="after")
    def _validate_combination(self) -> Behavior:
        """Reject invalid (kind, verb) combinations."""
        if self.aag_version is not None and self.kind != ActionKind.task_start:
            raise ValueError("aag_version is only valid on task.start")
        if self.kind is ActionKind.task_start and self.meta and "parent_task_id" in self.meta:
            check_task_id(self.meta["parent_task_id"], "parent_task_id")
        combo = (self.kind, self.verb)
        if combo not in VALID_COMBINATIONS:
            raise ValueError(
                f"Invalid behavior combination: kind={self.kind.value!r}, "
                f"verb={self.verb.value if self.verb else None!r}. "
                f"{valid_verbs_hint(self.kind)}"
            )
        return self


# ---------------------------------------------------------------------------
# Evaluation context — agent identity for a single evaluate() call
# ---------------------------------------------------------------------------


# Manifest provenance: manifest provenance.
class ManifestRef(BaseModel):
    """Provenance record for a manifest that contributed policies.

    Describes where a set of policies came from so a reviewer can determine
    "this step was evaluated under manifest M (SHA Z), assigned at T by user U."
    Populated by the API layer from an :class:`Assignment` row and forwarded to
    the engine via :attr:`EvalContext.manifests`. All fields beyond the
    identifiers are optional so non-manifest policy sets degrade gracefully.

    Fields
    ------
    manifest_id:
        The ``Assignment`` row id that materialised these policies.
    manifest_name:
        Human-readable manifest name from the YAML.
    repo:
        Source repository identifier (e.g. ``owner/name``), if known.
    path:
        File path of the manifest within the repo.
    sha:
        Git blob SHA pinned at assignment time.
    assigned_at:
        ISO-8601 timestamp when the manifest was assigned.
    assigned_by:
        Identifier of the user who created the assignment.
    """

    model_config = ConfigDict(extra="ignore")

    manifest_id: int
    manifest_name: str | None = None
    repo: str | None = None
    path: str | None = None
    sha: str | None = None
    assigned_at: str | None = None
    assigned_by: str | int | None = None


class EvalContext(BaseModel):
    """Agent identity and execution context passed to every evaluate() call.

    All fields are pre-fetched by the caller (API layer or decorator integration). The engine
    performs no I/O to retrieve these values.

    Fields
    ------
    agent_id:
        Stable string identifier for the agent (not the DB integer PK).
    task_id:
        Canonical identifier for a single agent task run. Groups all the
        steps recorded for one logical task.
    environment:
        Deployment environment: ``"development"``, ``"staging"``, or
        ``"production"``.
    risk_classification:
        EU AI Act risk tier: ``"high"``, ``"limited"``, ``"minimal"``,
        ``"unacceptable"``, or ``"unclassified"``. Used by
        classification-aware rules.
    user_id:
        Integer ID of the authenticated user who owns the agent's API key.
    agent_name, agent_purpose, agent_owner, agent_allowed_tools:
        Agent metadata pre-fetched by the API layer; forwarded to rule
        functions via ``RuleContext``.
    manifests:
        Provenance records for the manifests whose policies are in effect for
        this agent. ``None`` when no manifest-sourced policies apply.
    project_root:
        Absolute path of the project/session working directory, when known. Supplied by integrations that run inside a project tree (e.g.
        kyvvu-claude populates it from the session ``cwd``). Consumed by
        allowlist-containment rules such as ``path_within_root`` to block any
        write target that does not resolve under this root. ``None`` when the
        integration has no notion of a project root.

    There is deliberately no evaluation-time field. Time-based rules
    evaluate against the behavior's own ``timestamp``, recorded by the client
    when the intent was formed, so the time a policy was checked against is the
    time the trace carries. The former ``now`` field is refused like any other
    unknown key.
    """

    model_config = ConfigDict(extra="forbid")

    agent_id: str
    task_id: str | None = None
    environment: str = "development"
    risk_classification: str | None = None
    user_id: int | None = None
    agent_name: str | None = None
    agent_purpose: str | None = None
    agent_owner: str | None = None
    agent_allowed_tools: list[str] | None = None
    manifests: list[ManifestRef] | None = None
    project_root: str | None = None


# ---------------------------------------------------------------------------
# Policy definition — DB-free, loaded from JSON / dict
# ---------------------------------------------------------------------------


_PLATFORM_POLICY_FIELDS = frozenset({
    "environment", "created_at", "updated_at", "source_template", "evaluate_at",
    "manifest_repo", "manifest_path", "manifest_sha", "manifest_assigned_at",
    "manifest_assigned_by", "effect",
})


def unknown_policy_keys(data: dict[str, Any]) -> list[tuple[str, str]]:
    """Return unknown policy keys and a suggestion when one is close."""
    allowed = set(PolicyDefinition.model_fields) | _PLATFORM_POLICY_FIELDS
    findings = []
    for key in data:
        if key not in allowed:
            matches = get_close_matches(str(key), sorted(allowed), n=1)
            suggestion = f" (did you mean '{matches[0]}'?)" if matches else ""
            findings.append((str(key), suggestion))
    return findings


class PolicyDefinition(BaseModel):
    """A policy loaded from a dict. No SQLAlchemy dependency.

    Fields
    ------
    id:
        Stable integer identifier. ``None`` when not yet persisted.
    name:
        Human-readable policy name.
    enforcement_point:
        When this policy is evaluated: ``"agent_registration"`` |
        ``"step_execution"``. Any other value is rejected on construction —
        the engine only ever queries those two, so an unrecognised value
        would load a policy that is silently never evaluated. The retired
        ``scope`` key is refused, not aliased.
    rule_type:
        Key into the rule function registry.
    params:
        Parameters forwarded to the rule function.
    severity:
        ``"low"`` | ``"medium"`` | ``"high"`` | ``"critical"``.
    enabled:
        Disabled policies are silently skipped.
    agent_id:
        ``None`` means globally applicable; otherwise limited to one agent.
    risk_classification:
        ``None`` means all risk tiers; otherwise limited to the matching tier.
    user_id:
        Owner user ID (informational; not used during evaluation).
    description:
        Optional free-text description.
    manifest_id:
        ``Assignment`` row id when this policy was materialised from a manifest
        assignment; ``None`` for hand-authored policies.
    manifest_name:
        Human-readable manifest name when sourced from an assignment.
    """

    model_config = ConfigDict(extra="ignore")

    id: int | None = None
    name: str
    enforcement_point: str
    rule_type: str
    params: dict[str, Any] = Field(default_factory=dict)
    severity: str = "medium"
    enabled: bool = True
    agent_id: str | None = None
    risk_classification: str | None = None
    user_id: int | None = None
    description: str | None = None
    manifest_id: int | None = None
    manifest_name: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _reject_retired_scope_key(cls, data: Any) -> Any:
        """Refuse the retired ``scope`` key with the name that replaced it.

        ``scope`` was renamed to ``enforcement_point``. It used to be accepted
        as an alias, silently; it now fails at load, so a manifest or cached
        policy set written before the rename cannot be loaded as if nothing had
        changed. Without this check ``extra="ignore"`` would discard the key
        and report only that ``enforcement_point`` is missing, which sends the
        author hunting for a field they believe they set.

        Args:
            data: Raw input passed to the model.

        Returns:
            The input, unchanged, when it carries no ``scope`` key.

        Raises:
            ValueError: If ``scope`` is present, whether or not
                ``enforcement_point`` is too.
        """
        if isinstance(data, dict) and "scope" in data:
            raise ValueError(
                f"Policy {data.get('name', '<unnamed>')!r} carries the retired "
                "`scope` key: `scope` was renamed to `enforcement_point`. "
                "Rename the key."
            )
        if isinstance(data, dict):
            unknown = unknown_policy_keys(data)
            if unknown:
                raise ValueError("; ".join(
                    f"unknown key '{key}'{suggestion}" for key, suggestion in unknown
                ))
        return data

    @model_validator(mode="after")
    def _validate_ijson_fields(self) -> PolicyDefinition:
        """Refuse policy-derived values that a decision record could not carry.

        ``name``, ``rule_type``, ``severity``, ``manifest_name`` and the ids
        are copied into ``meta["kyvvu.eval"]`` and into incidents, which are
        I-JSON (and, from 1.1, hashed). A lone surrogate or noncharacter in a
        string, or an id beyond 2**53 - 1, is refused here, at load
        (:class:`~kyvvu_engine.errors.PolicyLoadError`), rather than
        discovered when the first step is recorded.

        Raises:
            ValueError: Naming the field.
        """
        for field_name in (
            "name", "rule_type", "severity", "description", "manifest_name",
            "agent_id", "risk_classification", "id", "manifest_id", "user_id",
        ):
            value = getattr(self, field_name)
            if value is not None:
                to_ijson(value, field_name)
        return self

    @model_validator(mode="after")
    def _validate_enforcement_point(self) -> PolicyDefinition:
        """Reject enforcement points the engine would never evaluate.

        ``PolicyStore`` indexes by enforcement point and the engine only ever
        queries ``step_execution`` and ``agent_registration``. A policy carrying
        any other value loads cleanly, is indexed, and is then never evaluated —
        an operator sees an installed policy that enforces nothing. Failing here
        turns that silent hole into a startup error.

        Returns:
            The validated model.

        Raises:
            ValueError: If ``enforcement_point`` is not a recognised value.
        """
        valid = ("agent_registration", "step_execution")
        if self.enforcement_point not in valid:
            extra = (
                " Task-lifecycle atoms are evaluated at 'step_execution'."
                if self.enforcement_point == "task_execution"
                else ""
            )
            raise ValueError(
                f"Policy {self.name!r} has unknown enforcement_point "
                f"{self.enforcement_point!r}; must be one of {valid}.{extra}"
            )
        return self

    @model_validator(mode="after")
    def _validate_step_params(self) -> PolicyDefinition:
        """Reject invalid step vocabulary values and full field paths.

        Applies to the policy's own params and, recursively, to the params of
        every condition nested under ``all_of`` / ``any_of`` / ``not``.

        Rule functions compare ``params`` step types against
        ``Behavior.kind.value`` as plain strings, with no coercion. A
        policy naming a misspelled or retired type therefore loads cleanly, is
        indexed, is evaluated on every step — and matches nothing. That is the
        same silent hole as an unrecognised ``enforcement_point``: an installed
        policy that enforces nothing.

        The failure mode is not hypothetical. Renaming the four task-boundary
        types is exactly the kind of change that leaves a stale
        ``"step.task_start"`` in a hand-authored or database-resident policy.

        Raising here is what the surrounding machinery expects: ``PolicyStore``
        turns the ``ValidationError`` into a
        :class:`~kyvvu_engine.errors.PolicyLoadError` naming the policy, and
        refuses the whole load. Nothing is dropped.

        Returns:
            The validated model.

        Raises:
            ValueError: If a step type, verb, or field path is invalid.
        """
        def walk(rule_type: str, params: Any, nested: bool) -> None:
            for message in vocabulary_problems(params):
                where = "in a nested condition, " if nested else ""
                raise ValueError(f"Policy {self.name!r} {where}{message}")
            if (
                rule_type in STEP_FIELD_RULES
                and isinstance(params, dict)
                and isinstance(params.get("field"), str)
            ):
                problem = field_path_problem(params["field"], self.enforcement_point)
                if problem:
                    raise ValueError(f"Policy {self.name!r}: {problem}")
            if (
                rule_type == "conditional_successor_required"
                and isinstance(params, dict)
                and isinstance(params.get("trigger_condition"), dict)
                and isinstance(params["trigger_condition"].get("field"), str)
            ):
                problem = field_path_problem(
                    params["trigger_condition"]["field"], "step_execution"
                )
                if problem:
                    raise ValueError(f"Policy {self.name!r}: {problem}")
            for child in _nested_conditions(params):
                walk(str(child.get("rule_type", "")), child.get("params"), True)

        walk(self.rule_type, self.params, False)
        return self


# ---------------------------------------------------------------------------
# Output schemas
# ---------------------------------------------------------------------------


class Action(str, Enum):
    """Decision emitted by the engine after evaluating all applicable policies.

    Values
    ------
    allow:
        No violations; the intended step may proceed.
    warn:
        One or more non-critical violations; caller may proceed with caution.
    block:
        One or more critical violations; the intended step should be prevented.
    """

    allow = "allow"
    warn = "warn"
    block = "block"


class PolicyResult(BaseModel):
    """Per-policy evaluation outcome within a single :class:`EvalResult`.

    Fields
    ------
    policy_id:
        ID of the evaluated policy.
    name:
        Human-readable policy name.
    rule_params:
        Evaluated rule parameters, used to determine whether a human passing
        gate can satisfy a violated requirement.
    severity:
        Policy severity level.
    violated:
        ``True`` if the rule function returned ``False`` or raised an exception.
    violation_details:
        Rule-specific details when violated; ``None`` when the policy passed.
    manifest_id:
        ``Assignment`` row id of the manifest this policy came from;
        ``None`` for hand-authored policies.
    manifest_name:
        Human-readable source manifest name, when available.
    """

    policy_id: int | None
    name: str
    rule_type: str = ""
    rule_params: dict[str, Any] = Field(default_factory=dict)
    severity: str
    violated: bool
    violation_details: dict[str, Any] | None = None
    manifest_id: int | None = None
    manifest_name: str | None = None

    @field_validator("violation_details", mode="before")
    @classmethod
    def _ijson_details(cls, value: Any) -> Any:
        """Refuse ``violation_details`` that are not I-JSON.

        They are copied into ``meta["kyvvu.eval"]`` and into incidents. The
        engine converts a rule's non-I-JSON details into an error record
        before building this model, so only a hand-built result can fail here.
        """
        return None if value is None else to_ijson(value, "violation_details")


class EvalResult(BaseModel):
    """Aggregate result returned by ``PolicyEngine.evaluate()``.

    Fields
    ------
    risk_score:
        Normalised violation severity in ``[0.0, 1.0]``. ``0.0`` means no
        violations; ``1.0`` means maximum criticality.
    action:
        Recommended action derived from ``risk_score``:
        ``allow`` | ``warn`` | ``block``.
    policies:
        One :class:`PolicyResult` per evaluated policy, in evaluation order.
    action_id:
        The ``action_id`` a :class:`~kyvvu_engine.io.runner.KyvvuRunner`
        evaluation used or generated for a ``step.*`` behavior; ``None``
        for a task boundary and for a pure :class:`PolicyEngine` evaluation.
    recorded_seq:
        Set when the engine itself recorded the evaluated step: a blocked
        ``step.*`` behavior is recorded by ``KyvvuRunner.evaluate()`` and
        ``PolicyEngine.evaluate_and_record()`` (decision D1), and this is the
        ``seq`` it was given. ``None`` when nothing was recorded. A caller
        must not record a step whose result carries a ``recorded_seq``.

    Consumers must ignore fields they do not know: later 1.x releases may add
    optional fields to this model.
    """

    risk_score: float = 0.0
    action: Action = Action.allow
    policies: list[PolicyResult] = Field(default_factory=list)
    action_id: str | None = None
    recorded_seq: int | None = None

    @field_validator("risk_score", mode="after")
    @classmethod
    def _finite_risk_score(cls, value: float) -> float:
        """Refuse ``NaN`` and infinities, which have no JSON form."""
        if not math.isfinite(value):
            raise ValueError(f"risk_score must be a finite number, got {value!r}")
        return value


# ---------------------------------------------------------------------------
# Supporting types used by the API shim (IncidentRecord, AgentRecord)
# ---------------------------------------------------------------------------


class PolicySourceKind(str, Enum):
    """Where a configuration is able to obtain policies from.

    This is a question about *configuration*, not about runtime state: it says
    which source a caller could in principle reach, not whether that source
    answered. Resolved by
    :meth:`~kyvvu_engine.io.settings.KyvvuSettings.policy_source_kind` and
    reported as :attr:`PolicyStatus.source` once a load has happened.

    Values
    ------
    api:
        The Kyvvu platform API (``api_url`` + ``api_key`` + ``agent_key``).
    local:
        Policies the caller supplied itself, with no credentials and no
        network: an inline list (``policies``) or one or more manifest YAML
        files on disk (``policy_file``). This is the credential-free source
        — it is what ``pip install`` to a visible ``block`` runs on, and
        it is resolved *before* ``disk_cache`` because a caller who names a
        policy file is naming a source, whereas a cache path names a place a
        fetch may once have written to.
    disk_cache:
        An on-disk policy cache (``policy_cache_path``), written by an earlier
        successful API fetch.
    none:
        No policy source at all — such a configuration can never enforce
        anything, which is why :class:`~kyvvu_engine.io.runner.KyvvuRunner`
        refuses to be constructed from it.
    """

    api = "api"
    local = "local"
    disk_cache = "disk_cache"
    none = "none"


class PolicyLoadState(str, Enum):
    """Why the policy set currently in the engine looks the way it does.

    A policy *count* cannot distinguish situations that demand very different
    responses: an agent with nothing assigned, an agent whose policy fetch
    failed, and an agent whose entire policy set was rejected as unloadable all
    report zero policies and all evaluate as ``allow``. This enum is the
    missing distinction.

    Values
    ------
    enforcing:
        At least one policy is loaded and being enforced.
    none_configured:
        The load succeeded and the source genuinely has no policies. Nothing is
        being enforced, and that is the source's answer, not a failure.
    unavailable:
        Nothing is loaded. Either no load has been attempted yet, or the fetch
        failed and no cached set was available to fall back on.
    stale_cache:
        Policies *are* being enforced, but the set is not known to match its
        source: the last fetch failed (whether the set in effect came from
        memory or from a disk cache), or the disk cache that is the configured
        source has outlived ``policy_cache_max_age_seconds``. Staleness is a
        property of the **load**, not of which source the set came from — the
        long-lived agent whose API went down keeps enforcing what it has, and
        this is the state that says so.

    There is no "some policies were dropped" state: a policy that cannot
    be loaded raises :class:`~kyvvu_engine.errors.PolicyLoadError` out of the
    load, so a set is either loaded whole or refused whole.
    """

    enforcing = "enforcing"
    none_configured = "none_configured"
    unavailable = "unavailable"
    stale_cache = "stale_cache"


class StaleCause(str, Enum):
    """Why the set in effect is not known to match its source.

    :class:`PolicyLoadState` says *that* a set is stale; this says why, because
    the remedies differ: a network problem, a policy definition this engine
    refuses, and an engine the platform no longer serves are three different
    fixes, and only the last is ``pip install -U``.

    Values
    ------
    fetch_failed:
        The last fetch did not complete (network, timeout, an HTTP error).
    set_refused:
        The source answered with a set this engine refuses to load
        (:class:`~kyvvu_engine.errors.PolicyLoadError`).
    client_upgrade_required:
        The platform refused this client as too old to serve
        (:class:`~kyvvu_engine.errors.KyvvuClientUpgradeRequired`). The set in
        effect is the last one fetched before that.
    cache_expired:
        The configured disk cache has outlived
        ``policy_cache_max_age_seconds``.
    local_source_unreadable:
        The configured manifest could not be read.
    caller_marked:
        A caller of :meth:`~kyvvu_engine.io.runner.KyvvuRunner.load_policies`
        passed ``stale=True``.
    """

    fetch_failed = "fetch_failed"
    set_refused = "set_refused"
    client_upgrade_required = "client_upgrade_required"
    cache_expired = "cache_expired"
    local_source_unreadable = "local_source_unreadable"
    caller_marked = "caller_marked"


class PolicyLoadReport(BaseModel):
    """The outcome of the most recent policy load, as one legible object.

    ``offered=15, enforcing=0`` is the shape that matters: it says a populated
    policy set produced zero enforcement, which a bare count cannot express.

    Fields
    ------
    state:
        Which :class:`PolicyLoadState` the load ended in.
    offered:
        Number of policies handed to the loader.
    enforcing:
        Number of policies actually loaded and enforced.
    """

    state: PolicyLoadState = PolicyLoadState.unavailable
    offered: int = 0
    enforcing: int = 0


class PolicyStatus(BaseModel):
    """Status of the runner's policy cache.

    Returned by :meth:`~kyvvu_engine.io.runner.KyvvuRunner.policy_status`.

    Fields
    ------
    loaded:
        ``True`` if policies have been loaded at least once.
    last_success:
        Wall-clock time of last successful policy fetch.
    last_attempt:
        Wall-clock time of last fetch attempt (success or failure).
    policy_count:
        Number of active policies in the engine.
    stale:
        ``True`` if the last fetch failed and the cache has exceeded TTL.
    source:
        Where the current policies came from: ``"api"``, ``"local"``,
        ``"disk_cache"``, or ``"none"``.
    last_fetch_at:
        Alias for ``last_success`` (backward compatibility).
    last_fetch_succeeded:
        Whether the most recent fetch attempt succeeded.
    instance_id:
        The runner's instance identifier.
    ttl_remaining_seconds:
        Seconds until the in-memory cache expires and a re-fetch is triggered.
    load_state:
        Which :class:`PolicyLoadState` the last load ended in. This is the
        field that tells "no policies assigned" apart from "fetch failed" and
        from "the source answered with nothing"; ``policy_count`` alone cannot.
    policies_offered:
        How many policies were handed to the loader. Read together with
        ``policy_count``; they differ only transiently, because a
        policy that cannot be loaded refuses the whole load.
    registration_blocked_by:
        Names of the ``agent_registration`` policies whose violation blocked
        the agent's registration when it was last evaluated, at
        ``register_agent()`` or again after a refresh changed the
        registration policies. Empty when it is not blocked.
    registration_blocked:
        Whether the registration is blocked. While it is, every ``step.*``
        evaluation is refused with ``KyvvuBlockedError`` naming those
        policies; task boundaries are not. Cleared by a later evaluation of
        the registration that does not block.
    governed:
        Whether at least one validated policy is in effect.
    stale_cause:
        Why the set in effect is not known to match its source, while it is
        not; ``None`` when it does. ``client_upgrade_required`` is the
        one that means ``pip install -U``.
    client_upgrade:
        What the platform said when it last refused this client as too old,
        or ``None``. Cleared by the next accepted fetch.
    agent_id:
        The agent this runner governs: the platform ``agent_id`` the
        policy set was served for, when the platform is the source and has
        said; otherwise the ``agent_id`` the runner bound to on its first
        evaluation or record; ``None`` before either. With the platform as the
        source this is the ``agent_id`` a caller must send, and any other is
        refused with :class:`~kyvvu_engine.errors.AgentBindingError`.
    applicable_policy_count:
        How many of the loaded policies apply to ``agent_id``: the
        workspace-wide ones plus those naming that agent, counted the way
        ``policy_count`` is. ``None`` while ``agent_id`` is. Equal to
        ``policy_count`` for the agent a set was fetched for; lower means some
        loaded policies never apply to this agent.
    """

    loaded: bool = False
    last_success: datetime | None = None
    last_attempt: datetime | None = None
    policy_count: int = 0
    stale: bool = False
    source: str = "none"
    last_fetch_at: datetime | None = None
    last_fetch_succeeded: bool = False
    instance_id: str = ""
    ttl_remaining_seconds: float = 0.0
    load_state: PolicyLoadState = PolicyLoadState.unavailable
    policies_offered: int = 0
    registration_blocked_by: list[str] = Field(default_factory=list)
    stale_cause: StaleCause | None = None
    client_upgrade: dict[str, Any] | None = None
    agent_id: str | None = None
    applicable_policy_count: int | None = None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def registration_blocked(self) -> bool:
        """Whether the agent's registration is blocked by a policy."""
        return bool(self.registration_blocked_by)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def governed(self) -> bool:
        """Whether the current load state has policies in effect."""
        return self.load_state in (PolicyLoadState.enforcing, PolicyLoadState.stale_cache)


class IncidentRecord(BaseModel):
    """Immutable record of a policy violation.

    Used by the API shim layer to create and persist incidents. The engine
    itself does not create IncidentRecords; that is the API layer's job.

    Fields
    ------
    incident_id:
        Stable UUID string used as a cross-reference before DB ``id`` is set.
    policy_id:
        ID of the violated policy.
    agent_id:
        Agent integer PK or string agent_id.
    environment:
        Environment where the violation occurred.
    severity:
        Inherited from the policy at violation time.
    status:
        Lifecycle state: ``"active"`` | ``"fixed"`` | ``"resolved"``.
    title:
        Short human-readable description.
    description:
        Long-form description.
    details:
        Rule-specific violation payload.
    created_at, updated_at, last_occurrence:
        UTC timestamps.
    log_entry_id:
        ID of the log entry that triggered this incident.
    task_id:
        Execution/task ID where the violation occurred.
    id:
        DB auto-increment PK. ``None`` when not yet persisted.
    """

    model_config = ConfigDict(extra="ignore")

    incident_id: str | None = None
    policy_id: int
    agent_id: int | str
    environment: str
    severity: str
    status: str = "active"
    title: str
    description: str | None = None
    details: dict[str, Any] | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    last_occurrence: datetime | None = None
    log_entry_id: int | None = None
    task_id: str | None = None
    id: int | None = None


class AgentRecord(BaseModel):
    """Minimal agent descriptor for use inside rule functions.

    Mirrors the fields of the Agent ORM model that rule functions access.

    Fields
    ------
    id:
        Integer primary key.
    agent_id:
        Stable string identifier.
    agent_key:
        Human-readable agent slug.
    name:
        Display name.
    environment:
        Deployment environment.
    risk_classification:
        EU AI Act risk tier.
    purpose:
        Free-text purpose description.
    owner_id:
        Owner contact string.
    maintainer_id:
        Maintainer contact string.
    api_key_id:
        FK to the API key used to register the agent.
    declared_tools:
        Allowlist of step names this agent is permitted to invoke.
    """

    model_config = ConfigDict(extra="ignore")

    id: int | None = None
    agent_id: str
    agent_key: str | None = None
    name: str | None = None
    environment: str = "development"
    risk_classification: str | None = None
    purpose: str | None = None
    owner_id: str | None = None
    maintainer_id: str | None = None
    api_key_id: int | None = None
    declared_tools: list[str] | None = None
