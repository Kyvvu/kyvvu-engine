# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Identifier grammar for the fields a step is keyed by. Internal.

``task_id``, ``action_id`` and ``agent_id`` become part of hashed and signed
data, of lock keys and of storage keys once the 1.1 audit chain lands, so 1.0
refuses anything 1.1 would have to refuse. ``step_name`` and ``aag_version``
are hashed too, and are constrained to what can be shown and compared safely.

The ``*_PATTERN`` strings are the grammar. They are plain module constants so
that first-party code, which may import only ``kyvvu_engine.__all__`` (the decorator integration,
kyvvu-claude, the API), can keep a verbatim copy; tests pin every copy to
these values. Match with ``re.fullmatch``: ``$`` alone accepts a trailing
newline.

Rules:

- ``task_id`` and ``parent_task_id``: :data:`TASK_ID_PATTERN`, 1-100 characters.
- ``action_id``: :data:`ACTION_ID_PATTERN`, 1-255 characters.
- ``agent_id``: :data:`AGENT_ID_PATTERN`, 0-255 characters. Empty is still
  accepted because an offline, unregistered runner records ``""``.
- ``step_name``: any I-JSON string of 1-255 characters with no control
  characters (U+0000-U+001F, U+007F-U+009F).
- ``aag_version``: :data:`AAG_VERSION_PATTERN`, 1-64 characters.
"""

from __future__ import annotations

import re

from kyvvu_engine._ijson import _FORBIDDEN_CODE_POINTS

#: ``task_id`` and ``parent_task_id``.
TASK_ID_PATTERN = r"^[A-Za-z0-9._:-]{1,100}$"
#: ``action_id``.
ACTION_ID_PATTERN = r"^[A-Za-z0-9._:-]{1,255}$"
#: ``agent_id``. May be empty (offline, unregistered runner).
AGENT_ID_PATTERN = r"^[A-Za-z0-9._:-]{0,255}$"
#: ``aag_version``.
AAG_VERSION_PATTERN = r"^[A-Za-z0-9.+-]{1,64}$"
#: Characters ``step_name`` must not contain (C0, DEL and C1 controls).
STEP_NAME_FORBIDDEN_PATTERN = r"[\x00-\x1f\x7f-\x9f]"
#: Maximum ``step_name`` length, in characters (code points).
STEP_NAME_MAX_LENGTH = 255

_TASK_ID = re.compile(TASK_ID_PATTERN)
_ACTION_ID = re.compile(ACTION_ID_PATTERN)
_AGENT_ID = re.compile(AGENT_ID_PATTERN)
_AAG_VERSION = re.compile(AAG_VERSION_PATTERN)
_STEP_NAME_FORBIDDEN = re.compile(STEP_NAME_FORBIDDEN_PATTERN)

_ID_RULE = "use letters, digits and . _ : - only"


def _refuse(field: str, value: object, rule: str) -> ValueError:
    return ValueError(f"{field} {value!r}: {rule}")


def _check(pattern: re.Pattern[str], field: str, value: object, rule: str) -> str:
    # fullmatch, not match: ``$`` alone would accept a trailing newline.
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise _refuse(field, value, rule)
    return value


def check_task_id(value: object, field: str = "task_id") -> str:
    """Return *value* if it is a valid ``task_id`` (or ``parent_task_id``).

    Raises:
        ValueError: Naming the field and the rule.
    """
    return _check(_TASK_ID, field, value, f"{_ID_RULE} (1-100 characters)")


def check_action_id(value: object, field: str = "action_id") -> str:
    """Return *value* if it is a valid ``action_id``.

    Raises:
        ValueError: Naming the field and the rule.
    """
    return _check(_ACTION_ID, field, value, f"{_ID_RULE} (1-255 characters)")


def check_agent_id(value: object, field: str = "agent_id") -> str:
    """Return *value* if it is a valid ``agent_id`` (empty is allowed).

    Raises:
        ValueError: Naming the field and the rule.
    """
    return _check(_AGENT_ID, field, value, f"{_ID_RULE} (0-255 characters)")


def check_aag_version(value: object, field: str = "aag_version") -> str:
    """Return *value* if it is a valid ``aag_version``.

    Raises:
        ValueError: Naming the field and the rule.
    """
    return _check(_AAG_VERSION, field, value, "use letters, digits and . + - only (1-64 characters)")


def check_step_name(value: object, field: str = "step_name") -> str:
    """Return *value* if it is a valid ``step_name``.

    Raises:
        ValueError: Naming the field and the rule.
    """
    rule = (
        f"must be 1-{STEP_NAME_MAX_LENGTH} characters of I-JSON text with no control "
        "characters (U+0000-U+001F, U+007F-U+009F)"
    )
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= STEP_NAME_MAX_LENGTH
        or _STEP_NAME_FORBIDDEN.search(value) is not None
        or _FORBIDDEN_CODE_POINTS.search(value) is not None
    ):
        raise _refuse(field, value, rule)
    return value
