# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Coerce framework-captured values and identifiers for I-JSON behaviors.

The engine's ``Behavior`` accepts only I-JSON (RFC 7493) in ``input``,
``output``, ``properties`` and ``meta``, and raises on anything else. Values the
decorator integration *captures* -- a decorated function's arguments and return value, a
framework callback's inputs and outputs, a template's extracted properties --
are not the caller's to fix, and recording them must never fail the host's
call. So every capture path converts them here, deterministically, before a
``Behavior`` sees them:

=========================================  ===================================
Value                                      Recorded as
=========================================  ===================================
``tuple``, ``list``                        list
``set``, ``frozenset``                     list, sorted by ``repr`` of items
``dict`` / mapping with non-``str`` keys   object with ``str(key)`` keys
``datetime``, ``date``, ``time``           ``isoformat()`` string
``Decimal``, ``UUID``                      ``str()``
``float`` NaN / +Inf / -Inf                ``"NaN"`` / ``"Infinity"`` / ``"-Infinity"``
``int`` beyond +-(2**53 - 1)               decimal string
``bytes``, ``bytearray``, ``memoryview``   marker string ``"<bytes len=N>"``
``Enum``                                   its coerced ``value``
NumPy scalar                               its coerced ``.item()``
pydantic model                             its coerced ``model_dump()``
string with a surrogate / noncharacter     that code point replaced by U+FFFD
anything else                              ``repr()``, truncated
=========================================  ===================================

Bytes are recorded as a length marker, not their content: audit records are
not a channel for binary payloads, and the marker is what the decorator always
recorded.

Identifiers follow the same split. A ``step_name`` derived from a function or
tool name is normalised by :func:`capture_step_name`, and a framework-supplied
id that is not a valid ``task_id`` / ``action_id`` is mapped by
:func:`compliant_task_id` / :func:`compliant_action_id`, so neither can fail
the host's call. A ``task_id`` the caller passes to
:meth:`kyvvu.Kyvvu.start_task` is refused instead.

Values a caller supplies *explicitly* as ``properties`` or ``meta`` are not
coerced: policies read properties, so a silent conversion could change a
decision. Those values are validated by :class:`~kyvvu_engine.Behavior`.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import math
import re
import uuid
from collections.abc import Callable
from decimal import Decimal
from enum import Enum
from typing import Any

from kyvvu_engine._identifiers import (
    STEP_NAME_FORBIDDEN_PATTERN,
    STEP_NAME_MAX_LENGTH,
    check_action_id,
    check_task_id,
)
from kyvvu_engine._ijson import _FORBIDDEN_CODE_POINTS, MAX_SAFE_INTEGER

#: Default maximum captured string length when truncation is enabled.
MAX_STRING_LENGTH = 2000
#: Default maximum captured list or tuple items when truncation is enabled.
MAX_COLLECTION_ITEMS = 50
#: Default maximum captured dictionary entries when truncation is enabled.
MAX_DICT_ITEMS = 50
#: Default maximum captured nesting depth when truncation is enabled.
MAX_RECURSION_DEPTH = 5
#: Default maximum fallback ``repr()`` length.
MAX_REPR_LENGTH = 500

#: Depth at which an untruncated capture stops descending (cycle guard).
_MAX_UNTRUNCATED_DEPTH = 64


def _string(value: str, *, truncate: bool, max_string_length: int) -> str:
    text = str.__str__(value) if type(value) is not str else value
    text = _FORBIDDEN_CODE_POINTS.sub("�", text)
    if truncate and len(text) > max_string_length:
        return text[:max_string_length] + "…"
    return text


def _repr(value: Any, *, max_repr_length: int) -> str:
    try:
        text = repr(value)
    except Exception:
        return f"<{type(value).__name__}>"
    return _string(text[:max_repr_length], truncate=False, max_string_length=max_repr_length)


def to_ijson_capture(
    value: Any,
    *,
    truncate: bool = False,
    max_string_length: int = MAX_STRING_LENGTH,
    max_collection_items: int = MAX_COLLECTION_ITEMS,
    max_dict_items: int = MAX_DICT_ITEMS,
    max_recursion_depth: int = MAX_RECURSION_DEPTH,
    max_repr_length: int = MAX_REPR_LENGTH,
) -> Any:
    """Return *value* as I-JSON data. Never raises.

    Args:
        value: Any Python value captured from the host.
        truncate: Cut long strings, collections and deep nesting with markers.
            When false, only the fallback representation and a 64-level cycle
            guard are limited.
        max_string_length: Maximum string length when ``truncate`` is true.
        max_collection_items: Maximum list, tuple or set items when truncated.
        max_dict_items: Maximum dictionary entries when truncated.
        max_recursion_depth: Maximum nesting depth when truncated.
        max_repr_length: Maximum fallback ``repr()`` length in either mode.

    Returns:
        A value built only from ``dict`` (``str`` keys), ``list``, ``str``,
        ``bool``, ``None``, ``int`` within +-(2**53 - 1) and finite ``float``.
    """
    limit = max_recursion_depth if truncate else _MAX_UNTRUNCATED_DEPTH

    def convert(item: Any, depth: int) -> Any:
        if depth > limit:
            return type(item).__name__
        if item is None or item is True or item is False:
            return item
        if isinstance(item, str):
            return _string(item, truncate=truncate, max_string_length=max_string_length)
        if isinstance(item, Enum):
            return convert(item.value, depth + 1)
        if isinstance(item, bool):
            return bool(item)
        if isinstance(item, int):
            return int(item) if abs(item) <= MAX_SAFE_INTEGER else str(int(item))
        if isinstance(item, float):
            if math.isnan(item):
                return "NaN"
            if math.isinf(item):
                return "Infinity" if item > 0 else "-Infinity"
            return float(item)
        if isinstance(item, (bytes, bytearray, memoryview)):
            return f"<bytes len={len(item)}>"
        if isinstance(item, (_dt.datetime, _dt.date, _dt.time)):
            return item.isoformat()
        if isinstance(item, (Decimal, uuid.UUID)):
            return str(item)
        if isinstance(item, dict):
            items = list(item.items())
            out: dict[str, Any] = {}
            for key, child in items[:max_dict_items] if truncate else items:
                text_key = _string(
                    key if isinstance(key, str) else str(key), truncate=False, max_string_length=max_string_length,
                )
                out[text_key] = convert(child, depth + 1)
            if truncate and len(items) > max_dict_items:
                out["__truncated__"] = f"{len(items)} keys total"
            return out
        if isinstance(item, (set, frozenset)):
            item = sorted(item, key=lambda member: _repr(member, max_repr_length=max_repr_length))
        if isinstance(item, (list, tuple)):
            seq = list(item)
            kept = seq[:max_collection_items] if truncate else seq
            result = [convert(child, depth + 1) for child in kept]
            if truncate and len(seq) > max_collection_items:
                result.append(f"… ({len(seq)} total)")
            return result
        if type(item).__module__ == "numpy" and callable(getattr(item, "item", None)):
            try:
                return convert(item.item(), depth + 1)
            except Exception:
                return _repr(item, max_repr_length=max_repr_length)
        if callable(getattr(item, "model_dump", None)):
            try:
                return convert(item.model_dump(), depth + 1)
            except Exception:
                return _repr(item, max_repr_length=max_repr_length)
        return _repr(item, max_repr_length=max_repr_length)

    return convert(value, 0)


def capture_dict(value: dict[str, Any] | None) -> dict[str, Any] | None:
    """Coerce a captured payload dict (``input`` / ``output``); ``None`` stays ``None``."""
    if value is None:
        return None
    coerced = to_ijson_capture(value)
    return coerced if isinstance(coerced, dict) else {"value": coerced}


_STEP_NAME_CONTROL = re.compile(STEP_NAME_FORBIDDEN_PATTERN)

#: Prefix of an identifier mapped by :func:`compliant_task_id`.
MAPPED_ID_PREFIX = "x-"


def capture_step_name(value: Any, fallback: str = "unnamed") -> str:
    """Return a valid ``step_name`` derived from a framework-supplied name.

    Control characters (U+0000-U+001F, U+007F-U+009F), surrogates and
    noncharacters are replaced by U+FFFD; a name longer than 255 characters is
    cut to 254 and ends in ``"…"``; an empty name becomes *fallback*. The same
    input always gives the same output, and a valid name is returned unchanged.

    Args:
        value: A function, tool or node name (anything; non-strings use ``str()``).
        fallback: The name used when *value* is empty.

    Returns:
        A ``step_name`` the engine accepts.
    """
    text = value if isinstance(value, str) else str(value)
    text = _FORBIDDEN_CODE_POINTS.sub("\ufffd", str.__str__(text))
    text = _STEP_NAME_CONTROL.sub("\ufffd", text)
    if len(text) > STEP_NAME_MAX_LENGTH:
        text = text[: STEP_NAME_MAX_LENGTH - 1] + "\u2026"
    return text or fallback


def _compliant(raw: Any, check: Callable[[object], str]) -> str:
    text = raw if isinstance(raw, str) else str(raw)
    try:
        return check(text)
    except ValueError:
        digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        return MAPPED_ID_PREFIX + digest[:32]


def compliant_task_id(raw: Any) -> str:
    """Map a framework-supplied id to a valid ``task_id``, deterministically.

    A valid id is returned unchanged. Anything else (a LangGraph thread id
    with a ``/``, an over-long run id, ...) becomes ``"x-"`` followed by the
    first 32 hex digits of the SHA-256 of its UTF-8 text. Never raises; keep the
    raw value in ``properties`` where it carries meaning.

    Args:
        raw: The framework's identifier (non-strings use ``str()``).

    Returns:
        A ``task_id`` the engine accepts.
    """
    return _compliant(raw, check_task_id)


def compliant_action_id(raw: Any) -> str:
    """Map a framework-supplied id to a valid ``action_id``, like :func:`compliant_task_id`."""
    return _compliant(raw, check_action_id)
