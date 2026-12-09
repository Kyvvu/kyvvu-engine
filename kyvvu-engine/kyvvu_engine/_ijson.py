# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""I-JSON (RFC 7493) validation and RFC 8785 canonical JSON. Internal.

Every payload a step carries (``input``, ``output``, ``properties``, ``meta``)
must survive an exact JSON round trip, because it is exported as JSON, hashed
in ``sha256`` redaction mode, and -- from 1.1 -- committed to by a hash chain.
Python values that ``json.dumps`` would quietly mangle are refused instead:
``NaN`` and ``Infinity`` (invalid JSON tokens), integers outside the range an
IEEE-754 double represents exactly, and anything that is not a JSON type at all
(sets, bytes, datetimes, tuples, ``Decimal``, arbitrary objects), which
``default=str`` used to turn into an unrecoverable string.

:func:`to_ijson` is the one walker. :func:`canonical_json_bytes` is the one
canonical encoding (RFC 8785 JCS, via the ``rfc8785`` package). Neither is
public API; the audit chain planned for 1.1 builds on both.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

import rfc8785

#: Largest integer magnitude I-JSON allows (RFC 7493 section 2.2).
MAX_SAFE_INTEGER = 2**53 - 1

# RFC 7493 section 2.1: strings MUST NOT contain surrogate code points (a lone
# surrogate cannot be encoded as UTF-8 at all) or Unicode noncharacters.
_FORBIDDEN_CODE_POINTS = re.compile(
    "[\ud800-\udfff﷐-﷯"
    + "".join(f"{chr(plane * 0x10000 + 0xFFFE)}{chr(plane * 0x10000 + 0xFFFF)}" for plane in range(17))
    + "]"
)

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*")


def _key_path(path: str, key: str) -> str:
    if _IDENTIFIER.fullmatch(key):
        return f"{path}.{key}"
    return f"{path}[{key!r}]"


def _check_string(value: str, path: str) -> str:
    bad = _FORBIDDEN_CODE_POINTS.search(value)
    if bad is not None:
        raise ValueError(
            f"{path}: string contains code point U+{ord(bad.group()):04X} at index {bad.start()}, "
            "which is not I-JSON (surrogates and noncharacters are not allowed)"
        )
    # A str subclass (a str-valued Enum, say) becomes a plain str, so what is
    # stored is exactly what any JSON encoder would write.
    return value if type(value) is str else str.__str__(value)


def to_ijson(value: Any, path: str = "$") -> Any:
    """Return *value* as plain I-JSON data, or raise naming the offending path.

    Accepted, recursively: ``dict`` with ``str`` keys, ``list``, ``str``,
    ``bool``, ``None``, ``int`` with magnitude at most ``2**53 - 1``, and finite
    ``float``. Subclasses of these (an ``OrderedDict``, a str- or int-valued
    ``Enum``) are converted to the base type. Everything else is refused,
    including ``tuple``: convert it to a ``list`` before it reaches the engine.

    Args:
        value: The value to check.
        path: Where *value* sits, used as the prefix of an error message (for
            example ``"input"`` yields ``"input.items[2]: ..."``).

    Returns:
        A copy of *value* built only from the exact types above.

    Raises:
        ValueError: If any value under *value* is not I-JSON. The message
            starts with the path of the first offending value.
    """
    if value is None or value is True or value is False:
        return value
    if isinstance(value, str):
        return _check_string(value, path)
    if isinstance(value, bool):  # a bool subclass cannot exist, but be exact
        return bool(value)
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError(
                f"{path}: int {int(value)} is outside the I-JSON range "
                f"[-(2**53 - 1), 2**53 - 1]; send it as a string"
            )
        return value if type(value) is int else int(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            name = "NaN" if math.isnan(value) else ("Infinity" if value > 0 else "-Infinity")
            raise ValueError(f"{path}: float {name} is not I-JSON (NaN and Infinity have no JSON form)")
        return value if type(value) is float else float(value)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(f"{path}: key {key!r} ({type(key).__name__}) is not I-JSON; object keys must be strings")
            child = _key_path(path, key)
            out[_check_string(key, child)] = to_ijson(item, child)
        return out
    if isinstance(value, list):
        return [to_ijson(item, f"{path}[{index}]") for index, item in enumerate(value)]
    hint = "; convert it to a list" if isinstance(value, (tuple, set, frozenset)) else ""
    raise ValueError(
        f"{path}: {type(value).__name__} is not I-JSON (allowed: dict, list, str, int, float, bool, None){hint}"
    )


def canonical_json_bytes(value: Any) -> bytes:
    """Encode *value* as RFC 8785 (JCS) canonical JSON, UTF-8.

    The value is checked with :func:`to_ijson` first, so a non-I-JSON value
    raises ``ValueError`` naming its path rather than an encoder error.

    Args:
        value: I-JSON data.

    Returns:
        The canonical UTF-8 bytes: sorted keys (by UTF-16 code units), no
        insignificant whitespace, ECMAScript number formatting.
    """
    return rfc8785.dumps(to_ijson(value))


def dumps_ijson(value: Any, **kwargs: Any) -> str:
    """Serialise *value* as strict JSON after checking it with :func:`to_ijson`.

    ``json.dumps(..., allow_nan=False)`` alone still writes a tuple as an
    array, an integer beyond 2**53 exactly, and a lone surrogate as an escape
    no I-JSON reader accepts. Every exporter serialises through this, so what
    reaches a sink is exactly what the audit chain planned for 1.1 can hash.

    Args:
        value: The record to serialise.
        **kwargs: Passed to ``json.dumps`` (for example ``indent``).

    Returns:
        The JSON text.

    Raises:
        ValueError: If any value under *value* is not I-JSON.
    """
    return json.dumps(to_ijson(value), allow_nan=False, **kwargs)
