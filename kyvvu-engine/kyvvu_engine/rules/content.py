# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Domain policy rules (step_execution enforcement point)."""
from __future__ import annotations

import re
from typing import Any

from kyvvu_engine.rules._context import RuleContext
from kyvvu_engine.rules._helpers import _get_prop
from kyvvu_engine.rules._registry import PolicyRule
from kyvvu_engine.schemas import _KIND_ENUM
from kyvvu_engine.views import RuleView

_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")
_IPV4_LIKE = re.compile(r"^[0-9.]+$")
_AUTHORITY_END = re.compile(r"[/?#]")
_BAD_AUTHORITY_CHARS = re.compile(r"[\\\s\x00-\x1f\x7f]")


def _normalise_host(value: str) -> str | None:
    """Reduce a URL or a bare host to a lower-case DNS name, or ``None``.

    One function for both forms, so a bare host and the same host inside a URL
    are judged identically. ``None`` means the value is not acceptable and the
    caller must treat it as a violation (fail closed).

    A value containing ``://`` is a URL: its authority (between ``://`` and the
    first ``/``, ``?`` or ``#``) must hold no backslash, whitespace or control
    character and at most one ``@``. A browser reads a backslash as a path
    separator for http(s) while Python's ``urlparse`` does not, so such an
    authority names a different host to each. A bare value is treated as
    ``//host``. The host is what follows the last ``@``; one trailing dot and
    any port are removed, and what remains must be a plain DNS name
    (letters, digits, hyphens, dots; ``xn--`` labels included). IPv6 literals
    and anything else fail the pattern.
    """
    rest = value.split("://", 1)[1] if "://" in value else value
    authority = _AUTHORITY_END.split(rest, maxsplit=1)[0]
    if _BAD_AUTHORITY_CHARS.search(authority) or authority.count("@") > 1:
        return None
    host = authority.rsplit("@", 1)[-1]
    if host.startswith("["):  # IPv6 literal: never a DNS name
        literal, closed, tail = host.partition("]")
        if not closed or (tail and not (tail.startswith(":") and tail[1:].isdigit())):
            return None
        return (literal + "]").lower()
    if ":" in host:
        host, port = host.rsplit(":", 1)
        if port and not port.isdigit():
            return None
    host = host.lower()
    if host.endswith("."):
        host = host[:-1]
    if not host.isascii() or not _HOST_RE.match(host):
        return None
    return host


@PolicyRule.register(
    name="domain_allowlist",
    description=(
        "Steps of the listed kinds must have a target host (properties.target.host) "
        "in the declared allowlist. A listed step with an absent, empty or blank host is "
        "a violation; steps of other types are not evaluated. A host is allowed when it "
        "equals a listed domain or is a subdomain of one. A URL and a bare host are "
        "normalised the same way: lower-cased, port, path and one trailing dot removed, "
        "the host taken after the last '@'. A value that is not a plain DNS name "
        "(backslash, whitespace, control characters, several '@', IPv6 literal, unicode) "
        "is a violation. A raw IP is allowed only if it is listed verbatim."
    ),
    params_schema={
        "allowed_domains": {"type": "array", "required": True, "description": "Permitted domain names"},
        "target_kinds": {
            "type": "array",
            "items": {"type": "string", "enum": _KIND_ENUM},
            "required": True,
            "description": "Kinds the allowlist applies to (e.g. ['step.resource'])",
        },
    },
    example_params={
        "allowed_domains": ["api.openai.com", "api.example.com"],
        "target_kinds": ["step.resource"],
    },
    enforcement_points=["step_execution"],
)
def check_domain_allowlist(data: RuleView, params: dict[str, Any], context: RuleContext) -> bool:
    """Return False if an in-scope step's target host is missing or not allowed.

    Steps whose ``kind`` is not in ``target_kinds`` are not evaluated.
    For an in-scope step an absent, empty or whitespace host is a violation, so a
    destination passed in a parameter the template does not read cannot slip
    through. A non-string host is coerced with ``str()``.
    """
    if data.kind not in params["target_kinds"]:
        return True
    allowed = params.get("allowed_domains", [])
    if not allowed:
        return True
    raw = _get_prop(data.properties, "target.host")
    if raw is None:
        context.last_violation_details = {"host": None}
        return False
    host = str(raw).strip()
    if not host:
        context.last_violation_details = {"host": host}
        return False
    hostname = _normalise_host(host)
    if hostname is None:
        context.last_violation_details = {"host": host}
        return False
    ip_like = hostname.startswith("[") or _IPV4_LIKE.match(hostname) is not None
    for entry in allowed:
        domain = _normalise_host(str(entry))
        if domain is None:
            continue
        if hostname == domain:
            return True
        domain_is_ip = domain.startswith("[") or _IPV4_LIKE.match(domain) is not None
        if not ip_like and not domain_is_ip and hostname.endswith("." + domain):
            return True
    context.last_violation_details = {"host": hostname}
    return False
