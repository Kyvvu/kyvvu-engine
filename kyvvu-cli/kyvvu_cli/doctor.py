# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""``kyvvu doctor`` — one command that says why nothing is being enforced.

Revives the original diagnostic design, which specified this command in 2026-06 and was closed without
one being written. Its check list was right and is kept intact: API reachable,
API key valid, engine/decorator integration versions compatible, Python version, ``.env``
present, registration cache status.

What the original diagnostic design could not have had
----------------------------
**How many policies are in effect, and why that number.** Until policy load reporting there was
no way to tell "nothing is assigned" from "the fetch failed"; both report zero
policies and both allow every step. :class:`~kyvvu_engine.schemas.PolicyLoadState`
is that distinction, and the policy check below reads it rather than
recomputing anything: ``load_state`` and ``policies_offered`` against
``policy_count``. A policy set containing a policy that cannot be loaded is
not a state at all: loading raises
:class:`~kyvvu_engine.errors.PolicyLoadError`, and the check fails naming every
policy and reason. For a governance product that line is the whole diagnosis;
everything else in this file is context for it.

Why this sits beside ``kyvvu whoami`` rather than replacing it
--------------------------------------------------------------
Two different contracts, and merging them would break one of them.

``whoami`` is an identity readout. It requires a CLI session and exits 1
without one, its output is five stable lines that a script can grep, and it
answers "who am I, and what would an agent in *this shell* do".

``doctor`` is a diagnostic. The single most common thing wrong is "I am not
logged in", so it must run with no credentials at all; it must not stop at the
first failure, because the interesting output is usually the check *after* the
one that failed; and it exits non-zero when something is actually broken, which
is what makes it usable in a support reply or a CI step.

Absorbing one into the other would mean either ``whoami`` growing a multi-check
report — breaking the stable output — or ``doctor`` inheriting ``whoami``'s
hard exit on a missing session, which defeats the reason to run it. They share
the derivations (:func:`~kyvvu_cli.auth._log_location_line` and its sibling),
not the command.

``doctor`` can also answer something ``whoami`` deliberately refuses to:
``whoami`` reads only the shell's ``KV_*``, so with no ``KV_AGENT_KEY`` it
cannot resolve the trace sink and says so rather than guessing. ``doctor`` runs
in the user's project and takes ``--agent-key``, so when the agent key is
available it resolves the sink for real and, with credentials, asks the
platform what that agent's policy set actually is.

Google Python Style Guide: https://google.github.io/styleguide/pyguide.html
"""
from __future__ import annotations

import ast
import asyncio
import contextlib
import io
import json as json_module
import logging
import os
import platform
import re
import sys
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, Optional

import httpx
import typer

from kyvvu_cli import exit_codes
from kyvvu_cli.project_environment import project_settings_env

# The minimum Python this package supports. Mirrors ``requires-python`` in
# kyvvu-sdk/pyproject.toml; ``tests/cli/test_doctor.py`` asserts the two agree,
# so this constant cannot drift from the packaging metadata unnoticed.
MINIMUM_PYTHON = (3, 11)

# The enforcement point that governs a *running* agent.
STEP_EXECUTION = "step_execution"


class Status(str, Enum):
    """How a single check came out.

    Values
    ------
    ok:
        The thing being checked is working.
    warn:
        Not broken, but it will surprise someone. A configuration that
        enforces nothing is a ``warn`` and not an ``ok``.
    fail:
        Broken. Any ``fail`` makes the command exit non-zero.
    info:
        Nothing to judge — a version number, or a check that does not apply to
        this configuration. Never affects the exit code.
    """

    ok = "ok"
    warn = "warn"
    fail = "fail"
    info = "info"


_MARKS: Dict[Status, str] = {
    Status.ok: "✓",
    Status.warn: "!",
    Status.fail: "✗",
    Status.info: "•",
}


@dataclass
class Check:
    """One diagnostic line.

    Attributes:
        name: Short label, left-aligned in the report.
        status: How it came out.
        detail: What was actually found. One line.
        remedy: What to do about it. Empty when there is nothing to do.
        extra: Additional lines printed indented under the check — used by the
            policy check to list each problem of a refused policy set.
        data: Machine-readable payload for ``--json``.
    """

    name: str
    status: Status
    detail: str
    remedy: str = ""
    extra: List[str] = field(default_factory=list)
    data: Dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------


def check_python() -> Check:
    """Check the running interpreter against the decorator integration's minimum.

    Returns:
        The check result.
    """
    current = sys.version_info[:3]
    minimum = ".".join(str(part) for part in MINIMUM_PYTHON)
    running = ".".join(str(part) for part in current)
    if current[:2] < MINIMUM_PYTHON:
        return Check(
            name="Python",
            status=Status.fail,
            detail=f"{running} ({platform.python_implementation()}) — kyvvu needs >= {minimum}",
            remedy=f"Run kyvvu on Python {minimum} or newer.",
            data={"version": running, "minimum": minimum},
        )
    return Check(
        name="Python",
        status=Status.ok,
        detail=f"{running} ({platform.python_implementation()}), minimum {minimum}",
        data={"version": running, "minimum": minimum},
    )


def _installed_version(distribution: str) -> Optional[str]:
    """Return an installed distribution's version, or None when absent.

    Args:
        distribution: Distribution name as published, e.g. ``"kyvvu-engine"``.

    Returns:
        The version string, or None.
    """
    from importlib.metadata import PackageNotFoundError, version

    try:
        return version(distribution)
    except PackageNotFoundError:
        return None


# One PEP 508 requirement line, split into distribution name and the rest.
# Metadata writes these with no whitespace (``kyvvu-engine<1.0.0,>=0.10.0``),
# so splitting on a space finds the whole line and reports "no declared range",
# which is a silent downgrade of the check rather than a visible failure.
_REQUIREMENT_RE = re.compile(r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?P<rest>.*)$")


def _declared_engine_requirement() -> Optional[str]:
    """Return the CLI's declared version range for ``kyvvu-engine``.

    Read from the installed distribution's own metadata rather than restated
    here, so the check can never assert a range the package does not declare.

    Returns:
        The specifier (e.g. ``"<1.0.0,>=0.10.0"``), or None when it cannot be
        determined.
    """
    from importlib.metadata import PackageNotFoundError, requires

    try:
        declared = requires("kyvvu-cli") or []
    except PackageNotFoundError:
        return None
    for raw in declared:
        # Drop an environment marker (``; extra == "dev"``) before anything
        # else: it can contain the distribution name and would otherwise match.
        requirement = raw.split(";", 1)[0]
        match = _REQUIREMENT_RE.match(requirement)
        if match is None:
            continue
        if match.group("name").strip().lower().replace("_", "-") != "kyvvu-engine":
            continue
        specifier = match.group("rest").strip()
        # An extras marker, if any, sits between the name and the specifier.
        if specifier.startswith("["):
            specifier = specifier.partition("]")[2].strip()
        if specifier.startswith("(") and specifier.endswith(")"):
            specifier = specifier[1:-1].strip()
        return specifier or None
    return None


# One clause of the ranges this CLI declares for its siblings: an ordered
# comparison against a plain release number (``>=0.13.0``, ``<1.0.0``).
_SIMPLE_CLAUSE_RE = re.compile(r"^(?P<op>>=|<=|>|<)\s*(?P<version>\d+(?:\.\d+)*)$")
_RELEASE_RE = re.compile(r"^\d+(?:\.\d+)*$")


def _release_tuple(version: str, width: int) -> tuple[int, ...]:
    """Return a release number as an integer tuple padded with zeros to ``width``.

    PEP 440 compares release segments as if the shorter one were padded with
    zeros, so ``1.0`` and ``1.0.0`` are equal.

    Args:
        version: A plain release number such as ``"0.13.0"``.
        width: The length to pad to.

    Returns:
        The padded tuple.
    """
    parts = [int(part) for part in version.split(".")]
    return tuple(parts + [0] * (width - len(parts)))


def _satisfies_simple_range(version: str, requirement: str) -> Optional[bool]:
    """Decide whether ``version`` satisfies ``requirement``, for the simple case.

    Covers exactly the PEP 440 subset this decorator integration declares for ``kyvvu-engine``:
    comma-separated ``>=``, ``>``, ``<=`` and ``<`` clauses against plain
    release numbers, checked against an installed version that is itself a
    plain release number. For that subset PEP 440 comparison is zero-padded
    tuple comparison, so the answer is exact. Anything else -- ``==``, ``~=``,
    wildcards, a pre-release, dev, post or local version, an epoch -- returns
    None, and the caller says "not verified" rather than guess: pre-release
    ordering is where a home-grown comparator starts lying.

    Args:
        version: The installed version, e.g. ``"0.13.0"``.
        requirement: The declared specifier, e.g. ``"<1.0.0,>=0.13.0"``.

    Returns:
        True or False when the answer is certain, None when it is not.
    """
    if not _RELEASE_RE.match(version.strip()):
        return None
    clauses = [clause.strip() for clause in requirement.split(",")]
    if not clauses or any(not clause for clause in clauses):
        return None
    parsed = []
    for clause in clauses:
        match = _SIMPLE_CLAUSE_RE.match(clause)
        if match is None:
            return None
        parsed.append((match.group("op"), match.group("version")))
    for op, bound in parsed:
        width = max(len(version.split(".")), len(bound.split(".")))
        have = _release_tuple(version.strip(), width)
        want = _release_tuple(bound, width)
        if op == ">=" and not have >= want:
            return False
        if op == ">" and not have > want:
            return False
        if op == "<=" and not have <= want:
            return False
        if op == "<" and not have < want:
            return False
    return True


def check_versions(distributions: Optional[Mapping[str, str]] = None) -> Check:
    """Check that the installed engine satisfies what this CLI declares.

    The range the CLI actually declares (``>=X,<Y`` on release numbers) is
    compared by :func:`_satisfies_simple_range`, so a clean install -- which
    has no ``packaging`` -- still gets a real answer. Anything outside
    that subset falls back to ``packaging`` when it is installed, and degrades
    to ``info`` rather than guessing when it is not.

    Returns:
        The check result.
    """
    cli = _installed_version("kyvvu-cli")
    engine = distributions.get("kyvvu-engine") if distributions is not None else _installed_version("kyvvu-engine")
    decorator = distributions.get("kyvvu") if distributions is not None else _installed_version("kyvvu")
    data: Dict[str, Any] = {"kyvvu-cli": cli, "kyvvu_engine": engine}
    if decorator is not None:
        data["kyvvu"] = decorator
    versions = ", ".join(
        f"{name} {version}" if version is not None else f"{name} is not installed"
        for name, version in (("kyvvu-cli", cli), ("kyvvu-engine", engine), ("kyvvu", decorator))
    )
    if engine is None:
        return Check(
            name="Versions",
            status=Status.fail,
            detail=versions,
            remedy="pip install 'kyvvu-engine'",
            data=data,
        )

    requirement = _declared_engine_requirement()
    data["declared"] = requirement
    if requirement is None:
        return Check(
            name="Versions",
            status=Status.info,
            detail=f"{versions} (no declared range found)",
            data=data,
        )

    simple = _satisfies_simple_range(engine, requirement)
    if simple is not None:
        compatible = simple
    else:
        try:
            from packaging.specifiers import SpecifierSet
            from packaging.version import Version
        except ImportError:
            return Check(
                name="Versions",
                status=Status.info,
                detail=(
                    f"{versions}; "
                    f"declared {requirement} — not verified (packaging not installed)"
                ),
                data=data,
            )

        try:
            compatible = Version(engine) in SpecifierSet(requirement)
        except Exception:  # noqa: BLE001 - a malformed version must not crash doctor
            return Check(
                name="Versions",
                status=Status.info,
                detail=f"{versions}; declared {requirement}",
                data=data,
            )

    data["compatible"] = compatible
    if not compatible:
        return Check(
            name="Versions",
            status=Status.fail,
            detail=f"{versions}; kyvvu-cli needs kyvvu-engine{requirement}, found {engine}",
            remedy=f"pip install -U 'kyvvu-engine{requirement}'",
            data=data,
        )
    return Check(
        name="Versions",
        status=Status.ok,
        detail=f"{versions} (satisfies {requirement})",
        data=data,
    )


def check_serve() -> Check:
    """Exercise the optional serve stack with a local, in-process request."""
    try:
        import fastapi  # noqa: F401 - optional serve dependency
        import uvicorn  # noqa: F401 - optional serve dependency
    except ModuleNotFoundError as exc:
        if exc.name not in {"fastapi", "uvicorn"}:
            return _serve_failure(exc)
        return Check(name="Serve stack", status=Status.info, detail="serve extra is not installed")
    except Exception as exc:
        return _serve_failure(exc)

    async def probe() -> None:
        from kyvvu_engine.serve.app import create_app

        with _engine_notices_silenced():
            app = create_app(
                policies=[], policy_file="", api_url="", api_key="", agent_key="",
                log_location="none", incident_location="none", sweep_enabled=False,
            )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://kyvvu-serve",
        ) as client:
            response = await client.get("/health")
            response.raise_for_status()

    try:
        asyncio.run(probe())
    except (Exception, SystemExit) as exc:
        return _serve_failure(exc)
    return Check(name="Serve stack", status=Status.ok, detail="in-process GET /health succeeded (200)")


def _serve_failure(exc: BaseException) -> Check:
    """Keep serve import, construction and request failures in one report format."""
    return Check(
        name="Serve stack", status=Status.fail,
        detail=f"{type(exc).__name__}: {exc}",
        remedy="Reinstall a compatible serve stack: pip install -U 'kyvvu-engine[serve]'.",
    )


def check_dotenv(project_dir: Path) -> Check:
    """Check for a ``.env`` in the project directory and what it configures.

    The engine loads ``.env`` from the current working directory at import
    time, so which keys it defines decides what an agent run here would do.

    Args:
        project_dir: Directory to look in.

    Returns:
        The check result.
    """
    path = project_dir / ".env"
    if not path.exists():
        return Check(
            name=".env",
            status=Status.info,
            detail=f"no .env in {project_dir} — configuration comes from the environment only",
            data={"path": str(path), "present": False, "keys": []},
        )
    from kyvvu_engine.io.settings import _read_dotenv

    try:
        keys = list(_read_dotenv(path))
    except OSError as exc:
        return Check(
            name=".env",
            status=Status.warn,
            detail=f"{path} exists but could not be read: {exc}",
            remedy="Fix the file's permissions, or delete it.",
            data={"path": str(path), "present": True, "keys": []},
        )
    return Check(
        name=".env",
        status=Status.ok,
        detail=(
            f"{path} defines {len(keys)} KV_* key(s)"
            + (f": {', '.join(sorted(keys))}" if keys else "")
        ),
        data={"path": str(path), "present": True, "keys": sorted(keys)},
    )


def _platform_configured(
    api_url: Optional[str] = None, *, project_env: Mapping[str, str] | None = None,
) -> bool:
    """Whether credentials or an explicit URL opt into platform diagnostics."""
    from kyvvu_cli.config import get_cli_auth

    env = os.environ if project_env is None else project_env
    return bool(api_url or env.get("KV_API_URL") or env.get("KV_API_KEY") or get_cli_auth().get("api_key"))


def check_api(api_url: str, timeout: float = 10.0) -> Check:
    """Check that the platform API answers.

    Uses the unauthenticated ``/ping`` route so this reports reachability
    separately from credential validity — "the API is down" and "my key is
    wrong" need different fixes and must not collapse into one line.

    Args:
        api_url: Base URL to probe.
        timeout: Per-request timeout in seconds.

    Returns:
        The check result.
    """
    data: Dict[str, Any] = {"api_url": api_url}
    try:
        with httpx.Client(base_url=api_url, timeout=timeout) as client:
            response = client.get("/ping")
    except httpx.TimeoutException:
        return Check(
            name="API",
            status=Status.fail,
            detail=f"{api_url} timed out after {timeout:g}s",
            remedy="Check your network, KV_API_URL, and any proxy.",
            data={**data, "reachable": False},
        )
    except httpx.HTTPError as exc:
        return Check(
            name="API",
            status=Status.fail,
            detail=f"{api_url} unreachable: {type(exc).__name__}",
            remedy="Check your network and KV_API_URL.",
            data={**data, "reachable": False},
        )
    if response.status_code >= 500:
        return Check(
            name="API",
            status=Status.fail,
            detail=f"{api_url} answered {response.status_code}",
            remedy="The platform is unhealthy; retry, or check status.",
            data={**data, "reachable": True, "status_code": response.status_code},
        )
    return Check(
        name="API",
        status=Status.ok,
        detail=f"{api_url} reachable ({response.status_code})",
        data={**data, "reachable": True, "status_code": response.status_code},
    )


def _probe_credential(kind: str, token: str, api_url: str, timeout: float) -> Check:
    """Check one credential against the endpoint that suits it.

    A CLI session is checked against ``/auth/me``, which names the account; an
    agent API key against ``/policies/rules``, which names nothing.

    Args:
        kind: ``"CLI session"`` or ``"API key"``.
        token: The bearer token.
        api_url: Base URL to authenticate against.
        timeout: Per-request timeout in seconds.

    Returns:
        The check result for this one credential.
    """
    try:
        with httpx.Client(base_url=api_url, timeout=timeout) as client:
            response = client.get(
                "/api/v1/auth/me" if kind == "CLI session" else "/api/v1/policies/rules",
                headers={"Authorization": f"Bearer {token}"},
            )
    except httpx.HTTPError as exc:
        return Check(
            name="Credential",
            status=Status.warn,
            detail=f"{kind} present, but {api_url} could not be reached ({type(exc).__name__})",
            remedy="Fix the API check above first.",
            data={"kind": kind, "valid": None},
        )

    if response.status_code == 401:
        return Check(
            name="Credential",
            status=Status.fail,
            detail=f"{kind} rejected by {api_url}",
            remedy=(
                "Run `kyvvu login` again (CLI tokens expire after 90 days)."
                if kind == "CLI session"
                else f"Mint a new API key in the dashboard of {api_url}, or point "
                     "the agent at the platform that issued this one "
                     "(--api-url / KV_API_URL)."
            ),
            data={"kind": kind, "valid": False},
        )
    if response.status_code >= 400:
        return Check(
            name="Credential",
            status=Status.warn,
            detail=f"{kind} check returned {response.status_code}",
            data={"kind": kind, "valid": None},
        )

    # A captive portal or an intercepting proxy answers 200 with HTML, and a
    # captive portal is exactly the situation someone runs `doctor` in. Parsing
    # that unguarded turned the whole command into a JSONDecodeError traceback
    # with zero stdout -- including under `--json`.
    try:
        body = response.json() if response.content else {}
    except ValueError:
        return Check(
            name="Credential",
            status=Status.warn,
            detail=(
                f"{api_url} answered {response.status_code} with "
                f"{response.headers.get('content-type', 'an unknown content type')} "
                "instead of JSON — something is intercepting the connection"
            ),
            remedy="Check for a captive portal or a proxy in front of the API.",
            data={"kind": kind, "valid": None},
        )
    if not isinstance(body, dict):
        return Check(
            name="Credential",
            status=Status.warn,
            detail=f"{api_url} returned JSON that is not an object",
            data={"kind": kind, "valid": None},
        )
    if kind == "API key":
        if not isinstance(body.get("rules"), list):
            return Check(
                name="Credential",
                status=Status.warn,
                detail=f"{api_url} returned an unexpected rule-list response",
                data={"kind": kind, "valid": None},
            )
        return Check(
            name="Credential",
            status=Status.ok,
            detail="API key valid",
            data={"kind": kind, "valid": True},
        )
    email = body.get("email", "unknown")
    # `is_verified` is gone from /auth/me. It meant "an administrator has not
    # approved you", "you arrived after the registration cap" and "an
    # administrator suspended you" -- three things, wanting opposite remedies,
    # which is why a single flag could never say what to do about it.
    is_capped = bool(body.get("is_capped", False))
    is_suspended = bool(body.get("is_suspended", False))
    if is_capped:
        return Check(
            name="Credential",
            status=Status.warn,
            detail=f"{kind} valid — {email}, waiting to be admitted",
            remedy=(
                "Kyvvu is at its registration limit. Accounts are released by "
                "Kyvvu, not by anyone at your organization."
            ),
            data={"kind": kind, "valid": True, "email": email, "capped": True},
        )
    if is_suspended:
        return Check(
            name="Credential",
            status=Status.warn,
            detail=f"{kind} valid — {email}, suspended in this workspace",
            remedy="An administrator of this workspace can reinstate you.",
            data={"kind": kind, "valid": True, "email": email, "suspended": True},
        )
    return Check(
        name="Credential",
        status=Status.ok,
        detail=f"{kind} valid — {email}",
        data={"kind": kind, "valid": True, "email": email, "capped": False},
    )


# Worst first: how two credential results combine into one line.
_SEVERITY = {Status.fail: 3, Status.warn: 2, Status.ok: 1, Status.info: 0}


def check_credential(
    api_url: str,
    timeout: float = 10.0,
    agent_api_url: Optional[str] = None,
    *,
    project_env: Mapping[str, str] | None = None,
) -> Check:
    """Check the CLI session and the agent API key, each where it is used.

    The CLI session is checked against its stored URL, falling back to ``api_url``. The agent API key
    (``KV_API_KEY``) is checked against
    ``agent_api_url``, the platform an agent started here would fetch its
    policies from, because that is the only place its validity matters.

    When both exist, both are checked and the line names both: it used
    to stop at a valid session, so a rejected key sat behind a ``✓`` while the
    Policies check below failed with a 401 and blamed "the Credential check
    above".

    Args:
        api_url: Base URL for sessions without a stored URL.
        timeout: Per-request timeout in seconds.
        agent_api_url: Base URL the agent API key is checked against.
            Defaults to ``api_url``.

    Returns:
        The check result.
    """
    from kyvvu_cli.config import get_cli_auth, get_session_api_url

    key_url = (agent_api_url or api_url).rstrip("/")
    cli_auth = get_cli_auth()
    session_token = cli_auth.get("api_key")
    env = os.environ if project_env is None else project_env
    api_key = env.get("KV_API_KEY")
    if not session_token and not api_key:
        return Check(
            name="Credential",
            status=Status.warn if _platform_configured(project_env=project_env) else Status.info,
            detail="not configured — no CLI session or API key; local use needs neither",
            remedy=("Run `kyvvu login`, or set KV_API_KEY to an agent key."
                    if _platform_configured(project_env=project_env) else ""),
            data={"kind": None, "valid": False},
        )
    if not session_token and api_key:
        return _probe_credential("API key", api_key, key_url, timeout)

    session_url = get_session_api_url(cli_auth, fallback=api_url)
    session = _probe_credential("CLI session", str(session_token), session_url, timeout)
    if session_url != api_url.rstrip("/"):
        session.detail = f"{session.detail} (session server: {session_url})"
    if not api_key:
        return session

    key = _probe_credential("API key", api_key, key_url, timeout)
    key_text = key.detail
    if key.status is Status.ok and key_url != session_url:
        key_text = f"API key valid at {key_url}"
    worst = max((session, key), key=lambda c: _SEVERITY[c.status])
    if key.status is Status.fail and key_url != session_url:
        # The likeliest story: a key minted on the session's platform, checked
        # where an agent with no KV_API_URL would use it.
        key.remedy = (
            f"If this key was minted on {session_url}, pass --api-url {session_url} or "
            f"export KV_API_URL={session_url}; otherwise mint a new one in the "
            f"dashboard of {key_url}."
        )
    remedies = [c.remedy for c in (session, key) if c.remedy and c.status is not Status.ok]
    return Check(
        name="Credential",
        status=worst.status,
        detail=f"{session.detail}; {key_text}",
        remedy=" ".join(remedies),
        data={
            **session.data,
            "api_key_valid": key.data.get("valid"),
            "api_key_url": key_url,
        },
    )


def check_registration_cache(agent_key: Optional[str]) -> Check:
    """Report what the on-disk registration cache holds.

    A stale cache needs a check because it is invisible: the decorator integration skips the
    network call and the user sees a registration that never happened against
    the platform they are looking at.

    Args:
        agent_key: When given, report only this agent's entry.

    Returns:
        The check result.
    """
    from kyvvu_engine import PlatformClient

    if agent_key:
        entry = PlatformClient.cached_registration_info(agent_key)
        if entry is None:
            return Check(
                name="Registration cache",
                status=Status.info,
                detail=f"no cached registration for {agent_key!r} — the next run will register",
                data={"agent_key": agent_key, "cached": False},
            )
        return Check(
            name="Registration cache",
            status=Status.ok,
            detail=(
                f"{agent_key!r} cached, registered at "
                f"{entry[1].isoformat()} "
                f"(agent_id={entry[0]})"
            ),
            remedy=(
                "If you have switched platform URL or API key since, delete "
                "~/.kyvvu/registrations/ so the next run re-registers."
            ),
            data={"agent_key": agent_key, "cached": True},
        )

    directory = PlatformClient.registration_cache_directory()
    try:
        entries = sorted(p.stem for p in directory.glob("*.json"))
    except OSError:
        entries = []
    if not entries:
        return Check(
            name="Registration cache",
            status=Status.info,
            detail=f"{directory} holds no cached registrations",
            data={"cached_agents": []},
        )
    return Check(
        name="Registration cache",
        status=Status.ok,
        detail=f"{len(entries)} cached registration(s): {', '.join(entries)}",
        data={"cached_agents": entries},
    )


# What `doctor` calls itself when it fetches policies, and the TTL it declares.
#
# The policy fetch is a real one -- that is the point, it has to see what an
# agent would see -- and the API records a PolicyRetrieval row and meters
# free-tier usage against `policy_ttl` for every fetch. A diagnostic that
# support tells people to run in a loop must not bill them for it (diagnostic review
# SHOULD-FIX 7), so it declares a zero-second heartbeat: the audit row stays
# (correctly -- something *did* fetch), attributed to `kyvvu-doctor` instead of
# an anonymous instance id, and it adds no metered time.
DOCTOR_INSTANCE_ID = "kyvvu-doctor"
DOCTOR_POLICY_TTL_SECONDS = 0


def _settings_for(
    agent_key: Optional[str],
    *,
    api_url: Optional[str] = None,
    for_fetch: bool = False,
    project_env: Mapping[str, str] | None = None,
) -> Any:
    """Build engine settings as an agent started here would resolve them.

    Args:
        agent_key: Overrides ``KV_AGENT_KEY`` when given.
        api_url: Overrides ``KV_API_URL`` when given. ``doctor --api-url``
            passes it, so the policy fetch and the trace sink answer for the
            platform the reader named rather than for whatever ``KV_API_URL``
            (or the production default) says.
        for_fetch: Set when the settings will be used to actually fetch
            policies, which adds the non-billing identification above. Left
            off for read-only questions such as "where would traces go", so
            those answer exactly as the environment would.

    Returns:
        A :class:`~kyvvu_engine.io.settings.KyvvuSettings`.
    """
    from kyvvu_engine import KyvvuSettings

    overrides: Dict[str, Any] = {}
    if agent_key:
        overrides["agent_key"] = agent_key
    if api_url:
        # Not recorded in ``explicit_fields``: a directly constructed
        # KyvvuSettings keeps the plain source order, so naming the URL here
        # cannot change which source wins -- only where the api source is.
        overrides["api_url"] = api_url.rstrip("/")
    if for_fetch:
        overrides["instance_id"] = DOCTOR_INSTANCE_ID
        overrides["policy_ttl_seconds"] = DOCTOR_POLICY_TTL_SECONDS
    # Settings configure process-wide loggers on construction. A diagnostic
    # must leave the caller's logging configuration as it found it.
    logger_levels = {
        name: logging.getLogger(name).level for name in ("kyvvu", "kyvvu_engine")
    }
    try:
        env = os.environ if project_env is None else project_env
        return KyvvuSettings._from_environment(env, **overrides)
    finally:
        for name, level in logger_levels.items():
            logging.getLogger(name).setLevel(level)


@contextlib.contextmanager
def _engine_notices_silenced() -> Iterator[None]:
    """Keep the engine's own stderr notices out of the report.

    Doctor's policy probe is a real :class:`~kyvvu_engine.io.runner.KyvvuRunner`,
    so on a failed fetch it said what an agent would: a ``Policy fetch
    failed`` warning per attempt and the ``KYVVU: 0 policies in effect``
    banner, printed *above* the report and before the line that explains
    them. The report already carries that diagnosis, so for this probe only
    the engine's logger is raised above CRITICAL and stderr is captured and
    dropped. A real agent's runner is untouched.

    ``sys.stderr`` is process-wide for the duration; doctor is a
    single-threaded CLI command, and the runner's own threads are stopped
    before this exits.
    """
    engine_logger = logging.getLogger("kyvvu_engine")
    previous_level = engine_logger.level
    engine_logger.setLevel(logging.CRITICAL + 1)
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            yield
    finally:
        engine_logger.setLevel(previous_level)


def _differs(agent_url: str, cli_api_url: Optional[str]) -> bool:
    """Whether the agent's platform is not the one the CLI checks used."""
    return bool(cli_api_url) and agent_url.rstrip("/") != str(cli_api_url).rstrip("/")


def _other_platform_hint(agent_url: str, cli_api_url: Optional[str]) -> str:
    """Name the mismatch between the agent's platform and the CLI's."""
    return (
        f"{agent_url} is not the platform your CLI session uses ({cli_api_url}); "
        f"to diagnose that one, pass --api-url {cli_api_url} or export "
        f"KV_API_URL={cli_api_url}"
    )


def check_policies(
    agent_key: Optional[str],
    api_url: Optional[str] = None,
    cli_api_url: Optional[str] = None,
    *,
    project_env: Mapping[str, str] | None = None,
) -> Check:
    """Report how many policies are in effect, and why that number.

    The line this command exists for. It reads policy load reporting's
    :class:`~kyvvu_engine.schemas.PolicyLoadState` off a real
    :class:`~kyvvu_engine.io.runner.KyvvuRunner` — the same class an agent
    uses, loading through the same dispatch — rather than counting anything
    itself, so what it prints is what an agent started here would enforce.

    Args:
        agent_key: The agent whose policy set to resolve. Without one, and
            without a local policy source, no set can be resolved at all.
        api_url: The platform to fetch from. ``None`` resolves it as an agent
            would, from ``KV_API_URL`` or the production default.
        cli_api_url: The platform the API and Credential checks used. When an
            api source fetches from somewhere else, the line says so and
            names the flag that would align them.

    Returns:
        The check result.
    """
    from kyvvu_engine import KyvvuClientUpgradeRequired, PolicyLoadError
    from kyvvu_engine import PolicyLoadState, PolicySourceKind, StaleCause

    settings = _settings_for(agent_key, api_url=api_url, for_fetch=True, project_env=project_env)
    kind = settings.policy_source_kind()
    decorator_default = False
    if kind is PolicySourceKind.none and not settings.api_key:
        # The decorator integration supplies this default in code. Inspect its
        # installed resource without running an agent or copying policy content.
        from importlib import resources
        from dataclasses import replace

        try:
            manifest = resources.files("kyvvu").joinpath("manifests", "example.yaml")
        except ModuleNotFoundError:
            manifest = None
        if manifest is not None and manifest.is_file():
            settings = replace(settings, policy_file=str(manifest))
            kind = settings.policy_source_kind()
            decorator_default = True
    if kind is PolicySourceKind.none:
        missing = ", ".join(settings.missing_policy_source_settings())
        return Check(
            name="Policies",
            status=Status.warn if _platform_configured(api_url, project_env=project_env) else Status.info,
            # Doctor reads the environment, not the agent's code: an agent
            # that passes policies= has a source this check cannot see, so the
            # line names what was checked rather than claiming there is none.
            detail=(
                "not configured — no policy source in the environment (KV_API_KEY / "
                "KV_POLICY_FILE) — an agent started here from the environment "
                "alone would enforce nothing and allow every step; an agent "
                "that passes policies= in code is not affected"
            ),
            remedy=(
                f"Set {missing}; or point KV_POLICY_FILE at a manifest to "
                "enforce locally with no account."
            ),
            data={"source": kind.value, "policy_count": 0, "load_state": None},
        )

    try:
        from kyvvu_engine import KyvvuRunner

        with _engine_notices_silenced():
            runner = KyvvuRunner(settings=settings)
            try:
                status = runner.ensure_policies()
                by_point = runner.counts_by_enforcement_point()
            finally:
                # A diagnostic loads once. ensure_policies() starts the
                # background refresh thread, and with
                # DOCTOR_POLICY_TTL_SECONDS = 0 that thread re-fetches without
                # pause for as long as the process lives -- harmless for the
                # CLI, which exits, but not for anything that calls this check
                # and keeps running.
                runner.stop()
    except KyvvuClientUpgradeRequired as exc:
        # One line, not a list of param errors: the platform refused
        # this client, and the remedy is an upgrade, not an edit.
        return Check(
            name="Policies",
            status=Status.fail,
            detail=(
                "the platform refused this client as too old and no policies "
                "are cached, so an agent started here would refuse to start"
            ),
            remedy=f"Upgrade: {exc.info.upgrade}",
            extra=[str(exc)],
            data={
                "source": kind.value,
                "policy_count": 0,
                "load_state": None,
                "stale_cause": StaleCause.client_upgrade_required.value,
                "client_upgrade": exc.info.as_dict(),
            },
        )
    except PolicyLoadError as exc:
        return Check(
            name="Policies",
            status=Status.fail,
            detail=(
                f"the {kind.value} source offered a policy set that cannot be "
                "loaded, so nothing was loaded and an agent started here would "
                "refuse to start"
            ),
            remedy="Fix the policies listed under this check, then re-run.",
            extra=[f"refused: {message}" for message in (exc.errors or [str(exc)])],
            data={
                "source": kind.value,
                "policy_count": 0,
                "load_state": None,
                "errors": list(exc.errors or [str(exc)]),
            },
        )
    except Exception as exc:  # noqa: BLE001 - a diagnostic reports faults, it does not raise them
        return Check(
            name="Policies",
            status=Status.fail,
            detail=f"could not load policies from the {kind.value} source: {exc}",
            remedy="Fix the configuration named above, then re-run `kyvvu doctor`.",
            data={"source": kind.value, "policy_count": 0, "load_state": None},
        )

    # Which platform an api source fetched from. Every line naming the
    # api source names its URL, so a report that mixes platforms shows it.
    fetched_from = settings.api_url if kind is PolicySourceKind.api else None
    at_url = f" at {fetched_from}" if fetched_from else ""
    elsewhere = fetched_from is not None and _differs(fetched_from, cli_api_url)
    hint = [_other_platform_hint(fetched_from, cli_api_url)] if elsewhere and fetched_from else []

    step_count = int(by_point.get(STEP_EXECUTION, 0))
    data = {
        "api_url": fetched_from,
        "source": status.source,
        "policy_count": status.policy_count,
        "step_policy_count": step_count,
        "policies_by_enforcement_point": dict(by_point),
        "log_payloads": settings.log_payloads,
        "policies_offered": status.policies_offered,
        "load_state": status.load_state.value,
        "stale_cause": status.stale_cause.value if status.stale_cause else None,
        "client_upgrade": status.client_upgrade,
    }

    # One branch per PolicyLoadState. The whole point of policy load reporting is that these are
    # different situations; collapsing any two back into "0 policies" here
    # would throw the distinction away at the last step.
    if status.load_state is PolicyLoadState.enforcing:
        # A set that is entirely `agent_registration` passed one check when the
        # agent registered and gates nothing it does afterwards. Reporting that
        # as a plain "enforcing" is a fail-open blind spot with a tick on it
        # So it is a warning that names the split.
        if step_count == 0:
            return Check(
                name="Policies",
                status=Status.warn,
                detail=(
                    f"{status.policy_count} policy(ies) in effect from the "
                    f"{status.source} source{at_url}, but none at step_execution — this "
                    "agent was checked once at registration and every step it "
                    "takes is allowed"
                ),
                remedy=(
                    "Assign a manifest with step_execution policies from the catalogue."
                ),
                extra=hint,
                data=data,
            )
        return Check(
            name="Policies",
            status=Status.ok,
            detail=(
                f"{status.policy_count} policy(ies) in effect from the "
                f"{status.source} source{at_url}"
                + (" (decorator example default)" if decorator_default else "")
                + f" ({step_count} at step_execution, "
                "enforcing)"
            ),
            extra=hint,
            data=data,
        )
    if (
        status.load_state is PolicyLoadState.stale_cache
        and status.stale_cause is StaleCause.client_upgrade_required
    ):
        upgrade = (status.client_upgrade or {}).get("upgrade") or "pip install -U kyvvu"
        needs = (status.client_upgrade or {}).get("min_engine_version")
        return Check(
            name="Policies",
            status=Status.warn,
            detail=(
                f"{status.policy_count} policy(ies) in effect, but this client is "
                "too old for the platform (state=stale_cache, "
                "cause=client_upgrade_required)"
                + (f": it needs kyvvu-engine>={needs}" if needs else "")
                + " — the agent keeps enforcing the last set it fetched and "
                "will not receive policy changes until it is upgraded"
            ),
            remedy=f"Upgrade: {upgrade}",
            extra=hint,
            data=data,
        )
    if status.load_state is PolicyLoadState.stale_cache:
        return Check(
            name="Policies",
            status=Status.warn,
            detail=(
                f"{status.policy_count} policy(ies) in effect, but the set is "
                f"stale — the last refresh from the {status.source} source"
                f"{at_url} failed"
            ),
            remedy="Check the API check above; the agent is enforcing an older set.",
            extra=hint,
            data=data,
        )
    if status.load_state is PolicyLoadState.none_configured:
        return Check(
            name="Policies",
            status=Status.warn,
            detail=(
                f"0 policies in effect: the {status.source} source{at_url} "
                "answered with no policies — every step is allowed"
            ),
            remedy=(
                "Point KV_POLICY_FILE at a manifest that contains policies."
                if status.source == PolicySourceKind.local.value
                else "Assign a manifest: in the dashboard open Manifests, "
                     "select a manifest and Assign it, or call "
                     "POST /api/v1/assignments with a catalogue manifest_path "
                     "(listed by GET /api/v1/library) and no repo_id. "
                     "Registration assigns no manifests."
            ),
            extra=hint,
            data=data,
        )
    # ``status.source`` is "none" on this path -- nothing was successfully
    # loaded, so the runner never recorded one. Name the *configured* source
    # instead; "the none source could not be read" is not a sentence.
    reason = _api_fetch_failure_reason(settings) if kind is PolicySourceKind.api else ""
    data["fetch_failure"] = reason or None
    align = (
        f" If the key belongs to {cli_api_url}, pass --api-url {cli_api_url} "
        f"or export KV_API_URL={cli_api_url}."
        if elsewhere
        else ""
    )
    if "404" in reason:
        from kyvvu_engine import PlatformClient

        if (reason.startswith("authenticated agent-not-found (404)")
                and PlatformClient.cached_registration_info(settings.agent_key) is None):
            return Check(
                name="Policies", status=Status.info,
                detail=(
                    f"Agent {settings.agent_key!r} was not found in this workspace. "
                    "A first run can register it; confirm the API URL and workspace "
                    "are correct before running it."
                ),
                extra=hint, data=data,
            )
        remedy = (
            "Check that KV_AGENT_KEY names an agent registered with THIS API "
            "key; an agent registered under a rotated key is not found by the "
            "new one." + align
        )
    elif "(401)" in reason or "(403)" in reason:
        # Name the thing to fix. "Fix the Credential check above" pointed at
        # a green line whenever a CLI session was what that check verified.
        remedy = (
            f"The agent's API key (KV_API_KEY) is not accepted by {fetched_from}: "
            "mint one in that platform's dashboard, or point the agent at the "
            "platform that issued it with --api-url / KV_API_URL."
        )
    else:
        remedy = "Fix the API and Credential checks above, then re-run." + align
    return Check(
        name="Policies",
        status=Status.fail,
        detail=(
            f"0 policies in effect: the configured {kind.value} source{at_url} "
            "could not be read and there was no cached set to fall back on"
            + (f" — {reason}" if reason else "")
        ),
        remedy=remedy,
        extra=hint,
        data=data,
    )


def _api_fetch_failure_reason(settings: Any) -> str:
    """Probe the policy endpoint directly and describe why the fetch failed.

    ``KyvvuRunner.fetch_policies`` logs an HTTP refusal by its status,
    but the state it leaves is the same either way, so a **404** — the agent
    key is not registered under this API key, the single likeliest cause after
    a key rotation — reaches the caller as the same ``unavailable`` state as an
    unplugged cable, and doctor silences the log line. With an
    explicit ``fail_mode="open"``, the agent then allows every step.
    A diagnostic can afford one more request to tell them apart.

    Never raises: this only ever adds a clause to a message.

    Args:
        settings: The settings whose API source just failed.

    Returns:
        A short clause for the report, or "" when nothing could be learned.
    """
    from kyvvu_engine import client_headers

    try:
        with httpx.Client(base_url=settings.api_url, timeout=10.0) as client:
            response = client.get(
                "/api/v1/policies",
                params={"agent_key": settings.agent_key, "limit": 1},
                headers={"Authorization": f"Bearer {settings.api_key}", **client_headers()},
            )
    except Exception:  # noqa: BLE001 - a probe must never break the report
        return "the platform could not be reached at all"
    if response.status_code == 404:
        try:
            body = response.json()
        except ValueError:
            body = None
        if isinstance(body, dict) and body.get("detail") == f"Agent not found for agent_key={settings.agent_key!r}":
            return f"authenticated agent-not-found (404) for agent_key={settings.agent_key!r}"
        return (
            f"the platform returned 404 for agent_key={settings.agent_key!r}: no "
            "matching policy endpoint was found; check the API URL"
        )
    if response.status_code == 426:
        return "the platform refused this client as too old (426); upgrade kyvvu"
    if response.status_code == 401:
        return "the platform rejected the API key (401)"
    if response.status_code == 403:
        return "the API key is not permitted to fetch policies (403)"
    if response.status_code >= 400:
        return f"the platform returned {response.status_code}"
    return ""


def _stdout_sink_remedy(settings: Any) -> str:
    """Say how to send steps to the platform, true for this configuration.

    "With KV_API_KEY and an agent key set, 'auto' resolves to the platform" is
    only true when those are what is missing. Under ``KV_POLICY_FILE`` the
    policy source is the local file and ``auto`` follows it, so telling a
    reader who has ``KV_API_KEY`` set that it would resolve to the platform is
    wrong. Name what is actually missing instead.

    Args:
        settings: The resolved :class:`~kyvvu_engine.io.settings.KyvvuSettings`.

    Returns:
        The remedy line.
    """
    from kyvvu_engine import AUTO_LOG_LOCATION
    from kyvvu_engine import PolicySourceKind

    explicit = "Set KV_LOG_LOCATION to your API URL, or pass log_location=<api_url>"
    if settings.log_location != AUTO_LOG_LOCATION:
        return explicit + "."

    missing = []
    if not settings.api_key:
        missing.append("KV_API_KEY")
    if not settings.agent_key:
        missing.append("an agent key (KV_AGENT_KEY or --agent-key)")
    completion = (
        f"; or set {' and '.join(missing)}, so the platform becomes the policy "
        "source and 'auto' resolves to it"
        if missing
        else ""
    )
    if settings.policy_source_kind() is PolicySourceKind.local:
        return (
            "'auto' follows the policy source, here the local policy file "
            "(KV_POLICY_FILE), so steps are printed. To send them to the "
            f"platform, set KV_LOG_LOCATION to your API URL{completion}."
        )
    return f"{explicit}{completion}."


def _scaffold_trace_defaults(project_dir: Path) -> dict[str, str]:
    """Read the scaffold's declarative defaults without importing user code."""
    try:
        tree = ast.parse((project_dir / "agent.py").read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id == "KYVVU_OFFLINE_DEFAULTS"
                for target in node.targets
            ):
                value = ast.literal_eval(node.value)
                if isinstance(value, dict) and all(
                    isinstance(key, str) and isinstance(item, str) for key, item in value.items()
                ):
                    return value
    except (OSError, UnicodeError, SyntaxError, ValueError, TypeError):
        pass
    return {}


def check_trace_sink(
    agent_key: Optional[str],
    api_url: Optional[str] = None,
    cli_api_url: Optional[str] = None,
    log_payloads: Optional[str] = None,
    *,
    project_env: Mapping[str, str] | None = None,
    project_dir: Path | None = None,
) -> Check:
    """Report where an agent started here would send its steps.

    This is the automatic trace destination selection tell. ``whoami`` deliberately refuses to resolve it
    without an ``agent_key``; ``doctor`` takes one, so when it has been
    given it answers for real instead of qualifying.

    Args:
        agent_key: The agent key to resolve ``"auto"`` with.
        api_url: The platform ``"auto"`` resolves to. ``None`` resolves it as
            an agent would, from ``KV_API_URL`` or the production default.
        cli_api_url: The platform the API and Credential checks used. Traces
            going to another one is a warning that names the fix.

    Returns:
        The check result.
    """
    from kyvvu_engine import AUTO_LOG_LOCATION
    from kyvvu_engine import PolicySourceKind

    settings = _settings_for(agent_key, api_url=api_url, project_env=project_env)
    if not settings.api_key and project_dir is not None:
        defaults = _scaffold_trace_defaults(project_dir)
        if settings.log_location == AUTO_LOG_LOCATION and "log_location" in defaults:
            settings = replace(settings, log_location=defaults["log_location"])
        if settings.incident_location is None and "incident_location" in defaults:
            settings = replace(settings, incident_location=defaults["incident_location"])
    settings.apply_platform_log_payloads(log_payloads)
    values = "included" if settings.log_payloads == "full" else "omitted"
    payload_detail = f" — input/output values {values} (KV_LOG_PAYLOADS={settings.log_payloads})"
    if settings.incident_location:
        payload_detail += f" — incidents: {settings.incident_location}"
    resolved = settings.effective_log_location
    data = {
        "log_location": settings.log_location,
        "resolved": resolved,
        "incident_location": settings.incident_location,
        "agent_key": settings.agent_key,
        "log_payloads": settings.log_payloads,
    }

    if resolved is None:
        return Check(
            name="Trace sink",
            status=Status.warn,
            detail="logging is disabled — no steps are recorded anywhere",
            remedy="Set KV_LOG_LOCATION to your API URL to record traces.",
            data=data,
        )
    if resolved == "stdout":
        # "auto" resolves to the platform only when the API is the policy
        # source. Naming the *actual* source kind matters: an
        # offline KV_POLICY_FILE run prints to stdout by design, and telling
        # its user that "no policy source is configured" would be a flat lie
        # about a configuration that is enforcing real policies.
        if settings.log_location != AUTO_LOG_LOCATION:
            qualifier = ""
        elif settings.policy_source_kind() is PolicySourceKind.none:
            qualifier = " (auto, because no policy source is set in the environment)"
        else:
            qualifier = (
                f" (auto, because policies come from a "
                f"{settings.policy_source_kind().value} source, not the platform)"
            )
        return Check(
            name="Trace sink",
            status=Status.warn if _platform_configured(api_url, project_env=project_env) else Status.info,
            detail=f"stdout{qualifier} — steps are printed, not sent to the platform{payload_detail}",
            remedy=_stdout_sink_remedy(settings),
            data=data,
        )
    if settings.policy_source_kind() is PolicySourceKind.api and not settings.api_key:
        return Check(
            name="Trace sink",
            status=Status.warn,
            detail=f"{resolved}, but no API key is set — posts will be rejected",
            remedy="Set KV_API_KEY.",
            data=data,
        )
    # Only "auto": a KV_LOG_LOCATION naming a URL is a choice, not an accident.
    if settings.log_location == AUTO_LOG_LOCATION and _differs(str(resolved), cli_api_url):
        return Check(
            name="Trace sink",
            status=Status.warn,
            detail=(
                f"{resolved} — not the platform your CLI session uses "
                f"({cli_api_url}), so its dashboard will not show these traces"
            ),
            remedy=(
                f"To send them there, pass --api-url {cli_api_url} or export "
                f"KV_API_URL={cli_api_url}."
            ),
            data=data,
        )
    return Check(
        name="Trace sink",
        status=Status.ok,
        detail=str(resolved) + payload_detail,
        data=data,
    )


def _install_time() -> Optional[datetime]:
    """Return when this ``kyvvu`` distribution was installed, if knowable.

    Derived from the mtime of the installed distribution's metadata directory,
    which pip writes at install time. A proxy, and named as one in the output:
    a reinstall or a file-copying deploy moves it. It is local, needs no
    telemetry, and is the only ``pip install`` timestamp that exists.

    Returns:
        The timestamp, or None.
    """
    from importlib.metadata import PackageNotFoundError, distribution

    try:
        dist = distribution("kyvvu-cli")
    except PackageNotFoundError:
        return None
    locator = getattr(dist, "_path", None)
    if locator is None:
        return None
    try:
        return datetime.fromtimestamp(Path(locator).stat().st_mtime, tz=timezone.utc)
    except OSError:
        return None


def _parse_marker_time(value: Any) -> Optional[datetime]:
    """Parse a marker timestamp, tolerating anything unparseable.

    Args:
        value: The raw value from the marker.

    Returns:
        A tz-aware datetime, or None.
    """
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


def _humanise(seconds: float) -> str:
    """Render a duration for a human.

    Args:
        seconds: A non-negative duration.

    Returns:
        A compact string such as ``"4m12s"`` or ``"2h05m"``.
    """
    seconds = max(0.0, seconds)
    if seconds < 60:
        return f"{seconds:.0f}s"
    if seconds < 3600:
        return f"{int(seconds // 60)}m{int(seconds % 60):02d}s"
    if seconds < 86400:
        return f"{int(seconds // 3600)}h{int((seconds % 3600) // 60):02d}m"
    return f"{seconds / 86400:.1f}d"


def check_local_trial() -> Check | None:
    """Report the opt-in local trial marker, and the install-to-block time.

    The first-block metric's headline number is "time from ``pip install`` to first observed
    block". Both ends of it happen on this machine, before any account exists,
    so the platform cannot measure it and no client-side transmission is added
    here to let it: the marker stays local. This
    check is where the number is read out, to the person it belongs to.

    An absent marker is the normal case and produces no check.

    Returns:
        The check result.
    """
    from kyvvu_cli import trial_marker

    marker = trial_marker.read_marker()
    if marker is None:
        return None
    installed_at = _install_time()
    data: Dict[str, Any] = {
        "marker": True,
        "installed_at": installed_at.isoformat() if installed_at else None,
    }
    first_run = _parse_marker_time(marker.get("first_run_at"))
    first_block = _parse_marker_time(marker.get("first_block_at"))
    runs = marker.get("run_count", 0)
    data.update({
        "run_count": runs,
        "first_run_at": marker.get("first_run_at"),
        "first_block_at": marker.get("first_block_at"),
    })

    parts = [f"{runs} offline run(s)"]
    if first_run is not None:
        parts.append(f"first {first_run.date()}")
    if first_block is None:
        parts.append("no block reached yet")
    elif installed_at is not None:
        elapsed = (first_block - installed_at).total_seconds()
        data["install_to_first_block_seconds"] = elapsed
        parts.append(f"install to first block: {_humanise(elapsed)}")
    else:
        parts.append(f"first block {first_block.date()}")

    return Check(
        name="Local trial",
        status=Status.info,
        detail="; ".join(parts),
        remedy=f"Delete it with `kyvvu try --forget-trial` ({trial_marker.marker_path()}).",
        data=data,
    )


# ---------------------------------------------------------------------------
# Command
# ---------------------------------------------------------------------------


def run_checks(
    *,
    api_url: str,
    agent_key: Optional[str],
    project_dir: Path,
    agent_api_url: Optional[str] = None,
    distributions: Optional[Mapping[str, str]] = None,
    project_env: Mapping[str, str] | None = None,
) -> List[Check]:
    """Run every check, in order, without stopping at a failure.

    Order matters: configuration first, then connectivity, then the policy
    state that depends on both. A reader who stops at the first ``✗`` still
    sees the check that explains it.

    Args:
        api_url: Base URL the API check probes when the CLI has a configured URL or session.
        agent_key: Agent key to resolve policies and the trace sink with.
        project_dir: Directory to look for ``.env`` in.
        agent_api_url: The platform the Policies and Trace sink checks use.
            ``doctor --api-url`` sets it. ``None`` resolves it as an agent
            started here would, using the project's resolved ``KV_API_URL``
            or the production default.

    Returns:
        The results, in report order.
    """
    # The platform an agent started here would use. Equal to ``api_url``
    # unless a stored CLI session points the CLI somewhere else; then the
    # agent key is checked where the agent uses it, and the Policies and
    # Trace sink lines say they are on another platform.
    if project_env is None:
        project_env = project_settings_env(project_dir)
    from kyvvu_cli.cli_plugins import doctor_checks
    from kyvvu_engine.errors import KyvvuConfigError

    initial = [check_python(), check_versions(distributions), check_serve(), check_dotenv(project_dir)]
    try:
        settings = _settings_for(agent_key, api_url=agent_api_url, project_env=project_env)
        agent_url = settings.api_url
    except KyvvuConfigError as exc:
        variable = re.search(r"\((KV_\w+)\)", str(exc))
        source = "shell environment" if variable and variable[1] in os.environ else str(project_dir / ".env")
        trial = check_local_trial()
        return [
            *initial,
            Check(name="Settings", status=Status.fail, detail=f"{source}: {exc}",
                  remedy=f"Correct the setting in {source} and run kyvvu doctor again."),
            *[Check(name=name, status=Status.info, detail="not checked — fix invalid settings first")
              for name in ("API", "Credential", "Policies", "Trace sink")],
            check_registration_cache(agent_key),
            *([trial] if trial is not None else []),
            *doctor_checks(),
        ]
    source = "shell" if "KV_ENVIRONMENT" in os.environ else ".env" if "KV_ENVIRONMENT" in project_env else "default"
    initial.append(Check(
        name="Environment", status=Status.ok,
        detail=f"KV_ENVIRONMENT={settings.environment} ({source})",
        data={"environment": settings.environment, "source": source},
    ))
    # A project without a CLI session can still check its own API's reachability.
    ping_url = api_url if _platform_configured(agent_api_url) else agent_url
    initial.extend([
        check_api(ping_url) if _platform_configured(agent_api_url, project_env=project_env) else Check(
            name="API",
            status=Status.info,
            detail="not configured — local use needs no platform connection",
            data={"api_url": api_url, "reachable": None},
        ),
        check_credential(api_url, agent_api_url=agent_url, project_env=project_env),
        check_registration_cache(agent_key),
    ])
    policies = check_policies(agent_key, agent_api_url, cli_api_url=api_url, project_env=project_env)
    trial = check_local_trial()
    return [
        *initial,
        policies,
        check_trace_sink(
            agent_key, agent_api_url, cli_api_url=api_url,
            log_payloads=policies.data.get("log_payloads"), project_env=project_env, project_dir=project_dir,
        ),
        *([trial] if trial is not None else []),
        *doctor_checks(),
    ]


def doctor(
    *,
    api_url: Optional[str] = None,
    agent_key: Optional[str] = None,
    as_json: bool = False,
    python: Optional[Path] = None,
) -> None:
    """Run the diagnostics and print a report.

    Args:
        api_url: Override the resolved platform URL.
        agent_key: The agent to diagnose. Falls back to ``KV_AGENT_KEY``.
        as_json: Emit JSON instead of the human report.

    Raises:
        typer.Exit: Non-zero when any check failed.
    """
    from kyvvu_cli.config import get_api_url
    from kyvvu_cli.project_environment import inspected_environment

    try:
        project = inspected_environment(python)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(exit_codes.ERROR) from exc
    interpreter = project.interpreter if project else sys.executable

    resolved_url = (api_url or get_api_url()).rstrip("/")
    project_dir = Path.cwd()
    project_env = project_settings_env(project_dir)
    resolved_agent_key = agent_key or project_env.get("KV_AGENT_KEY") or None
    checks = run_checks(
        api_url=resolved_url,
        agent_key=resolved_agent_key,
        project_dir=project_dir,
        agent_api_url=api_url.rstrip("/") if api_url else None,
        distributions=project.distributions if project else None,
        project_env=project_env,
    )
    failures = [c for c in checks if c.status is Status.fail]
    warnings = [c for c in checks if c.status is Status.warn]

    if as_json:
        typer.echo(json_module.dumps({
            "interpreter": interpreter,
            "api_url": resolved_url,
            "agent_key": resolved_agent_key,
            "failed": len(failures),
            "warned": len(warnings),
            "checks": [
                {
                    "name": c.name,
                    "status": c.status.value,
                    "detail": c.detail,
                    "remedy": c.remedy,
                    **c.data,
                }
                for c in checks
            ],
        }, indent=2))
    else:
        typer.echo(f"Inspecting Python: {interpreter}")
        width = max(len(c.name) for c in checks)
        for check in checks:
            typer.echo(f"{_MARKS[check.status]} {check.name.ljust(width)}  {check.detail}")
            for line in check.extra:
                typer.echo(f"  {' ' * width}  {line}")
            if check.remedy and check.status is not Status.ok:
                typer.echo(f"  {' ' * width}  → {check.remedy}")
        typer.echo("")
        if failures:
            typer.echo(
                f"{len(failures)} check(s) failed, {len(warnings)} warned."
            )
        elif warnings:
            typer.echo(f"No failures; {len(warnings)} check(s) warned.")
        else:
            typer.echo("All checks passed.")

    if failures:
        raise typer.Exit(exit_codes.ERROR)


__all__ = [
    "MINIMUM_PYTHON",
    "Check",
    "Status",
    "check_api",
    "check_credential",
    "check_dotenv",
    "check_local_trial",
    "check_policies",
    "check_python",
    "check_registration_cache",
    "check_trace_sink",
    "check_versions",
    "doctor",
    "run_checks",
]
