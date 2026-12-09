# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Authentication commands: auth, logout, whoami."""

from __future__ import annotations

import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Optional, TYPE_CHECKING

import typer

import httpx

from kyvvu_cli import exit_codes
from kyvvu_cli.output import emit_json, message
from kyvvu_cli.client import api_delete, api_get, api_post, require_cli_session
from kyvvu_cli.config import (
    clear_cli_auth,
    get_api_url,
    get_cli_auth,
    get_session_api_url,
    save_cli_auth,
)
from kyvvu_cli.project_environment import project_settings_env

if TYPE_CHECKING:
    from kyvvu_engine import KyvvuSettings


def _print_waiting_message(email: str) -> None:
    """Explain the ONE remaining reason an account cannot act yet.

    This used to say an administrator at your organisation had to approve
    you, which was true while an email domain founded or joined an
    organisation and everyone after the first person queued. Nothing arrives
    unapproved now; the registration cap is what is left, it is a property of
    the PLATFORM rather than of anybody's organisation, and only Kyvvu staff
    can release it. Telling somebody to ask their administrator would send
    them to a person who cannot help.
    """
    message(
        f"\n{email} is waiting to be admitted.\n"
        f"Kyvvu is at its registration limit, so new accounts are released by "
        f"Kyvvu rather than by anyone at your organization.\n"
        f"Run `kyvvu whoami` to check."
    )


def _device_label(device_label: Optional[str]) -> str:
    if device_label:
        return device_label
    try:
        hostname = socket.gethostname()
    except Exception:
        hostname = ""
    return hostname or "CLI"


def _open_browser(url: str) -> None:
    # Run off the main thread: webbrowser.open() is not guaranteed to
    # return immediately (some configured browsers, e.g. text-mode ones,
    # run synchronously until the user exits them), and blocking here would
    # delay entering the polling loop below.
    try:
        webbrowser.open(url)
    except Exception:  # noqa: S110 - best effort operation must not affect the primary result
        pass


def auth(api_url: Optional[str] = None, device_label: Optional[str] = None) -> None:
    """Log in via the device-code flow: print a code, wait for browser approval."""
    url = api_url or get_api_url()

    start = api_post(
        "/api/v1/auth/cli/start",
        json={"device_label": _device_label(device_label)},
        api_url=url,
    )

    device_code = start["device_code"]
    user_code = start["user_code"]
    verification_uri_complete = start["verification_uri_complete"]
    interval = int(start.get("interval", 5))
    expires_in = int(start.get("expires_in", 900))

    threading.Thread(
        target=_open_browser, args=(verification_uri_complete,), daemon=True
    ).start()

    message("Opening your browser to approve this login...")
    message(f"If it doesn't open, visit this URL manually: {verification_uri_complete}")
    message(f"(Code: {user_code})")
    message("")
    message("Waiting for you to approve...")
    sys.stderr.flush()

    deadline = time.monotonic() + expires_in

    while True:
        if time.monotonic() >= deadline:
            typer.echo("This code has expired. Run `kyvvu login` again.", err=True)
            raise typer.Exit(exit_codes.ERROR)

        time.sleep(interval)

        try:
            with httpx.Client(base_url=url, timeout=15.0) as client:
                resp = client.post("/api/v1/auth/cli/token", json={"device_code": device_code})
        except (httpx.ConnectError, httpx.TimeoutException):
            typer.echo(f"Could not reach {url}. Check your network connection.", err=True)
            raise typer.Exit(exit_codes.ERROR)

        if resp.status_code == 200:
            data = resp.json()
            access_token = data.get("access_token", "")
            break

        try:
            error = resp.json().get("error")
        except Exception:
            error = None

        if error == "authorization_pending":
            continue
        elif error == "slow_down":
            # RFC 8628 §3.5: server is throttling us -- back off by 5s and
            # keep polling instead of treating this as a fatal error.
            interval += 5
            continue
        elif error == "access_denied":
            typer.echo("Login was denied.", err=True)
            raise typer.Exit(exit_codes.AUTH_REQUIRED)
        elif error == "expired_token":
            typer.echo("This code has expired. Run `kyvvu login` again.", err=True)
            raise typer.Exit(exit_codes.ERROR)
        else:
            detail = error or resp.text
            typer.echo(f"Login failed: {detail}", err=True)
            raise typer.Exit(exit_codes.ERROR)

    save_cli_auth(api_key=access_token, api_url=url)

    me = api_get("/api/v1/auth/me", api_key=access_token, api_url=url)
    email = me.get("email", "unknown")
    # `is_verified` is gone from /auth/me; it meant three things at once and
    # was replaced by the two that survived. `is_capped` is the one that stops
    # somebody signing in.
    is_capped = bool(me.get("is_capped", False))

    if not is_capped:
        message(f"\n\u2713 Logged in as {email}")
    else:
        _print_waiting_message(email)
        raise typer.Exit(exit_codes.SUCCESS)


def logout() -> None:
    """Revoke and clear the stored CLI PAT; other config sections are kept."""
    cli_auth = get_cli_auth()
    api_key = cli_auth.get("api_key")
    revoke_failed = False
    if api_key:
        try:
            api_delete("/api/v1/auth/cli/session", api_key=api_key, api_url=get_session_api_url(cli_auth))
        except typer.Exit:
            revoke_failed = True

    clear_cli_auth()

    if revoke_failed:
        message(
            "Warning: could not reach the server to revoke your session; "
            "cleared local credentials anyway."
        )

    message("\u2713 Logged out.")


def _policy_source_line(settings: KyvvuSettings) -> str:
    """Describe where an agent built from this shell's env would get policies.

    ``whoami`` already answers "where do my logs go"; this answers the question
    that actually decides whether an agent enforces anything. It reads the same
    ``KV_*`` environment the decorator integration reads, so it reports the configuration a
    ``python agent.py`` in this shell would resolve — not the CLI's own
    credentials, which are stored separately.

    Returns:
        A one-line description, explicit about the case where nothing is
        configured and an agent would therefore enforce nothing.
    """
    from kyvvu_engine import PolicySourceKind

    kind = settings.policy_source_kind()
    if kind is PolicySourceKind.api:
        return f"{settings.api_url} (agent_key={settings.agent_key})"
    if kind is PolicySourceKind.disk_cache:
        return f"disk cache only: {settings.policy_cache_path}"
    missing = ", ".join(settings.missing_policy_source_settings())
    return f"\u2717 none — an agent here would enforce nothing (missing {missing})"


def _log_location_line(settings: KyvvuSettings, *, configured_api_url: bool) -> str:
    """Describe where an agent's steps go, without over-claiming.

    ``whoami`` reads this shell's ``KV_*``; it cannot read the agent's source.
    That matters because ``kyvvu init`` writes ``agent_key`` into ``agent.py``
    and nothing into ``.env``, so the scaffold's own happy path has no
    ``KV_AGENT_KEY`` here -- ``"auto"`` therefore resolves to ``stdout``
    for this process while the very same project's ``python agent.py`` posts to
    the platform.

    Printing the bare resolved value reproduced, inverted, exactly the bug the
    old ``os.environ.get("KV_LOG_LOCATION", "stdout")`` line caused: a
    confident answer that is wrong for the documented case. So when the answer
    depends on something only the agent supplies, say so.

    Returns:
        A one-line description, qualified when this shell cannot decide it.
    """
    from kyvvu_engine import AUTO_LOG_LOCATION
    from kyvvu_engine import PolicySourceKind

    resolved = settings.effective_log_location or "none (logging disabled)"
    if settings.log_location != AUTO_LOG_LOCATION:
        return resolved
    if settings.policy_source_kind() is PolicySourceKind.api:
        return f"{resolved} (auto)"
    # The scaffold passes ``agent_key=`` in code and reads everything else
    # (``KV_API_KEY``, ``KV_API_URL``) from the environment, so only a missing
    # ``KV_AGENT_KEY`` is something it supplies itself. Anything else
    # missing here is missing for the scaffold too, and is named as a
    # condition rather than claimed as supplied.
    still_needed = " and ".join(
        env_var
        for env_var in (
            part.split(" / ")[1] for part in settings.missing_policy_source_settings()
        )
        if env_var != "KV_AGENT_KEY"
    )
    condition = f", with {still_needed} set," if still_needed else ""
    return (
        f"{resolved} (auto — for THIS shell; the kyvvu init scaffold passes "
        f"agent_key in code and{condition} resolves it to "
        f"{_scaffold_api_url(settings.api_url, configured_api_url)})"
    )


def _scaffold_api_url(shell_api_url: str, configured_api_url: bool) -> str:
    """Name the URL a project ``kyvvu init`` scaffolds here would call.

    The scaffold reads ``KV_API_URL`` from the environment, and an exported
    value (or one in this directory's ``.env``) wins over anything in a file.
    When nothing sets it, ``kyvvu init`` writes the URL this CLI is logged in
    to into ``.env.example``, so the scaffold calls *that* rather than
    the production default this shell would resolve. Saying production while
    logged in to dev sent a reader to create a key in the wrong place.

    Args:
        shell_api_url: The URL this shell's ``KyvvuSettings`` resolved.
        configured_api_url: Whether the shell or project defines ``KV_API_URL``.

    Returns:
        The URL, followed by where it comes from when that is the scaffold's
        ``.env.example`` rather than this shell.
    """
    from kyvvu_cli.init_cmd import _logged_in_api_url

    if configured_api_url:
        return shell_api_url
    session_url = _logged_in_api_url()
    if session_url is None:
        return shell_api_url
    return f"{session_url}, the KV_API_URL kyvvu init writes into .env.example"


def whoami() -> None:
    """Print current user info and endpoint configuration."""
    from kyvvu_engine import KyvvuSettings

    api_key, api_url = require_cli_session()

    me = api_get("/api/v1/auth/me", api_key=api_key, api_url=api_url)
    email = me.get("email", "unknown")
    is_capped = bool(me.get("is_capped", False))
    is_suspended = bool(me.get("is_suspended", False))
    if is_capped:
        status = "\u2717 waiting to be admitted by Kyvvu"
    elif is_suspended:
        status = "\u2717 suspended in this workspace"
    else:
        status = "\u2713 active"

    project_env = project_settings_env(Path.cwd())
    settings = KyvvuSettings._from_environment(project_env)
    log_location = _log_location_line(settings, configured_api_url=bool(project_env.get("KV_API_URL")))
    # Incidents follow the same location + format sink model as traces and
    # default to the trace sink when KV_INCIDENT_LOCATION is unset.
    incident_location = settings.incident_location
    if incident_location:
        incident_display = incident_location
    else:
        # The log line above is already qualified when it needs to be;
        # repeating its whole parenthetical here doubled it.
        incident_display = "(inherits log location)"

    policy_source = _policy_source_line(settings)
    if emit_json({
        "email": email, "api_url": api_url,
        "status": "capped" if is_capped else "suspended" if is_suspended else "active",
        "log_location": log_location, "incidents": incident_display, "policy_source": policy_source,
    }):
        return

    typer.echo(f"Email:         {email}")
    typer.echo(f"API URL:       {api_url}")
    typer.echo(f"Status:        {status}")
    typer.echo(f"Log location:  {log_location}")
    typer.echo(f"Incidents:     {incident_display}")
    typer.echo(f"Policy source: {policy_source}")
