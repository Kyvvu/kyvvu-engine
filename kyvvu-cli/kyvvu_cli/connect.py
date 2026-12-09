# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Email-confirmed terminal signup and project agent credentials."""
from __future__ import annotations

import os
import re
import secrets
import tempfile
import time
from pathlib import Path

import httpx
import typer
from dotenv import dotenv_values

from kyvvu_cli import client as api_client
from kyvvu_cli import exit_codes
from kyvvu_cli.auth import _device_label
from kyvvu_cli.client import _handle_http_error, api_post
from kyvvu_cli.config import get_api_url, get_cli_auth, save_cli_auth
from kyvvu_cli.output import message

TERMS_URL = "https://kyvvu.com/terms-of-service/"


def _email_login(url: str, label: str) -> str:
    email = typer.prompt("Email").strip()
    started = api_post("/api/v1/auth/cli/email/start", json={"email": email, "device_label": label}, api_url=url)
    message(f"We sent a confirmation link to {email}. Open it, check the code, and approve to continue.")
    message(f"Device: {label}; code: {started['user_code']}")
    interval = int(started.get("interval", 5))
    deadline = time.monotonic() + int(started.get("expires_in", 900))
    with api_client._make_client(url) as client:
        while time.monotonic() < deadline:
            time.sleep(interval)
            try:
                response = client.post("/api/v1/auth/cli/token", json={"device_code": started["device_code"]})
            except httpx.TransportError:
                typer.echo(f"Could not reach {url}. Run kyvvu connect again.", err=True)
                raise typer.Exit(exit_codes.ERROR) from None
            data = response.json()
            if response.status_code == 200:
                return str(data["access_token"])
            error = data.get("error")
            if error == "authorization_pending":
                continue
            if error == "slow_down":
                interval += 5
                continue
            if error == "signup_required":
                message("Confirmed. Welcome, this is your first login.")
                name = typer.prompt("Name")
                message(f"Terms of Service: {TERMS_URL}")
                if not typer.confirm("Do you accept the terms of service?", default=False):
                    raise typer.Exit(exit_codes.ERROR)
                api_post("/api/v1/auth/cli/signup", json={
                    "device_code": started["device_code"], "name": name, "accepted_tos": True,
                }, api_url=url)
                continue
            if error:
                explanation = {
                    "expired_token": "This code has expired.",
                    "invalid_grant": "This device code is invalid or has already been used.",
                    "access_denied": "Login was denied.",
                }.get(error, "Login failed.")
                typer.echo(f"{explanation} Run kyvvu connect again.", err=True)
                raise typer.Exit(exit_codes.ERROR)
            _handle_http_error(response)
    typer.echo("This code has expired. Run kyvvu connect again.", err=True)
    raise typer.Exit(exit_codes.ERROR)


def _write_env(path: Path, key: str, url: str, agent: str) -> bool:
    """Replace credentials atomically; return whether a new .env was created."""
    if path.is_symlink():
        raise OSError("Refusing to replace a symlinked .env")
    created = not path.exists()
    content = path.read_text(encoding="utf-8") if not created else ""
    for name, value in (("KV_API_KEY", key), ("KV_API_URL", url), ("KV_AGENT_KEY", agent)):
        # dotenv single quotes escape backslashes and quotes.
        escaped = value.replace("\\", "\\\\").replace("'", "\\'")
        line = f"{name}='{escaped}'"
        pattern = rf"(?m)^(?:export\s+)?{name}\s*=.*$"
        content, count = re.subn(pattern, lambda _: line, content)
        if not count:
            content = content.rstrip("\n") + ("\n" if content else "") + line + "\n"
    if created:
        content = content.rstrip("\n") + "\nKV_ENVIRONMENT=development\n"
    fd, temporary = tempfile.mkstemp(prefix=".env-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

    return created


def connect(api_url: str | None = None, device_label: str | None = None, *,
            credential_provider: bool = False, agent_key: str | None = None) -> str:
    """Get a CLI session if necessary, then create and save one agent key."""
    url = (api_url or get_api_url()).rstrip("/")
    if any(char in url for char in "\r\n"):
        raise typer.BadParameter("API URL must be a single line")
    typer.echo(f"Using Kyvvu API at {url}", err=True)
    label = _device_label(device_label)
    session = get_cli_auth()
    pat = session.get("api_key") if session.get("api_url", "").rstrip("/") == url else None
    if not pat:
        pat = _email_login(url, label)
        save_cli_auth(pat, url)
    agent = agent_key or os.environ.get("KV_AGENT_KEY") or dotenv_values(".env", interpolate=False).get("KV_AGENT_KEY")
    if not agent:
        base = re.sub(r"[^A-Za-z0-9._:-]", "-", Path.cwd().name) or "agent"
        # Leave room for the suffix within the platform's 255-character identifier.
        agent = f"{base[:242]}-{secrets.token_hex(6)}"
    label = f"{label}-{secrets.token_hex(4)}"
    result = api_post("/api/v1/auth/api-keys", json={
        "name": label, "kind": "agent", "allowed_agent_keys": [agent],
    }, api_key=pat, api_url=url)
    key = str(result["key"])
    try:
        created = _write_env(Path(".env"), key, url, agent)
        ignore = Path(".gitignore")
        existing = ignore.read_text(encoding="utf-8") if ignore.exists() else ""
        if ".env" not in existing.splitlines():
            with ignore.open("a", encoding="utf-8") as stream:
                stream.write(("\n" if existing and not existing.endswith("\n") else "") + ".env\n")
    except OSError as exc:
        typer.echo(f"Could not write project credentials: {exc}", err=True)
        raise typer.Exit(exit_codes.ERROR) from None
    message(f'Created API key "{label}" and wrote KV_API_KEY, KV_API_URL and KV_AGENT_KEY to .env')
    if created:
        message("Wrote KV_ENVIRONMENT=development to the new .env; change it for production deployments.")
    message(f"Run your agent. It will appear at {url}#agents")
    message("Open the Manifests page, select a manifest, and assign it to your agent.")
    return key
