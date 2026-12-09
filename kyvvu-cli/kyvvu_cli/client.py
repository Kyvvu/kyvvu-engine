# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Thin httpx wrapper with auth header injection and error handling."""
from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Any, Dict, Iterator, Optional, Tuple

import httpx
import typer

from kyvvu_cli import exit_codes
from kyvvu_cli.config import get_api_url, get_cli_auth, get_session_api_url


def _handle_http_error(
    resp: httpx.Response, context: str = "", *, auth_type: str = "jwt",
) -> None:
    """Print a clear error message for HTTP failures and exit."""
    if resp.status_code == 401:
        if auth_type == "api_key":
            typer.echo(
                "API key rejected. Check that KV_API_KEY is set to a valid key.",
                err=True,
            )
        else:
            typer.echo("Your session has expired. Run `kyvvu login` to continue.", err=True)
        raise typer.Exit(exit_codes.AUTH_REQUIRED)
    if resp.status_code == 429:
        retry = resp.headers.get("Retry-After", "a few minutes")
        typer.echo(f"Too many attempts. Try again in {retry}.", err=True)
        raise typer.Exit(exit_codes.ERROR)
    if resp.status_code == 403:
        typer.echo(
            "You don't have permission for this action. "
            "Your account may be pending verification — try `kyvvu whoami`.",
            err=True,
        )
        raise typer.Exit(exit_codes.AUTH_REQUIRED)
    if resp.status_code == 422:
        detail, code = _error_detail(resp)
        typer.echo(f"Validation error{_code_suffix(code)}: {detail}", err=True)
        raise typer.Exit(exit_codes.ERROR)
    if resp.status_code >= 400:
        detail, code = _error_detail(resp)
        typer.echo(f"Error ({resp.status_code}{' ' + code if code else ''}): {detail}", err=True)
        raise typer.Exit(exit_codes.ERROR)


# A non-JSON error body (a proxy's HTML page, say) is cut to this many
# characters so the message stays one readable line.
_MAX_RAW_ERROR_CHARS = 300


def _code_suffix(code: Optional[str]) -> str:
    return f" ({code})" if code else ""


def _format_detail(detail: Any) -> str:
    """Render an API ``detail`` as one line.

    ``detail`` is a string for the platform's own errors, and a list of
    ``{"loc", "msg"}`` objects for a request FastAPI refused on validation.
    """
    if isinstance(detail, str):
        return detail
    if isinstance(detail, list):
        parts = []
        for item in detail:
            if isinstance(item, dict) and "msg" in item:
                loc = ".".join(str(x) for x in item.get("loc", []) if x != "body")
                parts.append(f"{loc}: {item['msg']}" if loc else str(item["msg"]))
            else:
                parts.append(str(item))
        return "; ".join(parts)
    return str(detail)


def _error_detail(resp: httpx.Response) -> Tuple[str, Optional[str]]:
    """Return ``(detail, code)`` from an API error response.

    The platform answers every error as ``{"detail": ..., "code"?: ...}``. The person at the terminal
    needs those two, not the JSON body
    they arrived in. A body that is not that shape is shown raw, on one line.
    """
    try:
        body = resp.json()
    except Exception:
        body = None
    if isinstance(body, dict) and "detail" in body:
        code = body.get("code")
        return _format_detail(body["detail"]), str(code) if code else None
    raw = " ".join(resp.text.split()) or resp.reason_phrase or "no response body"
    if len(raw) > _MAX_RAW_ERROR_CHARS:
        raw = raw[:_MAX_RAW_ERROR_CHARS] + "..."
    return raw, None


def _make_client(api_url: Optional[str] = None, timeout: float = 15.0) -> httpx.Client:
    """Create an httpx client pointed at the API."""
    base = api_url or get_api_url()
    return httpx.Client(base_url=base, timeout=timeout)


@contextmanager
def _client_ctx(
    client: Optional[httpx.Client], api_url: Optional[str] = None
) -> Iterator[httpx.Client]:
    """Yield *client* if provided (caller owns it), else a fresh one-shot client.

    Lets callers reuse a single connection across a fan-out of requests while
    keeping the single-call path unchanged (a fresh client per call).
    """
    if client is not None:
        yield client
    else:
        with _make_client(api_url) as owned:
            yield owned


def api_post(
    path: str,
    json: Optional[Dict[str, Any]] = None,
    *,
    jwt: Optional[str] = None,
    api_key: Optional[str] = None,
    api_url: Optional[str] = None,
    client: Optional[httpx.Client] = None,
) -> Dict[str, Any]:
    """POST to the Kyvvu API with auth. Returns parsed JSON.

    Pass *client* to reuse a single connection across multiple calls.
    """
    headers: Dict[str, str] = {"Content-Type": "application/json"}
    if jwt:
        headers["Authorization"] = f"Bearer {jwt}"
    elif api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    try:
        with _client_ctx(client, api_url) as c:
            resp = c.post(path, json=json, headers=headers)
    except httpx.TimeoutException:
        url = api_url or get_api_url()
        typer.echo(
            f"Error: Could not reach the Kyvvu platform at {url} (timed out).\n"
            "Check your network connection and KV_API_URL.",
            err=True,
        )
        raise typer.Exit(exit_codes.ERROR)
    except httpx.ConnectError:
        url = api_url or get_api_url()
        typer.echo(f"Could not reach {url}. Check your network connection or --api-url.", err=True)
        raise typer.Exit(exit_codes.ERROR)

    _handle_http_error(resp, path, auth_type="api_key" if api_key else "jwt")
    return resp.json()  # type: ignore[no-any-return]


def api_get(
    path: str,
    params: Optional[Dict[str, Any]] = None,
    *,
    jwt: Optional[str] = None,
    api_key: Optional[str] = None,
    api_url: Optional[str] = None,
    client: Optional[httpx.Client] = None,
) -> Any:
    """GET from the Kyvvu API with auth. Returns parsed JSON.

    Pass *client* to reuse a single connection across multiple calls.
    """
    headers: Dict[str, str] = {}
    if jwt:
        headers["Authorization"] = f"Bearer {jwt}"
    elif api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    try:
        with _client_ctx(client, api_url) as c:
            resp = c.get(path, params=params, headers=headers)
    except httpx.TimeoutException:
        url = api_url or get_api_url()
        typer.echo(
            f"Error: Could not reach the Kyvvu platform at {url} (timed out).\n"
            "Check your network connection and KV_API_URL.",
            err=True,
        )
        raise typer.Exit(exit_codes.ERROR)
    except httpx.ConnectError:
        url = api_url or get_api_url()
        typer.echo(f"Could not reach {url}. Check your network connection or --api-url.", err=True)
        raise typer.Exit(exit_codes.ERROR)

    _handle_http_error(resp, path, auth_type="api_key" if api_key else "jwt")
    return resp.json()

def api_delete(
    path: str,
    *,
    jwt: Optional[str] = None,
    api_key: Optional[str] = None,
    api_url: Optional[str] = None,
    client: Optional[httpx.Client] = None,
) -> None:
    """DELETE to the Kyvvu API with auth.

    Pass *client* to reuse a single connection across multiple calls.
    """
    headers: Dict[str, str] = {}
    if jwt:
        headers["Authorization"] = f"Bearer {jwt}"
    elif api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    try:
        with _client_ctx(client, api_url) as c:
            resp = c.delete(path, headers=headers)
    except httpx.TimeoutException:
        url = api_url or get_api_url()
        typer.echo(f"Error: Could not reach {url} (timed out).", err=True)
        raise typer.Exit(exit_codes.ERROR)
    except httpx.ConnectError:
        url = api_url or get_api_url()
        typer.echo(f"Could not reach {url}.", err=True)
        raise typer.Exit(exit_codes.ERROR)

    _handle_http_error(resp, path, auth_type="api_key" if api_key else "jwt")


def require_cli_session() -> tuple[str, str]:
    """Return the stored CLI token and its URL, or prompt the user to log in."""
    cli_auth = get_cli_auth()
    api_key = cli_auth.get("api_key")
    if not api_key:
        typer.echo("Run `kyvvu login` to continue.", err=True)
        raise typer.Exit(exit_codes.AUTH_REQUIRED)
    session_url = get_session_api_url(cli_auth)
    exported_url = os.environ.get("KV_API_URL")
    if exported_url and exported_url.rstrip("/") != session_url:
        typer.echo(f"Using CLI session server {session_url}.", err=True)
    return str(api_key), session_url
