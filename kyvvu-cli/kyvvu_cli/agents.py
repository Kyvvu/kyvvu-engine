# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Agent inspection command: list-agents, and agent key -> id resolution."""
from __future__ import annotations

import re
from typing import Any, Optional

import typer
from rich.console import Console
from rich.table import Table

from kyvvu_cli import exit_codes
from kyvvu_cli.client import api_get, require_cli_session
from kyvvu_cli.output import emit_json

console = Console()

# The platform's agent ids: ``agent_`` plus hex (``agents/service.py``).
_AGENT_ID_RE = re.compile(r"agent_[0-9a-f]+")


def _fetch_agents(
    api_key: str,
    api_url: str,
    *,
    environment: Optional[str] = None,
    include_inactive: bool = False,
) -> list[Any]:
    """Return the workspace's agents from ``GET /api/v1/agents``.

    The platform filters out deactivated agents unless ``include_inactive=true``
    is sent, so the filtering is the server's, not ours.
    """
    params: dict[str, str] = {"limit": "1000"}
    if environment:
        params["environment"] = environment
    if include_inactive:
        params["include_inactive"] = "true"
    agents = api_get("/api/v1/agents", params=params, api_key=api_key, api_url=api_url)
    if isinstance(agents, dict) and "items" in agents:
        agents = agents["items"]
    if not isinstance(agents, list):
        agents = [agents] if agents else []
    return agents


def resolve_agent_id(value: str, *, api_key: str, api_url: str) -> str:
    """Return the platform ``agent_id`` for *value*, an agent id or an agent key.

    ``--agent-id`` used to take only the platform-assigned ``agent_...`` id,
    and a key was answered with ``404 Agent not found``. A value shaped
    like an id is passed through untouched; anything else is looked up among
    the workspace's active agents by ``agent_key``, in the one list call
    ``list-agents`` makes.

    Args:
        value: What the user passed to ``--agent-id``.
        api_key: The CLI PAT.
        api_url: The platform URL.

    Returns:
        The agent's ``agent_id``.

    Raises:
        typer.Exit: With status 1 when no agent, or more than one, has that key.
    """
    value = value.strip("\"'")
    if _AGENT_ID_RE.fullmatch(value):
        return value
    matches = [
        a for a in _fetch_agents(api_key, api_url)
        if a.get("agent_key") == value
    ]
    ids = [str(a.get("agent_id", a.get("id", ""))) for a in matches]
    if len(ids) == 1:
        return ids[0]
    if not ids:
        typer.echo(
            f"No active agent with id or key '{value}' in this workspace. "
            "Run `kyvvu agent list` to see them.",
            err=True,
        )
    else:
        typer.echo(
            f"More than one agent has the key '{value}' ({', '.join(ids)}). "
            "Pass the agent id instead.",
            err=True,
        )
    raise typer.Exit(exit_codes.ERROR)


def list_agents(
    environment: Optional[str] = None,
    include_inactive: bool = False,
) -> None:
    """List registered agents.

    Args:
        environment: Only agents in this environment.
        include_inactive: Also list deactivated agents. Sent to the platform
            as ``include_inactive=true``; it never returns them otherwise.
    """
    api_key, api_url = require_cli_session()

    agents = _fetch_agents(
        api_key, api_url, environment=environment, include_inactive=include_inactive
    )

    if emit_json(agents):
        return

    if not agents:
        typer.echo("No agents found.")
        return

    table = Table(show_header=True, header_style="bold")
    table.add_column("AGENT_KEY", no_wrap=True, min_width=max(len(a.get("agent_key", "")) for a in agents))
    table.add_column("AGENT_ID")
    table.add_column("NAME")
    table.add_column("ENVIRONMENT")
    table.add_column("ACTIVE")

    for a in agents:
        table.add_row(
            a.get("agent_key", ""),
            a.get("agent_id", a.get("id", "")),
            a.get("name") or a.get("agent_key") or a.get("agent_id", ""),
            a.get("environment", ""),
            "\u2713" if a.get("active", True) else "\u2717",
        )

    console.print(table, soft_wrap=True)
