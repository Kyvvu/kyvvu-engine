# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Policy inspection command: list-policies."""
from __future__ import annotations

from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from kyvvu_cli.agents import resolve_agent_id
from kyvvu_cli.client import api_get, require_cli_session
from kyvvu_cli.output import emit_json

console = Console()


def list_policies(
    agent_id: Optional[str] = None,
    enforcement_point: Optional[str] = None,
    enabled: Optional[bool] = None,
) -> None:
    """List policies."""
    api_key, api_url = require_cli_session()

    params: dict[str, str] = {"limit": "1000"}
    if agent_id:
        params["agent_id"] = resolve_agent_id(agent_id, api_key=api_key, api_url=api_url)
    if enforcement_point:
        params["enforcement_point"] = enforcement_point
    if enabled is not None:
        params["enabled"] = str(enabled).lower()

    policies = api_get("/api/v1/policies", params=params, api_key=api_key, api_url=api_url)
    if isinstance(policies, dict) and "items" in policies:
        policies = policies["items"]
    if not isinstance(policies, list):
        policies = [policies] if policies else []

    if emit_json(policies):
        return

    if not policies:
        typer.echo("No policies found.")
        return

    table = Table(show_header=True, header_style="bold")
    table.add_column("NAME")
    table.add_column("ENFORCEMENT POINT")
    table.add_column("RULE_TYPE")
    table.add_column("SEVERITY")
    table.add_column("SOURCE")
    table.add_column("ENABLED")

    for p in policies:
        source = p.get("source_template") or ("manifest" if p.get("assignment_id") else "-")
        table.add_row(
            p.get("name", ""),
            p.get("enforcement_point", ""),
            p.get("rule_type", ""),
            p.get("severity", ""),
            source,
            "\u2713" if p.get("enabled", True) else "\u2717",
        )

    console.print(table)
