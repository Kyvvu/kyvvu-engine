# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Manifest CLI commands: list-manifests, assign-manifest, list-assignments."""
from __future__ import annotations

from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from kyvvu_cli.agents import resolve_agent_id
from kyvvu_cli.client import _make_client, api_delete, api_get, api_post, require_cli_session
from kyvvu_cli.output import emit_json, message

console = Console()


def list_manifests(repo_id: Optional[int] = None) -> None:
    """List available manifests from connected repositories."""
    api_key, api_url = require_cli_session()

    # Reuse a single HTTP connection across the repo/file fan-out below
    # instead of opening a fresh client per request.
    manifests: list[dict[str, object]] = []
    with _make_client(api_url) as client:
        repos = api_get("/api/v1/repos", api_key=api_key, api_url=api_url, client=client)
        if not repos:
            if emit_json([]):
                return
            typer.echo("No repositories connected.")
            typer.echo("Add manifests by linking a GitHub repo in your dashboard.")
            return

        table = Table(show_header=True, header_style="bold")
        table.add_column("MANIFEST")
        table.add_column("FILE", overflow="fold")
        table.add_column("REPO ID", justify="right", no_wrap=True, min_width=7)
        table.add_column("POLICIES", justify="right")
        table.add_column("VALID")

        found = False
        for repo in repos:
            if repo_id is not None and repo.get("id") != repo_id:
                continue
            try:
                result = api_get(
                    f"/api/v1/repos/{repo['id']}/read",
                    api_key=api_key, api_url=api_url, client=client,
                )
                source = f"{repo.get('owner', '?')}/{repo.get('name', '?')}"
                for f in result.get("files", []):
                    # Fetch manifest metadata for each file
                    try:
                        data = api_get(
                            f"/api/v1/repos/{repo['id']}/read/{f['path']}",
                            api_key=api_key, api_url=api_url, client=client,
                        )
                        m = data.get("manifest", {})
                        manifests.append({**m, "repo_id": repo["id"], "source": source, "path": f["path"]})
                        table.add_row(
                            m.get("name") or f["path"],
                            f["path"],
                            str(repo["id"]),
                            str(m.get("policy_count", "?")),
                            "\u2713" if m.get("valid") else "\u2717",
                        )
                    except Exception:
                        manifests.append({"repo_id": repo["id"], "source": source, "path": f["path"],
                                          "name": f["path"], "valid": None})
                        table.add_row(f["path"], f["path"], str(repo["id"]), "?", "?")
                    found = True
            except Exception:  # noqa: S112 - unreadable repository entries are skipped during listing
                continue

    if emit_json(manifests):
        return

    if not found:
        typer.echo("No manifest files found in connected repositories.")
        return

    console.print(table, soft_wrap=True)


def assign_manifest(
    agent_id: str,
    repo_id: int,
    manifest_path: str,
) -> None:
    """Assign a manifest to an agent."""
    api_key, api_url = require_cli_session()

    # No catch-all here: api_post already prints the platform's own one-line
    # reason and exits 1. A catch-all used to intercept that exit, because
    # typer.Exit is a RuntimeError and not a SystemExit, and print
    # "Failed to assign manifest: 1" after it.
    agent_id = resolve_agent_id(agent_id, api_key=api_key, api_url=api_url)
    result = api_post(
        "/api/v1/assignments",
        json={
            "agent_id": agent_id,
            "repo_id": repo_id,
            "manifest_path": manifest_path,
        },
        api_key=api_key, api_url=api_url,
    )
    name = result.get("manifest_name") or manifest_path
    count = result.get("policy_count", 0)
    message(
        f"\u2713 Assigned '{name}' to agent {agent_id} ({count} policies created). "
        f"Assignment id: {result.get('id', '?')}"
    )


def list_assignments(agent_id: Optional[str] = None) -> None:
    """List manifest assignments."""
    api_key, api_url = require_cli_session()

    params: dict[str, str] = {}
    if agent_id:
        params["agent_id"] = resolve_agent_id(agent_id, api_key=api_key, api_url=api_url)

    assignments = api_get("/api/v1/assignments", params=params, api_key=api_key, api_url=api_url)
    if emit_json(assignments):
        return

    if not assignments:
        typer.echo("No assignments found.")
        return

    table = Table(show_header=True, header_style="bold")
    table.add_column("ID", justify="right")
    table.add_column("AGENT")
    table.add_column("MANIFEST")
    table.add_column("POLICIES", justify="right")
    table.add_column("SHA")
    table.add_column("ASSIGNED AT")

    for a in assignments:
        sha = (a.get("manifest_sha") or "")[:7]
        table.add_row(
            str(a.get("id", "?")),
            a.get("agent_id", "?"),
            a.get("manifest_name") or a.get("manifest_path", "?"),
            str(a.get("policy_count", 0)),
            sha,
            a.get("created_at", "?")[:10] if a.get("created_at") else "?",
        )

    console.print(table)


def unassign_manifest(assignment_id: int) -> None:
    """Remove a manifest assignment (disables its policies)."""
    api_key, api_url = require_cli_session()

    api_delete(f"/api/v1/assignments/{assignment_id}", api_key=api_key, api_url=api_url)
    message(f"\u2713 Assignment {assignment_id} removed. Policies disabled.")
