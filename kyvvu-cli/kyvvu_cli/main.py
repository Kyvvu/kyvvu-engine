# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Kyvvu CLI — main typer application."""
from __future__ import annotations

import os
import sys
from functools import wraps
from inspect import signature
from pathlib import Path
from typing import Any, Callable, Optional

import typer

from kyvvu_cli import exit_codes
from kyvvu_cli.__version__ import __version__
from kyvvu_cli.cli_plugins import CliPlugin, cli_plugins, warn
from kyvvu_cli.command_group import CommandGroup
from kyvvu_cli.output import current_options, emit_json, message, renamed


def _register_engine_client() -> None:
    """Import the engine without letting project settings configure the CLI."""
    flag = "KYVVU_ENGINE_SKIP_DOTENV"
    previous = os.environ.get(flag)
    os.environ[flag] = "1"
    try:
        from kyvvu_engine import register_client
    finally:
        if previous is None:
            del os.environ[flag]
        else:
            os.environ[flag] = previous
    if "upgrade_command" in signature(register_client).parameters:
        register_client("kyvvu-cli", __version__, upgrade_command="uv tool upgrade kyvvu-cli")
    else:
        register_client("kyvvu-cli", __version__)


_register_engine_client()

app = typer.Typer(
    name="kyvvu",
    cls=CommandGroup,
    help=(
        "The kyvvu command: try policies offline, scaffold and diagnose agents, "
        "manage platform agents and manifests."
    ),
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"kyvvu {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True,
        help="Print version and exit.",
    ),
    verbose: int = typer.Option(0, "--verbose", "-v", count=True, help="More detail on stderr; repeat for more."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Only errors on stderr."),
    no_color: bool = typer.Option(False, "--no-color", help="Disable colour (also NO_COLOR)."),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable inspection data on stdout."),
) -> None:
    """Print the version, or run one of the kyvvu commands; ``help=`` above describes the command."""
    from functools import partial

    from kyvvu_cli.connect import connect
    from kyvvu_cli.config import get_api_url
    ctx.meta["kyvvu.connect"] = partial(connect, credential_provider=True)
    ctx.meta["kyvvu.api_url"] = get_api_url
    if any(plugin.app is not None and plugin.name == ctx.invoked_subcommand for plugin in cli_plugins()):
        from kyvvu_cli.project_environment import project_evaluation_settings

        ctx.with_resource(project_evaluation_settings(
            Path.cwd(), default_environment="development" if ctx.invoked_subcommand == "try" else None,
            export_environment=ctx.invoked_subcommand == "try",
        ))
    output = current_options()
    output.json = json_output
    output.verbose = verbose
    output.quiet = quiet
    if verbose and not quiet:
        message(f"Running kyvvu {ctx.invoked_subcommand}")
        if verbose > 1:
            message(f"CLI version: {__version__}; Python: {sys.version.split()[0]}")


# ---------------------------------------------------------------------------
# Auth commands
# ---------------------------------------------------------------------------


@app.command("connect")
def connect_cmd(
    api_url: Optional[str] = typer.Option(None, "--api-url", help="Kyvvu API URL"),
    device_label: Optional[str] = typer.Option(None, "--device-label", help="Device and API key label"),
    agent_key: Optional[str] = typer.Option(None, "--agent-key", help="Select an existing agent identifier"),
) -> None:
    """Confirm your email and write an agent API key to .env."""
    from kyvvu_cli.connect import connect
    connect(api_url, device_label, agent_key=agent_key)


@app.command("login")
def auth(
    api_url: Optional[str] = typer.Option(None, "--api-url", help="Kyvvu API URL"),
    device_label: Optional[str] = typer.Option(
        None, "--device-label", help="Label for this device (defaults to hostname)"
    ),
) -> None:
    """Log in via the device-code flow."""
    from kyvvu_cli.auth import auth as _auth
    _auth(api_url=api_url, device_label=device_label)


@app.command()
def logout() -> None:
    """Log out (clear auth session, keep API key)."""
    from kyvvu_cli.auth import logout as _logout
    _logout()


@app.command()
def whoami() -> None:
    """Show current user info, account status, and endpoint configuration."""
    from kyvvu_cli.auth import whoami as _whoami
    _whoami()


# ---------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------

template_app = typer.Typer(
    help="Inspect behavior templates supplied by installed packages.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)
app.add_typer(template_app, name="template")


@template_app.command("show")
def template_show(
    name: str = typer.Argument(
        ..., help="Template name from the decorator integration or another installed integration package."
    ),
    python: Optional[Path] = typer.Option(None, "--python", help="Project Python interpreter or virtual environment."),
) -> None:
    """Print an installed template to stdout, to copy and edit.

    Works from any install, including a wheel:
    After installing ``kyvvu-langchain``, for example, use
    ``kyvvu template show langchain > my.yaml``. A custom template replaces
    the supplied template, so start from a copy that covers every task boundary.
    """
    from importlib.resources.abc import Traversable

    from importlib.metadata import EntryPoint, entry_points
    from kyvvu_cli.project_environment import inspected_environment

    try:
        project = inspected_environment(python)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(exit_codes.ERROR) from exc
    interpreter = project.interpreter if project else sys.executable
    message(f"Inspecting Python: {interpreter}")
    if project is not None:
        try:
            path = project.templates[name]
        except KeyError:
            typer.echo(
                f"No installed template named {name!r} in {interpreter}. "
                f"Available: {', '.join(sorted(project.templates))}",
                err=True,
            )
            raise typer.Exit(exit_codes.ERROR) from None
        typer.echo(path.read_text(encoding="utf-8"), nl=False)
        return

    templates: dict[str, EntryPoint] = {}
    for entry in entry_points(group="kyvvu.templates"):
        if entry.name in templates:
            previous = templates[entry.name]
            raise ValueError(f"Template {entry.name!r} is declared by both {previous.dist!r} and {entry.dist!r}")
        templates[entry.name] = entry

    try:
        entry = templates[name]
        distribution = entry.dist
        if distribution is None:
            raise ValueError(f"Template {name!r} has no declaring distribution")
        # A provider may import the decorator integration from its package __init__.
        # Installed wheels carry their YAML in RECORD, so read that resource
        # without importing the provider. Source-only providers still use the
        # entry point's declared Traversable.
        resource_path = f"{entry.module.replace('.', '/')}/{name}.template.yaml"
        packaged = next((file for file in (distribution.files or ()) if str(file) == resource_path), None)
        if packaged is not None:
            # Path(...) so the call type-checks on every supported Python:
            # 3.11's importlib.metadata SimplePath.read_text takes no encoding.
            text = Path(str(distribution.locate_file(packaged))).read_text(encoding="utf-8")
        else:
            resource = entry.load()
            if not isinstance(resource, Traversable) or not resource.is_file():
                raise ValueError(f"Template {name!r} must point to a file resource")
            text = resource.read_text(encoding="utf-8")
    except KeyError:
        typer.echo(
            f"No installed template named {name!r}. Available: {', '.join(sorted(templates))}",
            err=True,
        )
        raise typer.Exit(exit_codes.ERROR)
    typer.echo(text, nl=not text.endswith("\n"))


# ---------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------


def _plugin_status(plugin: CliPlugin) -> str | None:
    """Normalize a plugin's plain-data status, isolating a broken provider."""
    if plugin.status is None:
        return "installed"
    try:
        status = plugin.status()
        if not isinstance(status, str):
            raise TypeError("status must return a string")
        return ' '.join(status.splitlines())
    except Exception as exc:
        warn(plugin.name, exc)
        return None


@app.command()
def integrations() -> None:
    """List harness integrations and framework integrations with install commands."""
    plugins = cli_plugins()
    harnesses: list[dict[str, str]] = []
    frameworks: dict[str, str] = {}
    for plugin in plugins:
        install_hint = plugin.install_hint or "See https://docs.kyvvu.com/"
        if plugin.kind == "framework":
            frameworks[plugin.name] = install_hint
        else:
            host = {"name": plugin.name, "status": _plugin_status(plugin) or "unavailable",
                    "install": install_hint}
            harnesses.append(host)
    if emit_json({"harness_integrations": harnesses, "framework_integrations": frameworks}):
        return
    typer.echo("Harness integrations")
    for host in harnesses:
        if host["status"] == "unavailable":
            continue
        typer.echo(f"{host['name']}: {host['status']}")
        if "install" in host:
            typer.echo(f"  install: {host['install']}")
    typer.echo("Framework integrations")
    for name, install in frameworks.items():
        typer.echo(f"{name}: {install}")
    if not plugins:
        typer.echo("Install an integration for your harness or framework: https://docs.kyvvu.com/")
    # Integrations register in the Python environment they are installed into, which is often
    # a project virtualenv or their own tool environment rather than this CLI's.
    typer.echo(f"Listed from this CLI's Python environment ({sys.prefix}). Integrations installed elsewhere")
    typer.echo("are not shown; to add one here: uv tool install kyvvu-cli --with <package>")


@app.command()
def doctor(
    api_url: Optional[str] = typer.Option(
        None, "--api-url", help="Kyvvu API URL for connectivity and agent checks (overrides KV_API_URL)"
    ),
    agent_key: Optional[str] = typer.Option(
        None,
        "--agent-key",
        help="Agent to diagnose. Defaults to KV_AGENT_KEY; without one the "
             "policy and trace-sink checks cannot resolve an API policy set.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON instead of a report."),
    python: Optional[Path] = typer.Option(None, "--python", help="Project Python interpreter or virtual environment."),
) -> None:
    """Diagnose this machine: versions, credentials, and what is actually enforced."""
    from kyvvu_cli.doctor import doctor as _doctor
    _doctor(api_url=api_url, agent_key=agent_key, as_json=json_output or current_options().json, python=python)


# ---------------------------------------------------------------------------
# Inspection commands
# ---------------------------------------------------------------------------


@app.command()
def docs() -> None:
    """Print versioned documentation and agent indexes for installed packages."""
    from kyvvu_cli.documentation import docs as _docs
    _docs()


@app.command()
def explain(name: str = typer.Argument(..., help="A rule name or public exception class.")) -> None:
    """Explain an installed rule or exception without contacting the platform."""
    from kyvvu_cli.documentation import explain as _explain
    _explain(name)


agent_app = typer.Typer(help="Inspect agents and manage manifest assignments.", no_args_is_help=True)
manifest_app = typer.Typer(help="Inspect and validate policy manifests.", no_args_is_help=True)
policy_app = typer.Typer(help="Inspect active policies.", no_args_is_help=True)
app.add_typer(agent_app, name="agent")
app.add_typer(manifest_app, name="manifest")
app.add_typer(policy_app, name="policy")


@manifest_app.command("schema")
def manifest_schema() -> None:
    """Print the installed manifest editor schema."""
    from kyvvu_cli.documentation import schema_manifest
    schema_manifest(None)


@manifest_app.command("validate")
def manifest_validate(
    file: Path = typer.Argument(..., help="Manifest YAML to validate with the parser and engine."),
) -> None:
    """Validate a manifest offline using the native parser and engine."""
    from kyvvu_cli.documentation import schema_manifest
    schema_manifest(file)


schema_app = typer.Typer(no_args_is_help=True)
app.add_typer(schema_app, name="schema", hidden=True)


@schema_app.command("manifest", hidden=True)
def schema_manifest(validate: Optional[Path] = typer.Option(None, "--validate")) -> None:
    """Compatibility alias for manifest schema and validate."""
    if validate is None:
        renamed("schema manifest", "manifest schema")
        manifest_schema()
    else:
        renamed("schema manifest --validate FILE", "manifest validate FILE")
        manifest_validate(validate)


@agent_app.command("list")
def list_agents_cmd(
    environment: Optional[str] = typer.Option(
        None, "--environment",
        help="Filter by environment (development, qa, staging, production)",
    ),
    include_inactive: bool = typer.Option(
        False, "--include-inactive", help="Include inactive (deactivated) agents",
    ),
) -> None:
    """List registered agents."""
    from kyvvu_cli.agents import list_agents
    list_agents(environment=environment, include_inactive=include_inactive)


@policy_app.command("list")
def list_policies_cmd(
    agent_id: Optional[str] = typer.Option(
        None, "--agent-id", help="Filter by agent: its agent_... id or its agent key",
    ),
    enforcement_point: Optional[str] = typer.Option(
        None,
        "--enforcement-point",
        help="Filter by enforcement point (agent_registration, step_execution)",
    ),
    enabled: Optional[bool] = typer.Option(None, "--enabled/--disabled", help="Filter by enabled state"),
) -> None:
    """List policies."""
    from kyvvu_cli.policies import list_policies
    list_policies(agent_id=agent_id, enforcement_point=enforcement_point, enabled=enabled)


# ---------------------------------------------------------------------------
# Manifest commands
# ---------------------------------------------------------------------------


@manifest_app.command("list")
def list_manifests_cmd(
    repo_id: Optional[int] = typer.Option(None, "--repo-id", help="Filter by repo ID"),
) -> None:
    """List available manifests from connected repositories."""
    from kyvvu_cli.manifests import list_manifests
    list_manifests(repo_id=repo_id)


@agent_app.command("assign")
def assign_manifest_cmd(
    agent_id: str = typer.Option(
        ..., "--agent-id", help="The agent: its agent_... id or its agent key",
    ),
    repo_id: int = typer.Option(..., "--repo-id", help="Repository ID"),
    manifest: str = typer.Option(..., "--manifest", help="Manifest file path"),
) -> None:
    """Assign a manifest to an agent."""
    from kyvvu_cli.manifests import assign_manifest
    assign_manifest(agent_id=agent_id, repo_id=repo_id, manifest_path=manifest)


@agent_app.command("assignments")
def list_assignments_cmd(
    agent_id: Optional[str] = typer.Option(
        None, "--agent-id", help="Filter by agent: its agent_... id or its agent key",
    ),
) -> None:
    """List manifest assignments."""
    from kyvvu_cli.manifests import list_assignments
    list_assignments(agent_id=agent_id)


@agent_app.command("unassign")
def unassign_manifest_cmd(
    assignment_id: int = typer.Option(
        ..., "--assignment-id", help="Assignment ID (the ID column of agent assignments)",
    ),
) -> None:
    """Remove a manifest assignment."""
    from kyvvu_cli.manifests import unassign_manifest
    unassign_manifest(assignment_id=assignment_id)


# ---------------------------------------------------------------------------
# Local policy check
# ---------------------------------------------------------------------------


@app.command("check")
def check_cmd(
    manifest: list[str] = typer.Option(..., "--manifest", "-m", help="Local manifest YAML (repeatable)."),
    steps: str = typer.Option(..., "--steps", help="YAML or JSON behavior path; - reads stdin."),
    json_output: bool = typer.Option(False, "--json", help="Emit the try JSON report."),
) -> None:
    """Evaluate local steps and exit with the policy decision, without a network or account."""
    from kyvvu_cli.check import check
    check(manifest, steps, json_output or current_options().json)


# ---------------------------------------------------------------------------
# Project bootstrap
# ---------------------------------------------------------------------------


@app.command("init")
def init_cmd(
    project_name: Optional[str] = typer.Argument(None, help="Project directory name"),
) -> None:
    """Create a new Kyvvu agent project."""
    from kyvvu_cli.init_cmd import init
    init(project_name=project_name)


for _plugin in cli_plugins():
    if _plugin.app is not None:
        app.add_typer(_plugin.app, name=_plugin.name)


def _alias(old: str, new: str, handler: Callable[..., Any]) -> None:
    @wraps(handler)
    def invoke(*args: Any, **kwargs: Any) -> Any:
        renamed(old, new)
        return handler(*args, **kwargs)
    app.command(old, hidden=True)(invoke)


for _old, _new, _handler in (
    ("auth", "login", auth),
    ("list-agents", "agent list", list_agents_cmd),
    ("list-policies", "policy list", list_policies_cmd),
    ("list-manifests", "manifest list", list_manifests_cmd),
    ("assign-manifest", "agent assign", assign_manifest_cmd),
    ("list-assignments", "agent assignments", list_assignments_cmd),
    ("unassign-manifest", "agent unassign", unassign_manifest_cmd),
):
    _alias(_old, _new, _handler)


@app.command("version")
def version_cmd() -> None:
    """Print the installed CLI version."""
    _version_callback(True)
