# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Offline documentation lookup from installed package metadata and contracts."""

from __future__ import annotations

from kyvvu_cli import exit_codes

import inspect
import json
from importlib import metadata
from pathlib import Path
from urllib.parse import quote

import typer

DOCS_ROOT = "https://docs.kyvvu.com"
DISTRIBUTIONS = ("kyvvu-cli", "kyvvu-engine")


def documentation_url(distribution: str) -> str:
    """Return the alias for the version installed, without fetching the site."""
    return f"{DOCS_ROOT}/v/{quote(distribution, safe='')}/{quote(metadata.version(distribution), safe='')}/"


def docs() -> None:
    """Print documentation and agent-index URLs for installed Kyvvu packages."""
    from kyvvu_cli.cli_plugins import cli_plugins

    providers = {plugin.distribution for plugin in cli_plugins() if plugin.distribution}
    providers.update(
        name for dist in metadata.distributions()
        if (name := dist.metadata["Name"] or "").lower().replace("_", "-").startswith("kyvvu")
    )
    for distribution in sorted(set(DISTRIBUTIONS) | providers):
        try:
            url = documentation_url(distribution)
        except metadata.PackageNotFoundError:
            continue
        typer.echo(f"{distribution}: {url}\n  Agent index: {url}llms.txt")


def explain(name: str) -> None:
    """Print a rule's registered contract or a public exception's docstring."""
    import kyvvu_engine

    rules = kyvvu_engine.PolicyRule.get_all_rules()
    if name in rules:
        typer.echo(json.dumps({"rule_type": name, **rules[name]}, indent=2, sort_keys=True))
        return
    for package, distribution in ((kyvvu_engine, "kyvvu-engine"),):
        for exported in package.__all__:
            if name not in (exported, f"{package.__name__}.{exported}"):
                continue
            value = getattr(package, exported)
            if not inspect.isclass(value) or not issubclass(value, BaseException):
                continue
            qualified = f"{package.__name__}.{exported}"
            anchor = qualified.replace(".", "").lower()
            typer.echo(
                f"{qualified}\n\n{inspect.getdoc(value) or ''}\n\n"
                f"{documentation_url(distribution)}reference/generated/errors/#{anchor}"
            )
            return
    typer.echo(f"Unknown rule or public exception: {name}", err=True)
    raise typer.Exit(exit_codes.ERROR)


def schema_manifest(validate: Path | None) -> None:
    """Print the installed editor schema or validate using native engine code."""
    from kyvvu_engine import PolicyEngine, PolicyLoadError, manifest_schema, parse_manifest

    if validate is None:
        typer.echo(json.dumps(manifest_schema(), indent=2, sort_keys=True))
        return
    try:
        parsed = parse_manifest(validate.read_text(encoding="utf-8"))
        if not parsed.valid:
            typer.echo("\n".join(parsed.errors), err=True)
            raise typer.Exit(exit_codes.ERROR)
        PolicyEngine().load_policies(parsed.policy_dicts())
    except (OSError, UnicodeError, PolicyLoadError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(exit_codes.ERROR) from error
    for warning in parsed.warnings:
        typer.echo(f"Warning: {warning}", err=True)
    typer.echo(f"Valid manifest: {parsed.name} ({len(parsed.policies)} policies)")
