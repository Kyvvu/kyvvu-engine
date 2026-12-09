# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Project bootstrap: kyvvu init."""
from __future__ import annotations

from pathlib import Path
from string import Template
from typing import Optional

import typer

from kyvvu_cli import exit_codes
from kyvvu_cli.config import get_cli_auth
from kyvvu_cli.output import message
from kyvvu_cli.supported import SDK_REQUIREMENT, SDK_VERSION

_TEMPLATE_DIR = Path(__file__).parent / "templates" / "default"

#: What ``agent.py`` uses when ``KV_API_URL`` is unset.
_DEFAULT_API_URL = "https://platform.kyvvu.com"

_FILES = {
    "agent.py": "agent.py.tmpl",
    "requirements.txt": "requirements.txt.tmpl",
    ".env.example": "env.example.tmpl",
    ".gitignore": "gitignore.tmpl",
    "README.md": "README.md.tmpl",
    "AGENTS.md": "AGENTS.md.tmpl",
}


def _logged_in_api_url() -> Optional[str]:
    """The API URL of the stored CLI session, when it is not the default.

    Read the way ``kyvvu whoami`` reads it: the ``[cli]`` section that
    ``kyvvu login`` writes. ``init`` needs no session, so an unreadable config
    is treated as no session rather than an error.

    Returns:
        The session's URL without a trailing slash, or ``None`` when there is
        no session or it is logged in to the default URL.
    """
    try:
        url = str(get_cli_auth().get("api_url") or "").rstrip("/")
    except (OSError, ValueError):
        return None
    if not url or url == _DEFAULT_API_URL:
        return None
    return url


def _api_url_lines(api_url: Optional[str]) -> str:
    """The ``KV_API_URL`` lines of ``.env.example``.

    A CLI logged in to another environment (``platform-dev``, a self-hosted
    instance) used to get the commented production default, so the scaffold
    sent that environment's key to production and failed as "rejected or
    revoked". Write the session's URL instead, uncommented.

    Args:
        api_url: The non-default URL the CLI is logged in to, or ``None``.

    Returns:
        The lines to substitute into the template, without a final newline.
    """
    if api_url is None:
        return f"# KV_API_URL={_DEFAULT_API_URL}   # uncomment to override"
    return (
        "# The API `kyvvu login` is logged in to. Without this line agent.py\n"
        f"# uses {_DEFAULT_API_URL}, which rejects a key from this one.\n"
        f"KV_API_URL={api_url}"
    )


def init(project_name: Optional[str] = None) -> None:
    """Create a new Kyvvu agent project.

    Scaffolds project files only -- no auth required. The user configures
    their API key and assigns manifests separately.
    """
    if project_name:
        target = Path(project_name)
    else:
        target = Path(".")

    # Existing files other than AGENTS.md are overwritten, so a non-empty
    # target -- named or the current directory -- is confirmed first.
    if target.is_dir() and any(target.iterdir()):
        where = f"{project_name}/" if project_name else "Current directory"
        confirm = typer.confirm(f"{where} is not empty. Continue?", default=False, err=True)
        if not confirm:
            raise typer.Exit(exit_codes.SUCCESS)
    target.mkdir(parents=True, exist_ok=True)

    # The directory's own name, not the path it was given: it becomes the
    # agent's id and key, which take no slashes.
    display_name = target.resolve().name

    # -- Scaffold project files -------------------------------------------
    # The scaffold requires at least the decorator integration that wrote it. A fixed
    # floor (it was ``>=0.11.0``) let ``pip install -r requirements.txt`` keep
    # an older decorator integration that the current platform's policies no longer load in.
    session_api_url = _logged_in_api_url()
    substitutions = {
        "PROJECT_NAME": display_name,
        "SDK_REQUIREMENT": SDK_REQUIREMENT,
        "SDK_VERSION": SDK_VERSION,
        "API_URL_LINES": _api_url_lines(session_api_url),
    }

    for dest_name, tmpl_name in _FILES.items():
        tmpl_path = _TEMPLATE_DIR / tmpl_name
        content = tmpl_path.read_text(encoding="utf-8")
        if any(f"${k}" in content or f"${{{k}}}" in content for k in substitutions):
            content = Template(content).safe_substitute(substitutions)
        if dest_name == "AGENTS.md":
            try:
                with (target / dest_name).open("x", encoding="utf-8") as instructions:
                    instructions.write(content)
            except FileExistsError:
                message("Preserved existing AGENTS.md instructions.")
        else:
            (target / dest_name).write_text(content, encoding="utf-8")

    if project_name:
        message(f"\u2713 Created {project_name}/\n")
    else:
        message("\u2713 Initialized project in current directory.\n")

    message("Next steps:\n")
    if project_name:
        message(f"    cd {project_name}\n")
    message("    # Install requirements:")
    message("    pip install -r requirements.txt\n")
    message("    # Run the agent -- no account needed:")
    message("    python agent.py\n")
    message("With no KV_API_KEY it runs offline against Kyvvu's decorator example manifest")
    message("(16 policies, OWASP + EU AI Act) and saves its trace to .kyvvu/trace.jsonl.\n")
    message("To connect it to the platform, run:")
    message("    kyvvu connect\n")
    message("This writes KV_API_KEY, KV_API_URL and KV_AGENT_KEY to .env.")
    message("A new .env also gets KV_ENVIRONMENT=development; existing settings are preserved.")
    message("Then run python agent.py again.\n")
    if session_api_url is not None:
        message(f"    # .env.example sets KV_API_URL={session_api_url},")
        message("    # the API this CLI is logged in to; create the key there.\n")
    message("Registration assigns no manifests. Choose and assign a manifest on the platform.")
    message("Open the Manifests page, select a manifest, and assign it to your agent.\n")
    message("Use the KV_AGENT_KEY in .env to identify this agent after connect.")
    message("Run kyvvu agent list to see its registration.")
