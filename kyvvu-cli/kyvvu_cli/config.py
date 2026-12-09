# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""TOML config storage at ~/.kyvvu/config.toml.

Handles reading and writing.  File mode 0600.
"""
from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Any, Dict

import tomli_w

_CONFIG_DIR = Path.home() / ".kyvvu"
_CONFIG_FILE = _CONFIG_DIR / "config.toml"


def _ensure_dir() -> None:
    _CONFIG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)


def load_config(path: Path | None = None) -> Dict[str, Any]:
    """Load config from ~/.kyvvu/config.toml. Returns empty dict if missing."""
    config_file = path or _CONFIG_FILE
    if not config_file.exists():
        return {}
    return tomllib.loads(config_file.read_text(encoding="utf-8"))


def save_config(data: Dict[str, Any]) -> None:
    """Write config to ~/.kyvvu/config.toml with mode 0600."""
    _ensure_dir()
    _CONFIG_FILE.write_bytes(tomli_w.dumps(data).encode("utf-8"))
    os.chmod(_CONFIG_FILE, 0o600)


def get_cli_auth(path: Path | None = None) -> Dict[str, Any]:
    """Return the [cli] section or empty dict."""
    result: Dict[str, Any] = load_config(path).get("cli", {})
    return result


def save_cli_auth(api_key: str, api_url: str) -> None:
    """Update [cli] section, preserving other sections."""
    cfg = load_config()
    cfg["cli"] = {
        "api_key": api_key,
        "api_url": api_url,
    }
    save_config(cfg)


def clear_cli_auth() -> None:
    """Remove [cli] section, keep everything else."""
    cfg = load_config()
    cfg.pop("cli", None)
    save_config(cfg)


def get_api_url() -> str:
    """Resolve the CLI API URL from the exported environment, session, or default."""
    env = os.environ.get("KV_API_URL")
    if env:
        return env.rstrip("/")
    cli_auth = get_cli_auth()
    if cli_auth.get("api_url"):
        return str(cli_auth["api_url"]).rstrip("/")
    return "https://platform.kyvvu.com"


def get_session_api_url(cli_auth: Dict[str, Any], fallback: str | None = None) -> str:
    """Use the server that issued a stored token, with a fallback for older configs."""
    return str(cli_auth.get("api_url") or fallback or get_api_url()).rstrip("/")
