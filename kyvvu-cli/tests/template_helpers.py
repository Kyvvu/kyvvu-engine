"""Minimal template covering every task boundary for CLI discovery tests."""

from __future__ import annotations

_BOUNDARIES = ("task.start", "task.end", "task.error", "task.idle")


def covering_yaml(name: str) -> str:
    """YAML for a template named *name* with one rule per task boundary."""
    rules = "\n".join(
        f"  - id: r{i}\n    match: {{kind: {kind}}}\n    behavior: {{kind: {kind}}}"
        for i, kind in enumerate(_BOUNDARIES)
    )
    return f"name: {name}\nversion: '1.0'\nrules:\n{rules}\n"
