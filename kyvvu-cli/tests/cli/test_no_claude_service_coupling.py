"""The platform CLI retains no retired Claude service coupling."""
from pathlib import Path
from typing import List

_KYVVU_CLI_PACKAGE = Path(__file__).resolve().parents[2] / "kyvvu_cli"


def test_the_cli_package_no_longer_mentions_the_service_marker() -> None:
    """The marker hijack lived in kyvvu_cli.serve; no kyvvu_cli code knows it."""
    offenders = [
        path
        for path in sorted(_KYVVU_CLI_PACKAGE.rglob("*.py"))
        if "KYVVU_CLAUDE_SERVICE" in path.read_text(encoding="utf-8")
    ]
    assert offenders == []


def test_the_cli_typecheck_does_not_read_the_claude_package() -> None:
    """``mypy_path`` without ``../kyvvu-claude``: the dependency edge is cut.

    While the edge existed the cli's strict mypy could not run without the
    claude sources on its path; with it gone, naming them only hides an
    accidental re-introduction. The check itself is CI's
    ``uv run --all-extras --directory kyvvu-cli mypy --strict kyvvu_cli/``;
    this pins the configuration that check runs under.
    """
    import tomllib

    pyproject = tomllib.loads(
        (_KYVVU_CLI_PACKAGE.parent / "pyproject.toml").read_text(encoding="utf-8")
    )
    mypy_path: List[str] = pyproject["tool"]["mypy"]["mypy_path"]
    assert not any("kyvvu-claude" in entry for entry in mypy_path), mypy_path
