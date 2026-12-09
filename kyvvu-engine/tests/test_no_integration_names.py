"""Shared runtime code must discover integrations rather than enumerate them.

Comments and docstrings may describe adapters as examples: they cannot affect
runtime dispatch. Templates are user output, so they receive no prose exemption.
Pydantic imports and its two model storage attributes are dependency usage,
not knowledge of the governance integration for that framework.
"""

import ast
import io
import re
import tokenize
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN = re.compile(
    r"(?<![a-z0-9])(?:kyvvu[-_](?:claude|acs|langchain|langgraph|crewai|pydantic[-_]ai)"
    r"|claude[-_]code|langchain(?:_core)?|langgraph|crewai|pydantic|acs)(?![a-z0-9])",
    re.IGNORECASE,
)


def test_shared_source_does_not_name_integrations() -> None:
    hits = []
    for package in ("kyvvu-engine/kyvvu_engine", "kyvvu-cli/kyvvu_cli"):
        for path in sorted((ROOT / package).rglob("*")):
            if not path.is_file() or path.suffix not in {".py", ".tmpl"}:
                continue
            source = path.read_text()
            prose_lines = set()
            dependency_lines = set()
            if path.suffix == ".py":
                for node in ast.walk(ast.parse(source)):
                    if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
                        first = node.body[0]
                        if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                            prose_lines.update(range(first.lineno, (first.end_lineno or first.lineno) + 1))
                    if isinstance(node, ast.ImportFrom) and node.module == "pydantic":
                        dependency_lines.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
                tokens = tokenize.generate_tokens(io.StringIO(source).readline)
                for token in tokens:
                    if token.type == tokenize.COMMENT or token.start[0] in prose_lines:
                        continue
                    if token.string == "pydantic" and token.start[0] in dependency_lines:
                        continue
                    if token.string in {"__pydantic_fields_set__", "__pydantic_private__"}:
                        continue
                    if FORBIDDEN.search(token.string):
                        hits.append(f"{path.relative_to(ROOT)}:{token.start[0]}: {token.string}")
            elif FORBIDDEN.search(source):
                hits.append(str(path.relative_to(ROOT)))
    assert not hits, "Integration names in shared source:\n" + "\n".join(hits)
