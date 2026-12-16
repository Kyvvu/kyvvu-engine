"""Keep the hand-edited rules reference aligned with the engine registry."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from kyvvu_engine import PolicyEngine, PolicyLoadError
from kyvvu_engine.schemas import EvalContext


@pytest.mark.monorepo
def test_documented_rule_names_match_registry() -> None:
    reference = Path(__file__).resolve().parents[2] / "docs/policies/rules-reference.md"
    documented = re.findall(r"^\| `([a-z_]+)` \|", reference.read_text(), re.MULTILINE)
    # Other tests register temporary rules in the process-wide singleton.
    # A fresh interpreter sees precisely the registry shipped by the package.
    registry = json.loads(subprocess.check_output(
        [
            sys.executable,
            "-c",
            "import json; from kyvvu_engine import PolicyRule; "
            "print(json.dumps(PolicyRule.get_all_rules()))",
        ],
        text=True,
    ))
    assert len(documented) == len(set(documented)) == 26
    assert set(documented) == set(registry)
    assert all("requires" not in rule for rule in registry.values())


@pytest.mark.monorepo
def test_every_registered_rule_has_a_time_complexity_in_the_reference() -> None:
    reference = Path(__file__).resolve().parents[2] / "docs/policies/rules-reference.md"
    rows: dict[str, tuple[list[str], list[str]]] = {}
    header: list[str] = []
    for line in reference.read_text().splitlines():
        if line.startswith("| Rule |"):
            header = [
                cell.strip() for cell in re.split(r"(?<!\\)\|", line.strip().strip("|"))
            ]
            continue
        if not line.startswith("|"):
            header = []
            continue
        match = re.match(r"^\| `([a-z_]+)` \|", line)
        if match and header:
            assert match.group(1) not in rows, f"duplicate rule: {match.group(1)}"
            rows[match.group(1)] = (
                header,
                [
                    cell.strip() for cell in re.split(r"(?<!\\)\|", line.strip().strip("|"))
                ],
            )

    # Match the shipped registry in a fresh interpreter, as the name-coverage
    # test above does, because other tests can register temporary rules.
    registry = json.loads(subprocess.check_output(
        [
            sys.executable,
            "-c",
            "import json; from kyvvu_engine import PolicyRule; "
            "print(json.dumps(PolicyRule.get_all_rules()))",
        ],
        text=True,
    ))
    assert set(rows) == set(registry)
    for rule_name, (columns, cells) in rows.items():
        assert "Time complexity" in columns, f"{rule_name}: missing time complexity column"
        assert len(cells) == len(columns), f"{rule_name}: malformed reference row"
        statement = cells[columns.index("Time complexity")]
        assert re.search(r"\bO\([^)]+\)", statement), (
            f"{rule_name}: missing Big-O time complexity statement"
        )


@pytest.mark.parametrize("nested", [False, True])
def test_retired_rule_is_rejected_as_unknown(nested: bool) -> None:
    rule_type = "not" if nested else "cross_execution_rate_limit"
    params = (
        {
            "condition": {
                "rule_type": "cross_execution_rate_limit",
                "params": {"kind": "step.model", "max_count": 1, "window_minutes": 60},
            }
        }
        if nested
        else {"kind": "step.model", "max_count": 1, "window_minutes": 60}
    )
    with pytest.raises(PolicyLoadError, match="unknown rule_type 'cross_execution_rate_limit'"):
        PolicyEngine().load_policies([
            {
                "name": "retired",
                "rule_type": rule_type,
                "params": params,
                "severity": "high",
                "enforcement_point": "step_execution",
            }
        ])


def test_eval_context_rejects_removed_fields() -> None:
    with pytest.raises(ValidationError, match="user_settings"):
        EvalContext(agent_id="agent", user_settings={"theme": "dark"})
    with pytest.raises(ValidationError, match="cross_execution_counts"):
        EvalContext(agent_id="agent", cross_execution_counts={})
