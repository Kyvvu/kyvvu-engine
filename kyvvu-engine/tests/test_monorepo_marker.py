"""Monorepo checks run in the source repository and are skipped in the public engine repository."""

from __future__ import annotations

from pathlib import Path

import pytest
from tests_support.monorepo import skip_outside_monorepo


class _Item:
    def __init__(self, *marks: str) -> None:
        self.keywords = dict.fromkeys(marks, True)
        self.added: list[pytest.MarkDecorator] = []

    def add_marker(self, marker: pytest.MarkDecorator) -> None:
        self.added.append(marker)


def test_a_public_checkout_skips_only_monorepo_checks(tmp_path: Path) -> None:
    check, plain = _Item("monorepo"), _Item()
    skip_outside_monorepo([check, plain], root=tmp_path)
    assert [m.name for m in check.added] == ["skip"]
    assert plain.added == []


def test_the_monorepo_runs_every_check(tmp_path: Path) -> None:
    (tmp_path / "kyvvu-api").mkdir()
    check = _Item("monorepo")
    skip_outside_monorepo([check], root=tmp_path)
    assert check.added == []
