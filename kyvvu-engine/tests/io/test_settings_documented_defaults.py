# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Keep documented environment defaults aligned with KyvvuSettings."""

from __future__ import annotations

import ast
import re
from dataclasses import MISSING, fields
from typing import Any

import pytest

from kyvvu_engine.io import settings as settings_module
from kyvvu_engine.io.settings import KyvvuSettings


def test_documented_defaults_match_dataclass(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = settings_module.__doc__
    assert doc is not None

    sections = re.finditer(
        r"^KV_([A-Z_]+)\n(?P<body>.*?)(?=^KV_[A-Z_]+\n|\Z)",
        doc,
        re.MULTILINE | re.DOTALL,
    )
    documented: dict[str, Any] = {}
    for section in sections:
        env_name = f"KV_{section.group(1)}"
        monkeypatch.delenv(env_name, raising=False)
        field_name = section.group(1).lower()
        if field_name == "policy_fail_mode":
            field_name = "fail_mode"

        match = re.search(
            r"^    Default: (?:``(?P<literal>[^`]+)``|(?P<unset>unset))",
            section.group("body"),
            re.MULTILINE,
        )
        assert match is not None, f"{env_name} has no documented default"
        documented[field_name] = (
            None if match.group("unset") else ast.literal_eval(match.group("literal"))
        )

    dataclass_fields = {
        item.name: item
        for item in fields(KyvvuSettings)
        if item.name not in {"policies", "explicit_fields"}
    }
    assert documented.keys() == dataclass_fields.keys()

    for name, item in dataclass_fields.items():
        actual = item.default_factory() if item.default_factory is not MISSING else item.default
        assert documented[name] == actual, f"documented default differs for {name}"
