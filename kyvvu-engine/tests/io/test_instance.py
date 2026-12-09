"""Tests for instance identification — Phase E.3."""
from __future__ import annotations

import re

from kyvvu_engine.io.instance import resolve_instance_id


class TestResolveInstanceId:
    def test_uuid_fallback_when_none(self):
        result = resolve_instance_id(None)
        # Should be a valid UUID4 format
        assert re.match(
            r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
            result,
        )

    def test_suffix_appended_when_value_provided(self):
        result = resolve_instance_id("my-agent")
        assert result.startswith("my-agent-")
        suffix = result[len("my-agent-"):]
        assert len(suffix) == 5
        assert suffix.isalnum()

    def test_collision_prevention(self):
        """Two calls with the same prefix should produce different ids."""
        ids = {resolve_instance_id("worker") for _ in range(20)}
        # With 36^5 possible suffixes, 20 should all be unique
        assert len(ids) == 20

    def test_empty_string_treated_as_falsy(self):
        result = resolve_instance_id("")
        # Empty string is falsy → UUID fallback
        assert re.match(r'^[0-9a-f]{8}-', result)
