"""Under metadata_only a payload's keys are sent only when they look like field names.

Keys can carry user data (a mapping keyed by e-mail address, a document title,
a million-character string). Identifier-like keys say what was sent without
saying what it was; anything else is counted, not copied.
"""

from __future__ import annotations

from kyvvu_engine.io.step_builder import _redact_metadata


def test_field_name_keys_are_kept_with_the_length() -> None:
    assert _redact_metadata({"prompt": "secret", "ctx": 1}) == {
        "redacted": True,
        "keys": ["prompt", "ctx"],
        "length": 2,
    }


def test_keys_that_are_not_field_names_are_counted_not_sent() -> None:
    summary = _redact_metadata({"alice@example.com": 1, "Quarterly results Q3": 2, "query": 3})
    assert summary["keys"] == ["query"]
    assert summary["keys_omitted"] == 2
    assert summary["length"] == 3
    assert "alice" not in repr(summary)


def test_a_huge_key_is_never_retained() -> None:
    marker = "private-payload-1065"
    summary = _redact_metadata({marker * 50_000: 1})
    assert marker not in repr(summary)
    assert summary["keys_omitted"] == 1


def test_the_number_of_keys_sent_is_bounded() -> None:
    summary = _redact_metadata({f"field_{i}": i for i in range(1000)})
    assert len(summary["keys"]) == 32
    assert summary["keys_omitted"] == 1000 - 32
    assert summary["length"] == 1000
