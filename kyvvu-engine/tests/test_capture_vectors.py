"""Public value capture keeps framework data safe for I-JSON audit records."""

from __future__ import annotations

import datetime as dt
import uuid
from decimal import Decimal
from enum import Enum
from typing import Any

import pytest
from pydantic import BaseModel

import kyvvu_engine

VALUE_CAPTURE = "to_ijson_capture"
PAYLOAD_CAPTURE = "capture_dict"
STEP_NAME_CAPTURE = "capture_step_name"
TASK_ID_CAPTURE = "compliant_task_id"
ACTION_ID_CAPTURE = "compliant_action_id"


class _Colour(Enum):
    RED = "red"


class _Message(BaseModel):
    content: str


class _Unknown:
    def __repr__(self) -> str:
        return "<unknown value>"


def _public_capture(name: str) -> Any:
    assert name in kyvvu_engine.__all__, f"kyvvu_engine must publicly export {name}"
    capture = getattr(kyvvu_engine, name, None)
    assert callable(capture), f"kyvvu_engine.{name} must be callable"
    return capture


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        pytest.param((1, 2), [1, 2], id="tuple becomes list"),
        pytest.param([1, 2], [1, 2], id="list stays list"),
        pytest.param({11, 2, 3}, [11, 2, 3], id="set sorts by item repr"),
        pytest.param(frozenset({"b", "a"}), ["a", "b"], id="frozenset becomes sorted list"),
        pytest.param({1: "one", None: "none"}, {"1": "one", "None": "none"}, id="mapping keys become strings"),
        pytest.param(
            dt.datetime(2026, 10, 14, 12, 0, tzinfo=dt.timezone.utc),
            "2026-10-14T12:00:00+00:00",
            id="datetime becomes ISO text",
        ),
        pytest.param(dt.date(2026, 10, 14), "2026-10-14", id="date becomes ISO text"),
        pytest.param(dt.time(9, 30, 15), "09:30:15", id="time becomes ISO text"),
        pytest.param(Decimal("1.10"), "1.10", id="decimal retains decimal text"),
        pytest.param(uuid.UUID(int=1), "00000000-0000-0000-0000-000000000001", id="UUID becomes text"),
        pytest.param(float("nan"), "NaN", id="NaN becomes text"),
        pytest.param(float("inf"), "Infinity", id="positive infinity becomes text"),
        pytest.param(float("-inf"), "-Infinity", id="negative infinity becomes text"),
        pytest.param(2**53 - 1, 2**53 - 1, id="largest safe integer stays numeric"),
        pytest.param(2**53, str(2**53), id="large positive integer becomes decimal text"),
        pytest.param(-(2**53 - 1), -(2**53 - 1), id="smallest safe integer stays numeric"),
        pytest.param(-(2**53), str(-(2**53)), id="large negative integer becomes decimal text"),
        pytest.param(b"\x00\x01", "<bytes len=2>", id="bytes reveal length only"),
        pytest.param(bytearray(b"abc"), "<bytes len=3>", id="bytearray reveals length only"),
        pytest.param(memoryview(b"abcd"), "<bytes len=4>", id="memoryview reveals length only"),
        pytest.param(_Colour.RED, "red", id="enum captures its value"),
        pytest.param(_Message(content="hello"), {"content": "hello"}, id="pydantic model captures its fields"),
        pytest.param("bad\ud800text", "bad�text", id="surrogate becomes replacement character"),
        pytest.param("bad\ufdd0text", "bad�text", id="noncharacter becomes replacement character"),
        pytest.param(_Unknown(), "<unknown value>", id="unknown object captures its repr"),
    ],
)
def test_captured_values_have_the_documented_ijson_representation(value: Any, expected: Any) -> None:
    assert _public_capture(VALUE_CAPTURE)(value) == expected


def test_numpy_scalar_captures_its_python_value() -> None:
    numpy = pytest.importorskip("numpy")
    assert _public_capture(VALUE_CAPTURE)(numpy.int64(7)) == 7


def test_null_and_primitive_values_are_preserved() -> None:
    capture = _public_capture(VALUE_CAPTURE)
    assert capture(None) is None
    assert capture(True) is True
    assert capture(3.5) == 3.5


def test_captured_payload_dict_keeps_null_and_coerces_nested_values() -> None:
    capture_dict = _public_capture(PAYLOAD_CAPTURE)
    assert capture_dict(None) is None
    assert capture_dict({"when": dt.date(2026, 1, 2), "score": float("nan")}) == {
        "when": "2026-01-02",
        "score": "NaN",
    }


@pytest.mark.parametrize(
    ("name", "fallback", "expected"),
    [
        pytest.param("search", "unnamed", "search", id="valid name stays unchanged"),
        pytest.param("a\x00b\nc\x85", "unnamed", "a�b�c�", id="control characters are repaired"),
        pytest.param("bad\ud800\ufdd0", "unnamed", "bad��", id="forbidden Unicode is repaired"),
        pytest.param("x" * 300, "unnamed", "x" * 254 + "…", id="long name ends in ellipsis"),
        pytest.param("", "unnamed", "unnamed", id="empty name uses default fallback"),
        pytest.param("", "model", "model", id="empty name uses supplied fallback"),
        pytest.param(42, "unnamed", "42", id="nontext name is stringified"),
    ],
)
def test_framework_step_names_are_repaired(name: Any, fallback: str, expected: str) -> None:
    assert _public_capture(STEP_NAME_CAPTURE)(name, fallback=fallback) == expected


@pytest.mark.parametrize(
    ("function_name", "raw", "expected"),
    [
        pytest.param(TASK_ID_CAPTURE, "run-42", "run-42", id="valid task id stays unchanged"),
        pytest.param(TASK_ID_CAPTURE, "t" * 100, "t" * 100, id="task id at limit stays unchanged"),
        pytest.param(
            TASK_ID_CAPTURE, "thread/42", "x-23d1fa5d5e41d7c3bde5c5429d11e314",
            id="task id with slash is mapped",
        ),
        pytest.param(
            TASK_ID_CAPTURE, "", "x-e3b0c44298fc1c149afbf4c8996fb924",
            id="empty task id is mapped",
        ),
        pytest.param(
            TASK_ID_CAPTURE, "a" * 101, "x-9d0793397991b57a99a07c6e6b4a92ba",
            id="task id beyond limit is mapped",
        ),
        pytest.param(ACTION_ID_CAPTURE, "a" * 255, "a" * 255, id="action id at limit stays unchanged"),
        pytest.param(
            ACTION_ID_CAPTURE, "toolu 1", "x-d0898d083bb2783fda58ce282ccb434c",
            id="action id with space is mapped",
        ),
        pytest.param(
            ACTION_ID_CAPTURE, "a" * 256, "x-02d7160d77e18c6447be80c2e355c7ed",
            id="action id beyond limit is mapped",
        ),
        pytest.param(
            TASK_ID_CAPTURE, 42, "42",
            id="numeric task id is preserved as text",
        ),
        pytest.param(
            TASK_ID_CAPTURE, "bad\ud800", "x-ffa9f0468a10a8620248346b7f7b737b",
            id="surrogate task id is mapped deterministically",
        ),
    ],
)
def test_framework_identifiers_are_valid_or_deterministically_repaired(
    function_name: str, raw: Any, expected: str,
) -> None:
    assert _public_capture(function_name)(raw) == expected


def test_default_capture_limits_preserve_current_decorator_output() -> None:
    capture = _public_capture(VALUE_CAPTURE)
    assert capture("x" * 2001, truncate=True) == "x" * 2000 + "…"
    assert capture(list(range(51)), truncate=True) == [*range(50), "… (51 total)"]
    assert capture({f"k{i}": i for i in range(51)}, truncate=True) == {
        **{f"k{i}": i for i in range(50)},
        "__truncated__": "51 keys total",
    }


@pytest.mark.parametrize(
    ("value", "options", "expected"),
    [
        pytest.param("abcdef", {"truncate": True, "max_string_length": 3}, "abc…", id="string length is configurable"),
        pytest.param(
            [0, 1, 2, 3], {"truncate": True, "max_collection_items": 2},
            [0, 1, "… (4 total)"], id="collection size is configurable",
        ),
        pytest.param(
            {"a": 1, "b": 2, "c": 3}, {"truncate": True, "max_dict_items": 2},
            {"a": 1, "b": 2, "__truncated__": "3 keys total"}, id="dict size is configurable",
        ),
        pytest.param([[0]], {"truncate": True, "max_recursion_depth": 1}, [["int"]], id="depth is configurable"),
        pytest.param(_Unknown(), {"max_repr_length": 8}, "<unknown", id="repr length is configurable"),
    ],
)
def test_capture_limits_can_be_set_per_call(value: Any, options: dict[str, Any], expected: Any) -> None:
    assert _public_capture(VALUE_CAPTURE)(value, **options) == expected


def test_default_capture_depth_and_repr_limits_preserve_current_output() -> None:
    capture = _public_capture(VALUE_CAPTURE)
    nested: Any = 0
    for _ in range(6):
        nested = [nested]
    expected: Any = "int"
    for _ in range(6):
        expected = [expected]
    assert capture(nested, truncate=True) == expected

    class LongRepr:
        def __repr__(self) -> str:
            return "x" * 501

    assert capture(LongRepr()) == "x" * 500


def test_capture_without_truncation_keeps_large_strings_and_collections() -> None:
    capture = _public_capture(VALUE_CAPTURE)
    assert capture("x" * 2001) == "x" * 2001
    assert capture(list(range(51))) == list(range(51))
    assert capture({f"k{i}": i for i in range(51)}) == {f"k{i}": i for i in range(51)}
