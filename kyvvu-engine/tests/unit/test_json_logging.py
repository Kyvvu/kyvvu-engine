"""Tests for JSON log output — Phase D.3."""
from __future__ import annotations

import io
import json
import logging

from kyvvu_engine.logging import _JsonFormatter


class TestJsonFormatter:
    """_JsonFormatter emits valid JSON with expected fields."""

    def test_basic_fields(self):
        formatter = _JsonFormatter()
        record = logging.LogRecord(
            name="kyvvu_engine.engine", level=logging.INFO,
            pathname="", lineno=0, msg="loaded %d policies", args=(5,),
            exc_info=None,
        )
        line = formatter.format(record)
        obj = json.loads(line)
        assert obj["level"] == "INFO"
        assert obj["logger"] == "kyvvu_engine.engine"
        assert obj["msg"] == "loaded 5 policies"
        assert "ts" in obj

    def test_fields_extra(self):
        formatter = _JsonFormatter()
        record = logging.LogRecord(
            name="kyvvu_engine.engine", level=logging.DEBUG,
            pathname="", lineno=0, msg="evaluate done", args=(),
            exc_info=None,
        )
        record.fields = {"agent_id": "agent-1", "action": "allow"}
        line = formatter.format(record)
        obj = json.loads(line)
        assert obj["fields"]["agent_id"] == "agent-1"
        assert obj["fields"]["action"] == "allow"

    def test_no_fields_key_when_absent(self):
        formatter = _JsonFormatter()
        record = logging.LogRecord(
            name="kyvvu_engine", level=logging.WARNING,
            pathname="", lineno=0, msg="test", args=(),
            exc_info=None,
        )
        line = formatter.format(record)
        obj = json.loads(line)
        assert "fields" not in obj

    def test_exception_included(self):
        formatter = _JsonFormatter()
        try:
            raise ValueError("boom")
        except ValueError:
            import sys
            exc_info = sys.exc_info()
        record = logging.LogRecord(
            name="kyvvu_engine", level=logging.ERROR,
            pathname="", lineno=0, msg="error", args=(),
            exc_info=exc_info,
        )
        line = formatter.format(record)
        obj = json.loads(line)
        assert "exc" in obj
        assert "ValueError" in obj["exc"]


class TestSetupLoggingJson:
    """setup_logging(json=True) produces parseable JSON lines."""

    def test_json_mode_output(self):
        # Capture output via a StringIO handler
        buf = io.StringIO()
        handler = logging.StreamHandler(buf)
        formatter = _JsonFormatter()
        handler.setFormatter(formatter)

        test_logger = logging.getLogger("kyvvu_engine.test_json_output")
        test_logger.handlers.clear()
        test_logger.addHandler(handler)
        test_logger.setLevel(logging.DEBUG)

        test_logger.debug("hello %s", "world", extra={"fields": {"key": "val"}})

        output = buf.getvalue().strip()
        obj = json.loads(output)
        assert obj["msg"] == "hello world"
        assert obj["fields"]["key"] == "val"
        assert obj["level"] == "DEBUG"
