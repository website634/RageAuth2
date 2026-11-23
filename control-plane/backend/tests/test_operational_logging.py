import json
import logging
from pathlib import Path

from authgate import config
from authgate.monitoring.operational_logging import (
    StructuredOperationalLogHandler,
    bind_operation_context,
    reset_operation_context,
)


def test_operational_handler_redacts_secrets_and_adds_request_context(
    tmp_path,
    monkeypatch,
):
    audit_path = tmp_path / "ragebyte.log"
    monkeypatch.setattr(config, "SECURITY_AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setattr(config, "SECURITY_AUDIT_LOG_REQUIRED", True)
    context_token = bind_operation_context(
        request_id="request-12345678",
        method="POST",
        path="/integration/auth/login",
    )
    try:
        handler = StructuredOperationalLogHandler("rageauth-core", "core")
        record = logging.LogRecord(
            name="authgate.test",
            level=logging.ERROR,
            pathname=__file__,
            lineno=42,
            msg=(
                "license=raw-license hwid=raw-hwid secret=raw-secret "
                "Bearer raw-session"
            ),
            args=(),
            exc_info=None,
        )
        handler.emit(record)
    finally:
        reset_operation_context(context_token)

    parsed = json.loads(audit_path.read_text(encoding="utf-8"))
    assert parsed["schema"] == "rageauth.security_event.v1"
    assert parsed["service"] == "rageauth-core"
    assert parsed["source"] == "core"
    assert parsed["event_type"] == "application_error"
    assert parsed["request_id"] == "request-12345678"
    assert parsed["method"] == "POST"
    assert parsed["path"] == "/integration/auth/login"
    assert parsed["outcome"] == "error"
    serialized = json.dumps(parsed)
    for value in ("raw-license", "raw-hwid", "raw-secret", "raw-session"):
        assert value not in serialized


def test_operational_handler_records_sanitized_exception_stack(tmp_path, monkeypatch):
    audit_path = tmp_path / "ragebyte.log"
    monkeypatch.setattr(config, "SECURITY_AUDIT_LOG_PATH", str(audit_path))

    try:
        raise RuntimeError("password=raw-password")
    except RuntimeError:
        record = logging.LogRecord(
            name="authgate.test",
            level=logging.ERROR,
            pathname=__file__,
            lineno=77,
            msg="Backend operation failed",
            args=(),
            exc_info=__import__("sys").exc_info(),
        )

    StructuredOperationalLogHandler("rageauth-core", "core").emit(record)
    parsed = json.loads(audit_path.read_text(encoding="utf-8"))
    metadata = parsed["metadata"]
    assert metadata["exception_type"] == "RuntimeError"
    assert len(metadata["exception_fingerprint"]) == 16
    assert metadata["stack"]
    assert "raw-password" not in json.dumps(parsed)
