import json

from authgate import config
from authgate.monitoring.discord_monitor import emit_monitor_event
from authgate.monitoring.security_audit_file import initialize_security_audit_file


def test_core_monitor_writes_sanitized_jsonl_audit_event(tmp_path, monkeypatch):
    audit_path = tmp_path / "ragebyte.log"
    monkeypatch.setattr(config, "SECURITY_AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setattr(config, "SECURITY_AUDIT_LOG_REQUIRED", True)
    monkeypatch.setattr(config, "LOG_MONITOR_HASH_KEY", "m" * 64)
    monkeypatch.setattr(config, "LOG_MONITOR_INCLUDE_IP", False)
    monkeypatch.setattr(config, "LOG_MONITOR_SERVICE_NAME", "rageauth-core")

    initialize_security_audit_file()
    emit_monitor_event(
        event_type="license_login_rejected",
        code="inactive_membership",
        message="Rejected Bearer raw-session secret=raw-secret",
        request_id="request-12345678",
        method="POST",
        path="/integration/auth/login?license=raw-query-license",
        ip_address="203.0.113.42",
        application_id="application-id",
        license_code="raw-license",
        hardware_id="raw-hwid",
        gpu_hardware_id="raw-gpu-hwid",
        user_agent="Loader/1.0 token=raw-user-agent-token",
        metadata={"upstream_status": 403, "password": "raw-password"},
    )

    lines = audit_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["schema"] == "rageauth.security_event.v1"
    assert record["service"] == "rageauth-core"
    assert record["source"] == "core"
    assert record["code"] == "inactive_membership"
    assert record["request_id"] == "request-12345678"
    assert record["ip"].startswith("ip_")
    assert record["license_fingerprint"].startswith("license_")

    serialized = lines[0]
    for raw_value in (
        "raw-session",
        "raw-secret",
        "raw-query-license",
        "203.0.113.42",
        "raw-license",
        "raw-hwid",
        "raw-gpu-hwid",
        "raw-user-agent-token",
        "raw-password",
    ):
        assert raw_value not in serialized


def test_required_audit_path_must_be_absolute(monkeypatch):
    monkeypatch.setattr(config, "SECURITY_AUDIT_LOG_PATH", "relative/ragebyte.log")
    monkeypatch.setattr(config, "SECURITY_AUDIT_LOG_REQUIRED", True)

    try:
        initialize_security_audit_file()
    except RuntimeError as exc:
        assert "absolute path" in str(exc)
    else:
        raise AssertionError("Relative security audit paths must be rejected")
