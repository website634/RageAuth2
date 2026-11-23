from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from authgate import config
from authgate.entrypoints.fastapi.api.admin import create_app as create_admin_app
from authgate.entrypoints.fastapi.api.admin.license_gate_endpoints import (
    AddFrozenLicenseTimeRequest,
)
from authgate.entrypoints.fastapi.api.admin.license_management_endpoints import (
    AssignLicensesToResellerRequest,
    GenerateLicensesRequest,
    HardResetLicenseRequest,
    _require_license_hard_reset_access,
)


def test_generation_requires_one_duration_source_and_has_an_operational_batch_cap():
    valid = GenerateLicensesRequest(
        count=1000,
        duration_minutes=43200,
        code_prefix="rage-",
        code_pattern="xxxx-xxxx-xxxx-xxxx",
        code_character_set="lower_alnum",
    )
    assert valid.count == 1000
    assert valid.duration_minutes == 43200
    assert valid.reseller_id is None

    reseller_id = uuid4()
    attributed = GenerateLicensesRequest(
        count=1,
        lifetime=True,
        reseller_id=reseller_id,
    )
    assert attributed.reseller_id == reseller_id

    with pytest.raises(ValidationError):
        GenerateLicensesRequest(count=1)
    with pytest.raises(ValidationError):
        GenerateLicensesRequest(count=1, duration_minutes=60, lifetime=True)
    with pytest.raises(ValidationError):
        GenerateLicensesRequest(
            count=1,
            license_type_id=uuid4(),
            duration_minutes=60,
        )
    with pytest.raises(ValidationError):
        GenerateLicensesRequest(count=1001, lifetime=True)


def test_admin_license_routes_are_bearer_protected_and_application_scoped():
    openapi = create_admin_app().openapi()
    paths = openapi["paths"]
    expected = {
        "/licenses",
        "/licenses/generate",
        "/licenses/by-code/{code}",
        "/licenses/{license_id}",
        "/licenses/{license_id}/freeze",
        "/licenses/{license_id}/unfreeze",
        "/licenses/{license_id}/ban",
        "/licenses/{license_id}/unban",
        "/licenses/{license_id}/reset-hwid",
        "/licenses/{license_id}/reset-gpu-hwid",
        "/licenses/{license_id}/hard-reset",
        "/licenses/cod/{license_id}/hard-reset",
        "/licenses/arc/{license_id}/hard-reset",
        "/licenses/{license_id}/add-time",
        "/licenses/gate",
        "/licenses/gate/freeze",
        "/licenses/gate/unfreeze",
        "/licenses/gate/add-time",
    }
    assert expected <= set(paths)

    for path in expected:
        for operation in paths[path].values():
            assert operation["security"] == [{"HTTPBearer": []}]

    generation_schema = openapi["components"]["schemas"]["GenerateLicensesRequest"]
    assert "application_id" not in generation_schema["properties"]
    assert "reseller_id" in generation_schema["properties"]
    assert generation_schema["properties"]["count"]["maximum"] == 1000
    list_parameters = {
        parameter["name"] for parameter in paths["/licenses"]["get"]["parameters"]
    }
    assert "reseller_id" in list_parameters
    assert "/licenses/assign-reseller" in paths


def test_license_hard_reset_requires_explicit_confirmation():
    valid = HardResetLicenseRequest(
        confirmation="HARD_RESET",
        reason="Customer transferred the unused entitlement",
    )
    assert valid.confirmation == "HARD_RESET"

    with pytest.raises(ValidationError):
        HardResetLicenseRequest(confirmation="yes")
    with pytest.raises(ValidationError):
        HardResetLicenseRequest(confirmation="HARD_RESET", reason="x" * 501)


def test_license_hard_reset_is_fail_closed_and_application_scoped(monkeypatch):
    application_id = uuid4()
    monkeypatch.setattr(config, "V2_CONTROL_PLANE_ENABLED", True)
    monkeypatch.setattr(config, "V2_LICENSE_HARD_RESET_ENABLED", False)
    monkeypatch.setattr(config, "V2_APPLICATION_ID", str(application_id))
    with pytest.raises(HTTPException) as disabled:
        _require_license_hard_reset_access(application_id)
    assert disabled.value.status_code == 404

    monkeypatch.setattr(config, "V2_LICENSE_HARD_RESET_ENABLED", True)
    with pytest.raises(HTTPException) as wrong_application:
        _require_license_hard_reset_access(uuid4())
    assert wrong_application.value.status_code == 404

    _require_license_hard_reset_access(application_id)


def test_bulk_reseller_assignment_rejects_empty_duplicate_and_oversized_inputs():
    reseller_id = uuid4()
    valid = AssignLicensesToResellerRequest(
        reseller_id=reseller_id,
        codes=["first-key", "second-key"],
    )
    assert valid.reseller_id == reseller_id

    with pytest.raises(ValidationError):
        AssignLicensesToResellerRequest(reseller_id=reseller_id, codes=[])
    with pytest.raises(ValidationError):
        AssignLicensesToResellerRequest(
            reseller_id=reseller_id,
            codes=["duplicate", "duplicate"],
        )
    with pytest.raises(ValidationError):
        AssignLicensesToResellerRequest(
            reseller_id=reseller_id,
            codes=["x"] * 1001,
        )


def test_license_gate_time_adjustment_requires_a_positive_bounded_idempotency_operation():
    valid = AddFrozenLicenseTimeRequest(
        operation_id=uuid4(),
        minutes=1440,
        reason="Maintenance compensation",
    )
    assert valid.minutes == 1440

    with pytest.raises(ValidationError):
        AddFrozenLicenseTimeRequest(operation_id=uuid4(), minutes=0)
    with pytest.raises(ValidationError):
        AddFrozenLicenseTimeRequest(operation_id=uuid4(), minutes=5256001)
    with pytest.raises(ValidationError):
        AddFrozenLicenseTimeRequest(
            operation_id=uuid4(),
            minutes=1,
            reason="x" * 501,
        )


def test_rich_license_response_exposes_security_and_lifecycle_state():
    schema = create_admin_app().openapi()["components"]["schemas"]["LicenseInfo"]
    fields = set(schema["properties"])
    assert {
        "created_at",
        "activated_at",
        "expires_at",
        "remaining_seconds",
        "activated",
        "is_active",
        "is_expired",
        "is_frozen",
        "application_gate_is_frozen",
        "application_gate_frozen_at",
        "is_banned",
        "status",
        "devices",
        "known_ip_addresses",
        "last_seen_at",
        "online",
        "session_count",
    } <= fields
