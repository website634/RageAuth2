import asyncio
import json
from dataclasses import replace
from uuid import UUID

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError

from authgate import config
from authgate.entrypoints.fastapi.api.ui_admin import admin_accounts
from authgate.entrypoints.fastapi.api.ui_admin.dependencies import auth
from authgate.entrypoints.fastapi.api.ui_admin.endpoints import application, tasks, license, v2_control
from authgate.entrypoints.fastapi.api.ui_admin.generation_defaults import GenerationDefaults, load_defaults, save_defaults
from test_v2_scoped_admin_security import APPLICATION_ID, OTHER_APPLICATION_ID, _request, _record, _write_accounts, _configure

LICENSE_ID = "11111111-1111-4111-8111-111111111111"
DEVELOPER = auth.AuthUser(username="dev@example.test", admin_scope="application", application_ids=[APPLICATION_ID], admin_role="developer")


@pytest.mark.parametrize("method,tail", [
    ("GET", ""), ("GET", "licenses"), ("GET", f"licenses/{LICENSE_ID}"),
    ("GET", "license_types"), ("POST", "licenses/tasks/generate_bulk"),
    ("POST", f"licenses/{LICENSE_ID}/reset_hwid"), ("GET", "v2/public-configuration"),
    ("GET", "license-generation-defaults"), ("PUT", "license-generation-defaults"),
    ("GET", "files"), ("POST", "files"), ("GET", f"files/{LICENSE_ID}"),
    ("GET", f"files/{LICENSE_ID}/download"), ("PUT", f"files/{LICENSE_ID}"),
    ("DELETE", f"files/{LICENSE_ID}")
])
def test_allow_only_requested_developer_operations(method, tail):
    request = _request(method, f"/v2-control-api/ui/admin/applications/{APPLICATION_ID}/{tail}")
    assert asyncio.run(auth.authorize_admin_request(request, DEVELOPER)) == DEVELOPER


@pytest.mark.parametrize("method,tail", [
    ("DELETE", f"licenses/{LICENSE_ID}"), ("PUT", f"licenses/{LICENSE_ID}"),
    ("POST", f"licenses/{LICENSE_ID}/ban"), ("POST", f"licenses/{LICENSE_ID}/unban"),
    ("POST", f"licenses/{LICENSE_ID}/reset_gpu_hwid"), ("POST", "licenses/tasks/delete_bulk"),
    ("POST", "regenerate_admin_api_key"), ("POST", "regenerate_api_secret"),
    ("POST", "regenerate_request_signing_key"), ("POST", "regenerate_response_signing_key"),
    ("POST", "regenerate_files_encryption_key"), ("GET", "users"),
    ("GET", "v2/hardware-inventory"), ("GET", "v2/security-events"), ("PUT", "v2/loader-status"),
    ("POST", "license_types"), ("PUT", ""), ("GET", "../licenses"),
    ("POST", "licenses"), ("PATCH", "license-generation-defaults"),
    ("GET", "files/not-a-uuid"), ("DELETE", "files/not-a-uuid"),
    ("POST", f"files/{LICENSE_ID}/delete")
])
def test_direct_api_denies_developer_writes_and_sensitive_reads(method, tail):
    with pytest.raises(HTTPException) as failure:
        asyncio.run(auth.authorize_admin_request(_request(method, f"/api/ui/admin/applications/{APPLICATION_ID}/{tail}"), DEVELOPER))
    assert failure.value.status_code == 403


def test_other_application_and_global_routes_denied():
    for path in [f"/api/ui/admin/applications/{OTHER_APPLICATION_ID}/licenses", f"/api/ui/admin/applications/{OTHER_APPLICATION_ID}/files", "/api/ui/admin/monitoring", "/api/ui/admin/settings"]:
        with pytest.raises(HTTPException):
            asyncio.run(auth.authorize_admin_request(_request("GET", path), DEVELOPER))


@pytest.mark.parametrize("prefix", ["/api", "/v2-control-api", ""])
def test_developer_can_read_safe_file_status_options(prefix):
    request = _request(
        "GET", prefix + "/ui/admin/applications/files/storage-status-options"
    )
    assert asyncio.run(auth.authorize_admin_request(request, DEVELOPER)) == DEVELOPER
    with pytest.raises(HTTPException):
        asyncio.run(
            auth.authorize_admin_request(
                _request("POST", request.url.path), DEVELOPER
            )
        )


def test_developer_record_revokes_previous_admin_tokens(monkeypatch, tmp_path):
    record = _record("dev@example.test", "$argon2id$not-a-real-password-hash-for-parsing", can_approve=False)
    path = tmp_path / "accounts.json"
    _configure(monkeypatch, _write_accounts(path, [record]))
    old = admin_accounts.resolve_admin_account(record["username"])
    record["role"] = "developer"
    _write_accounts(path, [record])
    new = admin_accounts.resolve_admin_account(record["username"])
    assert new.role == "developer" and not new.can_approve
    assert old.credential_version != new.credential_version
    with pytest.raises(HTTPException):
        auth._validate_token_payload({**auth._account_token_data(old), "token_type": "access"}, "access")
    assert auth._validate_token_payload({**auth._account_token_data(new), "token_type": "access"}, "access")[0] == new
    record["can_approve"] = True
    _write_accounts(path, [record])
    with pytest.raises(admin_accounts.ScopedAdminStoreError):
        admin_accounts.load_scoped_admin_accounts()


def test_application_secrets_are_not_returned_to_developer():
    original = {"id": APPLICATION_ID, "name": "Test", "api_key": "client-key", **{name: "private-value" for name in ["api_secret", "admin_api_key", "files_encryption_key", "request_signing_key", "response_signing_key"]}}
    result = application.developer_application_view(original)
    assert result["api_key"] == "client-key"
    assert "private-value" not in json.dumps(result)
    assert original["admin_api_key"] == "private-value"


def test_task_results_require_own_application_and_generation_type():
    for prefix in ("/api", "/v2-control-api", ""):
        assert asyncio.run(auth.authorize_admin_request(_request("GET", prefix + "/ui/admin/tasks/"), DEVELOPER)) == DEVELOPER
    tasks.authorize_task_record(DEVELOPER, {"type": "GenerateLicensesInBulk", "command_data": {"application_id": APPLICATION_ID}})
    for record in [{"type": "GenerateLicensesInBulk", "command_data": {"application_id": OTHER_APPLICATION_ID}}, {"type": "BulkDeleteLicenses", "command_data": {"application_id": APPLICATION_ID}}, {}]:
        with pytest.raises(HTTPException):
            tasks.authorize_task_record(DEVELOPER, record)


@pytest.mark.parametrize("unit,value", [("minutes", 37), ("hours", 3), ("days", 5), ("weeks", 7), ("months", 3), ("years", 2)])
def test_generator_defaults_persist_per_application(monkeypatch, tmp_path, unit, value):
    monkeypatch.setattr(config, "LOCAL_FILE_STORAGE_PATH", str(tmp_path))
    defaults = GenerationDefaults(number_of_licenses=23, custom_duration_unit=unit, custom_duration_value=value, code_pattern="r6-xxxxxx-xxxxxx", code_character_set="numbers")
    save_defaults(UUID(APPLICATION_ID), defaults)
    assert load_defaults(UUID(APPLICATION_ID)) == defaults
    assert load_defaults(UUID(OTHER_APPLICATION_ID)) == GenerationDefaults()


@pytest.mark.parametrize("override", [{"number_of_licenses": 0}, {"number_of_licenses": 1001}, {"code_pattern": "no-random"}, {"code_pattern": "x" * 65}, {"code_pattern": "../../x"}, {"code_character_set": "invalid"}, {"custom_duration_unit": "years", "custom_duration_value": 11}, {"admin_api_key": "forbidden"}])
def test_generator_rejects_invalid_values(override):
    with pytest.raises(ValidationError):
        GenerationDefaults(**override)


def test_actual_routes_apply_developer_permissions_before_handler():
    app = FastAPI()
    from fastapi import Depends
    app.include_router(application.router, prefix="/api/ui/admin/applications", dependencies=[Depends(auth.authorize_admin_request)])
    app.include_router(license.router, prefix="/api/ui/admin/applications", dependencies=[Depends(auth.authorize_admin_request)])
    app.dependency_overrides[auth.get_current_user] = lambda: DEVELOPER
    client = TestClient(app)
    for method, path in [("DELETE", f"licenses/{LICENSE_ID}"), ("POST", "regenerate_admin_api_key"), ("POST", "regenerate_api_secret")]:
        response = client.request(method, f"/api/ui/admin/applications/{APPLICATION_ID}/{path}")
        assert response.status_code == 403
