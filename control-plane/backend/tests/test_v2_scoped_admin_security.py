import asyncio
import json
import os
from pathlib import Path

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from authgate import config, views
from authgate.adapters.password_hasher import PasslibHasher
from authgate.entrypoints.fastapi.api.ui_admin import admin_accounts
from authgate.entrypoints.fastapi.api.ui_admin.dependencies import auth
from authgate.entrypoints.fastapi.api.ui_admin.endpoints import application
from authgate.entrypoints.fastapi.api.ui_admin.v2_gateway_client import (
    verify_approver_credentials,
)

APPLICATION_ID = "00000000-0000-4000-8000-000000000001"
OTHER_APPLICATION_ID = "00000000-0000-4000-8000-000000000002"


def _write_accounts(path: Path, records: list[dict], *, version: int = 1) -> str:
    path.write_text(
        json.dumps({"version": version, "administrators": records}), encoding="utf-8"
    )
    os.chmod(path, 0o600)
    return str(path)


def _record(username: str, password_hash: str, **overrides) -> dict:
    value = {
        "username": username,
        "password_hash": password_hash,
        "application_id": APPLICATION_ID,
        "can_approve": True,
        "enabled": True,
    }
    value.update(overrides)
    return value


def _multi_app_record(username: str, password_hash: str, **overrides) -> dict:
    value = {
        "username": username,
        "password_hash": password_hash,
        "application_ids": sorted([APPLICATION_ID, OTHER_APPLICATION_ID]),
        "can_approve": True,
        "enabled": True,
    }
    value.update(overrides)
    return value


def _write_applications(path: Path) -> str:
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "applications": [{"id": OTHER_APPLICATION_ID, "name": "Other"}],
            }
        ),
        encoding="utf-8",
    )
    os.chmod(path, 0o600)
    return str(path)


def _configure(
    monkeypatch, account_file: str, *, additional_applications_file: str = ""
) -> None:
    monkeypatch.setattr(config, "V2_CONTROL_PLANE_ENABLED", True)
    monkeypatch.setattr(config, "V2_APPLICATION_ID", APPLICATION_ID)
    monkeypatch.setattr(config, "ADMIN_USERNAME", "primary-admin")
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "$argon2id$primary-placeholder")
    monkeypatch.setattr(config, "V2_APPROVER_USERNAME", "legacy-approver")
    monkeypatch.setattr(config, "V2_SCOPED_ADMIN_ACCOUNTS_FILE", account_file)
    monkeypatch.setattr(
        config, "V2_ADDITIONAL_APPLICATIONS_FILE", additional_applications_file
    )


def _request(method: str, path: str) -> Request:
    return Request(
        {
            "type": "http",
            "http_version": "1.1",
            "method": method,
            "scheme": "https",
            "path": path,
            "raw_path": path.encode(),
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "server": ("api.ragebyte.xyz", 443),
        }
    )


def test_scoped_admin_login_issues_application_bound_token(monkeypatch, tmp_path):
    hasher = PasslibHasher()
    password = "correct horse battery staple with scope"
    account_file = _write_accounts(
        tmp_path / "accounts.json",
        [_record("cod-ops@ragebyte.xyz", hasher.get_password_hash(password))],
    )
    _configure(monkeypatch, account_file)

    account = auth.authenticate_user("cod-ops@ragebyte.xyz", password, hasher)
    assert account is not None
    token = auth.create_access_token(auth._account_token_data(account))
    user = asyncio.run(auth.get_current_user(token))

    assert user.username == "cod-ops@ragebyte.xyz"
    assert user.admin_scope == "application"
    assert user.application_ids == [APPLICATION_ID]
    assert user.can_approve is True


def test_scoped_admin_login_and_authorization_support_multiple_applications(
    monkeypatch, tmp_path
):
    hasher = PasslibHasher()
    password = "correct multi application password"
    account_file = _write_accounts(
        tmp_path / "accounts.json",
        [
            _multi_app_record(
                "cod-v2-ops@ragebyte.xyz", hasher.get_password_hash(password)
            )
        ],
        version=2,
    )
    applications_file = _write_applications(tmp_path / "applications.json")
    _configure(
        monkeypatch,
        account_file,
        additional_applications_file=applications_file,
    )

    account = auth.authenticate_user("cod-v2-ops@ragebyte.xyz", password, hasher)
    assert account is not None
    token = auth.create_access_token(auth._account_token_data(account))
    user = asyncio.run(auth.get_current_user(token))

    assert user.admin_scope == "application"
    assert user.application_ids == sorted([APPLICATION_ID, OTHER_APPLICATION_ID])
    for application_id in user.application_ids:
        request = _request(
            "GET", f"/v2-control-api/ui/admin/applications/{application_id}/licenses"
        )
        assert asyncio.run(auth.authorize_admin_request(request, user)) == user


@pytest.mark.parametrize(
    "application_ids",
    [
        [OTHER_APPLICATION_ID, APPLICATION_ID],
        [APPLICATION_ID, APPLICATION_ID],
        ["00000000-0000-4000-8000-000000000003"],
    ],
)
def test_multi_application_scope_rejects_noncanonical_collections(
    monkeypatch, tmp_path, application_ids
):
    hasher = PasslibHasher()
    account_file = _write_accounts(
        tmp_path / "accounts.json",
        [
            _multi_app_record(
                "cod-v2-ops@ragebyte.xyz",
                hasher.get_password_hash("another multi application password"),
                application_ids=application_ids,
            )
        ],
        version=2,
    )
    applications_file = _write_applications(tmp_path / "applications.json")
    _configure(
        monkeypatch,
        account_file,
        additional_applications_file=applications_file,
    )

    with pytest.raises(admin_accounts.ScopedAdminStoreError):
        admin_accounts.load_scoped_admin_accounts()


def test_scoped_admin_token_rejects_scope_substitution_and_revocation(
    monkeypatch, tmp_path
):
    hasher = PasslibHasher()
    password_hash = hasher.get_password_hash("a-long-scoped-password")
    account_path = tmp_path / "accounts.json"
    account_file = _write_accounts(
        account_path, [_record("cod-security@ragebyte.xyz", password_hash)]
    )
    _configure(monkeypatch, account_file)
    account = admin_accounts.resolve_admin_account("cod-security@ragebyte.xyz")
    assert account is not None

    substituted = auth._account_token_data(account)
    substituted["application_ids"] = [OTHER_APPLICATION_ID]
    with pytest.raises(HTTPException) as error:
        asyncio.run(auth.get_current_user(auth.create_access_token(substituted)))
    assert error.value.status_code == 401

    valid_token = auth.create_access_token(auth._account_token_data(account))
    _write_accounts(
        account_path,
        [_record("cod-security@ragebyte.xyz", password_hash, enabled=False)],
    )
    with pytest.raises(HTTPException) as error:
        asyncio.run(auth.get_current_user(valid_token))
    assert error.value.status_code == 401


def test_scoped_admin_request_boundary_blocks_other_apps_and_global_routes(
    monkeypatch, tmp_path
):
    hasher = PasslibHasher()
    account_file = _write_accounts(
        tmp_path / "accounts.json",
        [
            _record(
                "cod-ops@ragebyte.xyz",
                hasher.get_password_hash("another-long-scoped-password"),
            )
        ],
    )
    _configure(monkeypatch, account_file)
    user = auth._auth_user(admin_accounts.resolve_admin_account("cod-ops@ragebyte.xyz"))

    assert (
        asyncio.run(
            auth.authorize_admin_request(
                _request("GET", "/v2-control-api/ui/admin/applications/"), user
            )
        )
        == user
    )
    assert (
        asyncio.run(
            auth.authorize_admin_request(
                _request(
                    "POST",
                    f"/v2-control-api/ui/admin/applications/{APPLICATION_ID}/v2/loader-status",
                ),
                user,
            )
        )
        == user
    )

    for path in (
        f"/v2-control-api/ui/admin/applications/{OTHER_APPLICATION_ID}/licenses",
        (
            f"/v2-control-api/ui/admin/applications/{APPLICATION_ID}/v2/"
            f"applications/{OTHER_APPLICATION_ID}"
        ),
        f"/v2-control-api/ui/admin/applications/{APPLICATION_ID}/../admin_settings",
        "/v2-control-api/ui/admin/admin_settings",
    ):
        with pytest.raises(HTTPException) as error:
            asyncio.run(auth.authorize_admin_request(_request("GET", path), user))
        assert error.value.status_code == 403


@pytest.mark.asyncio
async def test_application_list_is_filtered_to_scoped_identity(monkeypatch):
    monkeypatch.setattr(
        views.ui_admin,
        "list_applications",
        lambda _uow: [
            {"id": APPLICATION_ID, "name": "Call of Duty"},
            {"id": OTHER_APPLICATION_ID, "name": "Other"},
        ],
    )
    user = auth.AuthUser(
        username="cod-ops@ragebyte.xyz",
        admin_scope="application",
        application_ids=[APPLICATION_ID],
        can_approve=True,
    )
    assert await application.list_applications(None, user) == [
        {"id": APPLICATION_ID, "name": "Call of Duty"}
    ]


def test_sensitive_approval_requires_a_different_scoped_administrator(
    monkeypatch, tmp_path
):
    hasher = PasslibHasher()
    account_file = _write_accounts(
        tmp_path / "accounts.json",
        [
            _record(
                "cod-ops@ragebyte.xyz",
                hasher.get_password_hash("ops-password-long-enough"),
            ),
            _record(
                "cod-security@ragebyte.xyz",
                hasher.get_password_hash("security-password-long-enough"),
            ),
        ],
    )
    _configure(monkeypatch, account_file)
    legacy_hash = tmp_path / "legacy-approver-hash"
    legacy_hash.write_text(hasher.get_password_hash("legacy-password-long-enough"))
    os.chmod(legacy_hash, 0o600)
    monkeypatch.setattr(config, "V2_APPROVER_PASSWORD_HASH_FILE", str(legacy_hash))

    assert verify_approver_credentials(
        username="cod-security@ragebyte.xyz",
        password="security-password-long-enough",
        application_id=APPLICATION_ID,
        actor_username="cod-ops@ragebyte.xyz",
        password_hasher=hasher,
    )
    assert not verify_approver_credentials(
        username="cod-ops@ragebyte.xyz",
        password="ops-password-long-enough",
        application_id=APPLICATION_ID,
        actor_username="cod-ops@ragebyte.xyz",
        password_hasher=hasher,
    )
    assert not verify_approver_credentials(
        username="cod-security@ragebyte.xyz",
        password="security-password-long-enough",
        application_id=OTHER_APPLICATION_ID,
        actor_username="cod-ops@ragebyte.xyz",
        password_hasher=hasher,
    )


def test_primary_global_admin_can_reauthenticate_for_sensitive_v2_actions(
    monkeypatch, tmp_path
):
    hasher = PasslibHasher()
    primary_password = "primary-global-password-long-enough"
    account_file = _write_accounts(
        tmp_path / "accounts.json",
        [
            _record(
                "cod-ops@ragebyte.xyz",
                hasher.get_password_hash("ops-password-long-enough"),
            )
        ],
    )
    _configure(monkeypatch, account_file)
    monkeypatch.setattr(
        config, "ADMIN_PASSWORD", hasher.get_password_hash(primary_password)
    )
    legacy_hash = tmp_path / "legacy-approver-hash"
    legacy_hash.write_text(hasher.get_password_hash("legacy-password-long-enough"))
    os.chmod(legacy_hash, 0o600)
    monkeypatch.setattr(config, "V2_APPROVER_PASSWORD_HASH_FILE", str(legacy_hash))

    assert verify_approver_credentials(
        username=" primary-admin ",
        password=primary_password,
        application_id=APPLICATION_ID,
        actor_username="primary-admin",
        password_hasher=hasher,
    )
    assert verify_approver_credentials(
        username="PRIMARY-ADMIN",
        password=primary_password,
        application_id=APPLICATION_ID,
        actor_username="cod-ops@ragebyte.xyz",
        password_hasher=hasher,
    )
    assert not verify_approver_credentials(
        username="primary-admin",
        password="wrong-primary-password",
        application_id=APPLICATION_ID,
        actor_username="primary-admin",
        password_hasher=hasher,
    )
    assert not verify_approver_credentials(
        username="primary-admin",
        password=primary_password,
        application_id=OTHER_APPLICATION_ID,
        actor_username="primary-admin",
        password_hasher=hasher,
    )


def test_scoped_admin_store_rejects_cross_application_and_unsafe_schema(
    monkeypatch, tmp_path
):
    hasher = PasslibHasher()
    cross_app = _write_accounts(
        tmp_path / "cross-app.json",
        [
            _record(
                "cod-ops@ragebyte.xyz",
                hasher.get_password_hash("cross-app-password-long-enough"),
                application_id=OTHER_APPLICATION_ID,
            )
        ],
    )
    _configure(monkeypatch, cross_app)
    with pytest.raises(admin_accounts.ScopedAdminStoreError):
        admin_accounts.load_scoped_admin_accounts()

    malformed = tmp_path / "malformed.json"
    malformed.write_text(
        json.dumps({"version": 1, "administrators": [], "extra": True})
    )
    os.chmod(malformed, 0o600)
    monkeypatch.setattr(config, "V2_SCOPED_ADMIN_ACCOUNTS_FILE", str(malformed))
    with pytest.raises(admin_accounts.ScopedAdminStoreError):
        admin_accounts.load_scoped_admin_accounts()


def test_primary_control_plane_accepts_only_declared_additional_application_admin(
    monkeypatch, tmp_path
):
    hasher = PasslibHasher()
    account_file = _write_accounts(
        tmp_path / "accounts.json",
        [
            _record(
                "cod-ops@ragebyte.xyz",
                hasher.get_password_hash("declared-app-password-long-enough"),
            )
        ],
    )
    _configure(monkeypatch, account_file)
    monkeypatch.setattr(config, "V2_APPLICATION_ID", OTHER_APPLICATION_ID)
    manifest = tmp_path / "additional-applications.json"
    manifest.write_text(
        json.dumps(
            {
                "version": 1,
                "applications": [{"id": APPLICATION_ID, "name": "Call of Duty"}],
            }
        ),
        encoding="utf-8",
    )
    os.chmod(manifest, 0o600)
    monkeypatch.setattr(config, "V2_ADDITIONAL_APPLICATIONS_FILE", str(manifest))

    accounts = admin_accounts.load_scoped_admin_accounts()
    assert accounts["cod-ops@ragebyte.xyz"].application_id == APPLICATION_ID
