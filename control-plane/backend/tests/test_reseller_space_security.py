from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from authgate.entrypoints.fastapi.api.admin import create_app as create_admin_app
from authgate.entrypoints.fastapi.api.admin.reseller_endpoints import (
    ResellerSpaceCreate,
)
from authgate.entrypoints.fastapi.api.reseller import access_tokens
from authgate.entrypoints.fastapi.api.reseller import create_app as create_reseller_app
from authgate.entrypoints.fastapi.api.reseller.endpoints import (
    GenerateLicensesRequest,
    ResellerClaims,
    _require_scope,
)


def test_reseller_access_tokens_are_unique_and_only_hashes_are_stable():
    first, first_hash, first_prefix = access_tokens.generate_access_token()
    second, second_hash, second_prefix = access_tokens.generate_access_token()

    assert first.startswith("rgr_")
    assert second.startswith("rgr_")
    assert access_tokens.is_access_token(first)
    assert access_tokens.is_access_token(second)
    assert first != second
    assert first_hash != second_hash
    assert first_hash == access_tokens.hash_access_token(first)
    assert first_prefix == first[:12]
    assert second_prefix == second[:12]
    assert first not in first_hash


def test_reseller_scope_validation_fails_closed():
    with pytest.raises(ValueError):
        access_tokens.validate_scopes([])
    with pytest.raises(ValueError):
        access_tokens.validate_scopes(["admin:all"])

    claims = ResellerClaims(
        reseller_id=uuid4(),
        application_id=uuid4(),
        scopes={access_tokens.LICENSES_READ},
        auth_mode="access_token",
    )
    _require_scope(claims, access_tokens.LICENSES_READ)
    with pytest.raises(HTTPException) as error:
        _require_scope(claims, access_tokens.LICENSES_GENERATE)
    assert error.value.status_code == 403


def test_reseller_policy_allows_only_reads_and_device_resets():
    claims = ResellerClaims(
        reseller_id=uuid4(),
        application_id=uuid4(),
        scopes=set(access_tokens.ALL_RESELLER_SCOPES),
        auth_mode="access_token",
    )

    for scope in access_tokens.ACTIVE_RESELLER_API_SCOPES:
        _require_scope(claims, scope)

    assert access_tokens.DISABLED_RESELLER_API_SCOPES == {
        access_tokens.LICENSES_GENERATE,
        access_tokens.LICENSES_MANAGE,
        access_tokens.USERS_ADD_TIME,
    }
    for scope in access_tokens.DISABLED_RESELLER_API_SCOPES:
        with pytest.raises(HTTPException) as error:
            _require_scope(claims, scope)
        assert error.value.status_code == 403
        assert error.value.detail == (
            "This reseller API operation is disabled by application policy"
        )


def test_reseller_runtime_scopes_are_capped_without_mutating_stored_grants():
    stored_scopes = sorted(access_tokens.ALL_RESELLER_SCOPES)

    assert set(access_tokens.validate_scopes(stored_scopes)) == (
        access_tokens.ALL_RESELLER_SCOPES
    )
    assert set(access_tokens.effective_scopes(stored_scopes)) == (
        access_tokens.ACTIVE_RESELLER_API_SCOPES
    )


def test_reseller_space_defaults_to_unlimited_with_every_safe_scope():
    request = ResellerSpaceCreate(name="Partner API")

    assert request.unlimited_access is True
    assert request.max_keys_total is None
    assert set(request.scopes) == access_tokens.ALL_RESELLER_SCOPES


def test_custom_generation_validates_duration_and_key_format():
    request = GenerateLicensesRequest(
        duration_minutes=1440,
        count=25,
        code_prefix="rage-",
        code_pattern="xxxx-xxxx-xxxx-xxxx",
        code_character_set="lower_alnum",
    )
    assert request.duration_minutes == 1440

    with pytest.raises(ValidationError):
        GenerateLicensesRequest(
            duration_minutes=60,
            lifetime=True,
            count=1,
        )
    with pytest.raises(ValidationError):
        GenerateLicensesRequest(
            license_type_id=uuid4(),
            duration_minutes=60,
            count=1,
        )
    with pytest.raises(ValidationError):
        GenerateLicensesRequest(count=1001)


def test_admin_and_reseller_openapi_expose_the_token_space_contract():
    admin_paths = create_admin_app().openapi()["paths"]
    reseller_paths = create_reseller_app().openapi()["paths"]

    assert "/reseller-spaces" in admin_paths
    assert "/reseller-spaces/{reseller_id}/rotate-token" in admin_paths
    assert "/reseller-spaces/{reseller_id}/revoke-token" in admin_paths
    assert "/licenses/generate" in reseller_paths
    assert "/licenses/{license_id}/freeze" in reseller_paths
    assert "/licenses/{license_id}/unfreeze" in reseller_paths
    assert "/licenses/{license_id}/ban" in reseller_paths
    assert "/licenses/{license_id}/unban" in reseller_paths
    assert "/licenses/{license_id}/add-time" in reseller_paths
    assert "/licenses/{license_id}/reset-hwid" in reseller_paths
    assert "/licenses/{license_id}/reset-gpu-hwid" in reseller_paths
    assert "/users/{user_id}/reset_hwid" in reseller_paths
    assert "/users/{user_id}/reset_gpu_hwid" in reseller_paths
