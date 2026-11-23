import re

import pytest
from pydantic import ValidationError

from authgate.domain.protection import license_codes
from authgate.entrypoints.fastapi.api.ui_admin.endpoints.license import (
    GenerateLicensesInBulkRequest,
)
from authgate.entrypoints.fastapi.api.ui_admin.endpoints.license_type import (
    LicenseTypeIn,
)
from authgate.entrypoints.fastapi.api.admin.license_management_endpoints import (
    GenerateLicensesRequest as AdminGenerateLicensesRequest,
)
from authgate.entrypoints.fastapi.api.reseller.endpoints import (
    GenerateLicensesRequest as ResellerGenerateLicensesRequest,
)


def test_custom_mask_generation_is_unique_and_uses_requested_character_set():
    codes = license_codes.make_unique_license_codes(
        count=license_codes.MAX_BULK_LICENSE_GENERATION_COUNT,
        existing_codes=[],
        pattern="xxxxxx-xxxxxx-xxxxxx-xxxxxx-xxxxxx-xxxxxx",
        character_set_name="mixed_alnum",
    )

    assert len(codes) == license_codes.MAX_BULK_LICENSE_GENERATION_COUNT
    assert len(set(codes)) == license_codes.MAX_BULK_LICENSE_GENERATION_COUNT
    assert all(
        re.fullmatch(r"[A-Za-z0-9]{6}(?:-[A-Za-z0-9]{6}){5}", code) for code in codes
    )


def test_generation_rejects_batches_above_the_operational_limit():
    with pytest.raises(ValueError, match="at most 1000"):
        license_codes.validate_license_code_generation_options(
            prefix="",
            pattern="xxxxxx-xxxxxx",
            character_set_name="lower_alnum",
            count=1001,
        )


def test_generation_never_returns_casefold_equivalent_codes(monkeypatch):
    generated = iter(["Ab", "aB", "Cd"])
    monkeypatch.setattr(license_codes, "make_license_code", lambda **_: next(generated))

    codes = license_codes.make_unique_license_codes(
        count=2,
        existing_codes=[],
        pattern="x" * 18,
        character_set_name="mixed_letters",
    )

    assert codes == ["Ab", "Cd"]
    assert len({code.casefold() for code in codes}) == len(codes)


def test_generation_avoids_casefold_equivalent_existing_codes(monkeypatch):
    generated = iter(["Ab", "Cd"])
    monkeypatch.setattr(license_codes, "make_license_code", lambda **_: next(generated))

    codes = license_codes.make_unique_license_codes(
        count=1,
        existing_codes=["aB"],
        pattern="x" * 18,
        character_set_name="mixed_letters",
    )

    assert codes == ["Cd"]


def test_admin_and_reseller_contracts_accept_all_character_sets():
    for character_set in license_codes.LICENSE_CODE_CHARACTER_SETS:
        admin = AdminGenerateLicensesRequest(
            count=1,
            duration_minutes=60,
            code_pattern="x" * 25,
            code_character_set=character_set,
        )
        reseller = ResellerGenerateLicensesRequest(
            count=1,
            duration_minutes=60,
            code_pattern="x" * 25,
            code_character_set=character_set,
        )
        assert admin.code_character_set == character_set
        assert reseller.code_character_set == character_set


def test_ui_admin_generation_contract_accepts_new_options_and_enforces_limits():
    request = GenerateLicensesInBulkRequest(
        is_credentials_license=True,
        limited_to_minutes=license_codes.MAX_LICENSE_DURATION_MINUTES,
        number_of_licenses=license_codes.MAX_BULK_LICENSE_GENERATION_COUNT,
        code_pattern="xxxxxx-xxxxxx-xxxxxx",
        code_character_set="mixed_letters",
    )

    assert request.code_character_set == "mixed_letters"
    assert request.number_of_licenses == 1000

    with pytest.raises(ValidationError):
        GenerateLicensesInBulkRequest(
            is_credentials_license=True,
            limited_to_minutes=60,
            number_of_licenses=1001,
        )
    with pytest.raises(ValidationError):
        GenerateLicensesInBulkRequest(
            is_credentials_license=True,
            limited_to_minutes=license_codes.MAX_LICENSE_DURATION_MINUTES + 1,
            number_of_licenses=1,
        )


def test_reusable_duration_options_share_the_same_duration_limit():
    lifetime = LicenseTypeIn(
        name="Lifetime",
        description=None,
        limited_to_minutes=None,
        is_credentials_license=True,
    )
    assert lifetime.limited_to_minutes is None

    with pytest.raises(ValidationError):
        LicenseTypeIn(
            name="Too long",
            description=None,
            limited_to_minutes=license_codes.MAX_LICENSE_DURATION_MINUTES + 1,
            is_credentials_license=True,
        )
