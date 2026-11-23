from datetime import UTC, datetime
from uuid import UUID, uuid4
from . import _utils, exceptions, model


def user_factory(id, application_id, credentials):
    return model.User(
        id=id,
        application_id=application_id,
        credentials=credentials,
        allowed_number_of_devices=1,
        allowed_number_of_simultaneous_sessions=1,
        registered_devices=[],
        known_ip_addresses=[],
        membership=model.Membership(uuid4(), id, application_id, [], None, False),
        is_deleted=False,
    )


def license_code_credentials_factory(license):
    if not license.is_credentials_license:
        raise exceptions.LicenseCannotCreateUser()
    if license.activated:
        raise exceptions.LicenseAlreadyActivated()
    return model.LicenseCodeCredentials(license.code)


def application_factory(id, name, variables):
    api_key = _utils.generate_api_key()
    api_secret = _utils.generate_api_secret()
    files_encryption_key = _utils.generate_key()
    request_signing_key = _utils.generate_key()
    response_signing_key = _utils.generate_key()
    admin_api_key = _utils.generate_admin_api_key()
    file_api_key = _utils.generate_file_api_key()
    file_api_signing_key = _utils.generate_key()
    keys = model.ApplicationKeys(
        api_key,
        api_secret,
        files_encryption_key,
        request_signing_key,
        response_signing_key,
        admin_api_key,
        file_api_key,
        file_api_signing_key,
    )
    settings = model.ApplicationSettings(
        allow_anonymous_access=False,
        enable_token_auth=True,
        enable_request_signing=True,
        enable_response_signing=True,
        enable_legacy_auth=False,
        use_device_authentication=True,
    )
    obj = model.Application(id, name, [], keys, settings)
    for variable in variables:
        obj.add_variable(variable.name, variable.value, variable.is_public)
    return obj


def license_factory(
    id, application_id, code, is_credentials_license, limited_to_minutes
):
    if limited_to_minutes is not None and limited_to_minutes <= 0:
        raise exceptions.LimitedToMinutesMustBePositive()
    obj = model.License(
        id,
        application_id,
        code,
        is_credentials_license,
        limited_to_minutes,
        activated=False,
        is_deleted=False,
    )
    return obj


def file_factory(
    id,
    application_id,
    name,
    mime_type,
    is_public,
    original_filename,
    store_encrypted,
    source=model.FileSource.DASHBOARD,
):
    return model.File(
        id,
        application_id,
        name,
        is_public,
        model.ProcessingStatus.PENDING,
        mime_type,
        original_filename,
        store_encrypted,
        None,
        None,
        model.StorageStatus.NOT_STORED,
        source,
    )


def ban_factory(application_id, type, identifier, reason, decided_by):
    ban = model.Ban(
        id=uuid4(),
        application_id=application_id,
        type=type,
        identifier=identifier,
        decisions=[],
        is_deleted=False,
    )
    ban.report(reason, decided_by)
    return ban


def license_deleted_membership_adjustment_factory(membership_id, license):
    return model.LicenseDeletedMembershipAdjustment(
        id=uuid4(),
        application_id=license.application_id,
        membership_id=membership_id,
        license_id=license.id,
        license_limited_to_minutes=license.limited_to_minutes,
        occurred_at=datetime.now(UTC),
    )
