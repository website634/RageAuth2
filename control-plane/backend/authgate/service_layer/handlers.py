from datetime import UTC, datetime
from uuid import uuid4
from redis.exceptions import RedisError
from sqlalchemy import text
from authgate.domain import admin, protection
from authgate.domain.protection import license_codes
from authgate.monitoring import emit_monitor_event
from . import exceptions, interfaces, unit_of_work


def _emit_license_state_change(
    action,
    application_id,
    license_id=None,
    license_code=None,
    metadata=None,
):
    emit_monitor_event(
        event_type="license_state_changed",
        code=action,
        message=f"A committed license operation completed: {action}.",
        severity="info",
        application_id=str(application_id),
        target_type="license",
        target_id=str(license_id) if license_id else None,
        license_code=license_code,
        metadata=metadata or {},
    )


def _is_whitelisted(uow, application_id, identifiers):
    for identifier_type, identifier in identifiers:
        if not identifier:
            continue
        row = (
            uow.session.execute(
                text("""
                    SELECT 1
                    FROM whitelist_entry
                    WHERE application_id = :application_id
                      AND type = :type
                      AND identifier = :identifier
                      AND is_active = true
                    LIMIT 1
                    """),
                {
                    "application_id": application_id,
                    "type": identifier_type,
                    "identifier": str(identifier),
                },
            )
            .mappings()
            .one_or_none()
        )
        if row:
            return True
    return False


def _lock_application_license_gate(
    uow,
    application_id,
    *,
    allow_frozen=False,
):
    row = _lock_application_license_gate_state(uow, application_id)
    frozen_at = row["license_gate_frozen_at"]
    if frozen_at is not None and not allow_frozen:
        raise protection.exceptions.FrozenMembership()
    return frozen_at


def _raise_if_license_access_frozen(license):
    if license and getattr(license, "is_frozen", False):
        raise protection.exceptions.FrozenMembership()


def _raise_if_user_license_access_denied(uow, user):
    license_id = getattr(user, "license_id", None)
    if not license_id:
        return
    license = uow.licenses.get(license_id, user.application_id)
    if license and getattr(license, "is_banned", False):
        raise protection.exceptions.BannedLicense()
    _raise_if_license_access_frozen(license)


def lock_license_ban_transition(uow, application_id):
    _lock_application_license_gate_state(uow, application_id, for_update=True)


def revoke_license_user_sessions(uow, application_id, license_id):
    user = uow.users.get_by_license_id(license_id, application_id)
    if user:
        user.membership.invalidate_sessions()
        protection.model.revoke_all_user_sessions(user, uow.sessions)


def _lock_application_license_gate_state(
    uow,
    application_id,
    *,
    for_update=False,
):
    lock_clause = "FOR UPDATE" if for_update else "FOR SHARE"
    row = (
        uow.session.execute(
            text(f"""
                SELECT
                    license_gate_frozen_at,
                    license_gate_updated_at,
                    license_gate_revision
                FROM application
                WHERE id = :application_id
                {lock_clause}
                """),
            {"application_id": application_id},
        )
        .mappings()
        .one_or_none()
    )
    if not row:
        raise exceptions.NotFoundException()
    return row


def create_application(cmd, uow):
    with uow:
        app = protection.factories.application_factory(
            uow.applications.get_next_id(), cmd.name, []
        )
        uow.applications.add(app)
        uow.commit()
        return app.id


def update_application(cmd, uow):
    with uow:
        obj = uow.applications.get(cmd.application_id)
        if not obj:
            raise exceptions.NotFoundException()
        obj.name = cmd.name
        obj.settings = protection.model.ApplicationSettings(
            allow_anonymous_access=cmd.settings.allow_anonymous_access,
            enable_token_auth=cmd.settings.enable_token_auth,
            enable_request_signing=cmd.settings.enable_request_signing,
            enable_response_signing=cmd.settings.enable_response_signing,
            enable_legacy_auth=cmd.settings.enable_legacy_auth,
            use_device_authentication=cmd.settings.use_device_authentication,
        )
        uow.applications.add(obj)
        uow.commit()
        return obj.id


def regenerate_api_secret(cmd, uow):
    with uow:
        application = uow.applications.get(cmd.application_id)
        if not application:
            raise exceptions.NotFoundException()
        protection.model.regenerate_api_secret(application)
        uow.commit()
        return application.id


def regenerate_files_encryption_key(cmd, uow):
    with uow:
        application = uow.applications.get(cmd.application_id)
        if not application:
            raise exceptions.NotFoundException()
        protection.model.regenerate_files_encryption_key(application)
        uow.commit()
        return application.id


def regenerate_request_signing_key(cmd, uow):
    with uow:
        application = uow.applications.get(cmd.application_id)
        if not application:
            raise exceptions.NotFoundException()
        protection.model.regenerate_request_signing_key(application)
        uow.commit()
        return application.id


def regenerate_response_signing_key(cmd, uow):
    with uow:
        application = uow.applications.get(cmd.application_id)
        if not application:
            raise exceptions.NotFoundException()
        protection.model.regenerate_response_signing_key(application)
        uow.commit()
        return application.id


def regenerate_admin_api_key(cmd, uow):
    with uow:
        application = uow.applications.get(cmd.application_id)
        if not application:
            raise exceptions.NotFoundException()
        protection.model.regenerate_admin_api_key(application)
        uow.commit()
        return application.id


def regenerate_file_api_credentials(cmd, uow):
    with uow:
        application = uow.applications.get(cmd.application_id)
        if not application:
            raise exceptions.NotFoundException()
        protection.model.regenerate_file_api_credentials(application)
        uow.commit()
        return application.id


def create_license(cmd, uow):
    with uow:
        app = uow.applications.get(cmd.application_id)
        if not app:
            raise exceptions.NotFoundException()
        obj = protection.factories.license_factory(
            uuid4(),
            cmd.application_id,
            cmd.code,
            cmd.is_credentials_license,
            cmd.limited_to_minutes,
        )
        uow.licenses.add(obj)
        if cmd.license_type_id:
            uow.session.flush()
            uow.session.execute(
                text("""
                    UPDATE license
                    SET license_type_id = :license_type_id
                    WHERE application_id = :application_id AND id = :id
                    """),
                {
                    "application_id": cmd.application_id,
                    "id": obj.id,
                    "license_type_id": cmd.license_type_id,
                },
            )
        uow.commit()
        _emit_license_state_change(
            "license_created",
            cmd.application_id,
            obj.id,
            cmd.code,
            {"limited_to_minutes": cmd.limited_to_minutes},
        )
        return obj.id


def update_license(cmd, uow):
    with uow:
        gate_state = _lock_application_license_gate_state(uow, cmd.application_id)
        obj = uow.licenses.get(cmd.id, cmd.application_id)
        if not obj:
            raise exceptions.NotFoundException()
        if obj.activated:
            raise exceptions.ActivatedLicenseImmutable()
        if (
            gate_state["license_gate_frozen_at"] is not None
            and obj.limited_to_minutes != cmd.limited_to_minutes
        ):
            raise protection.exceptions.LicenseGateMutationNotAllowed()
        license_by_code = uow.licenses.get_by_code(cmd.code, cmd.application_id)
        if license_by_code and license_by_code.id != obj.id:
            raise exceptions.LicenseCodeTaken()
        obj.code = cmd.code
        obj.limited_to_minutes = cmd.limited_to_minutes
        obj.is_credentials_license = cmd.is_credentials_license
        uow.licenses.add(obj)
        uow.session.execute(
            text("""
                UPDATE license
                SET license_type_id = :license_type_id
                WHERE application_id = :application_id AND id = :id
                """),
            {
                "application_id": cmd.application_id,
                "id": cmd.id,
                "license_type_id": cmd.license_type_id,
            },
        )
        uow.commit()
        _emit_license_state_change(
            "license_updated",
            cmd.application_id,
            obj.id,
            cmd.code,
            {"limited_to_minutes": cmd.limited_to_minutes},
        )
        return obj.id, obj.application_id


def delete_license(cmd, uow):
    with uow:
        gate_state = _lock_application_license_gate_state(uow, cmd.application_id)
        if gate_state["license_gate_frozen_at"] is not None:
            raise protection.exceptions.LicenseGateMutationNotAllowed()
        obj = uow.licenses.get(cmd.id, cmd.application_id)
        if not obj:
            raise exceptions.NotFoundException()
        if obj.activated:
            user = uow.users.get_by_license_id(obj.id, cmd.application_id)
            if user and user.membership.frozen_by_license_id == obj.id:
                user.membership.unfreeze(obj.id)
            if user and cmd.revoke_granted_time:
                adjustment = (
                    protection.factories.license_deleted_membership_adjustment_factory(
                        user.membership.id, obj
                    )
                )
                user.membership.adjust(adjustment)
                uow.users.add(user)
        obj.is_deleted = True
        uow.licenses.add(obj)
        uow.commit()
        _emit_license_state_change(
            "license_deleted",
            cmd.application_id,
            obj.id,
            obj.code,
            {"revoke_granted_time": cmd.revoke_granted_time},
        )
        return


def bulk_delete_licenses(cmd, uow):
    with uow:
        gate_state = _lock_application_license_gate_state(uow, cmd.application_id)
        if gate_state["license_gate_frozen_at"] is not None:
            raise protection.exceptions.LicenseGateMutationNotAllowed()
        licenses = uow.licenses.get_by_ids(cmd.license_ids, cmd.application_id)
        if len(licenses) != len(cmd.license_ids):
            raise exceptions.NotFoundException()
        for license in licenses:
            if license.activated:
                user = uow.users.get_by_license_id(license.id, cmd.application_id)
                if user and user.membership.frozen_by_license_id == license.id:
                    user.membership.unfreeze(license.id)
                if user and cmd.revoke_granted_time:
                    adjustment = protection.factories.license_deleted_membership_adjustment_factory(
                        user.membership.id, license
                    )
                    try:
                        user.membership.adjust(adjustment)
                        uow.users.add(user)
                    except protection.exceptions.NoUpgradePossible:
                        pass
            license.is_deleted = True
            uow.licenses.add(license)
        uow.commit()
        _emit_license_state_change(
            "licenses_bulk_deleted",
            cmd.application_id,
            metadata={
                "count": len(licenses),
                "revoke_granted_time": cmd.revoke_granted_time,
            },
        )
        return [(license.id, license.application_id) for license in licenses]


def generate_licenses_in_bulk(cmd, uow):
    with uow:
        app = uow.applications.get(cmd.application_id)
        if not app:
            raise exceptions.NotFoundException()
        if cmd.reseller_id is not None:
            reseller_exists = uow.session.execute(
                text("""
                    SELECT 1
                    FROM reseller
                    WHERE application_id = :application_id
                      AND id = :reseller_id
                      AND is_token_only = true
                      AND is_active = true
                    FOR SHARE
                    """),
                {
                    "application_id": cmd.application_id,
                    "reseller_id": cmd.reseller_id,
                },
            ).scalar_one_or_none()
            if reseller_exists is None:
                raise exceptions.NotFoundException()
        uow.session.execute(
            text("""
                SELECT pg_advisory_xact_lock(
                    hashtextextended(CAST(:application_id AS text), 0)
                )
                """),
            {"application_id": cmd.application_id},
        )
        existing_codes = (
            uow.session.execute(
                text("""
                    SELECT code
                    FROM license
                    WHERE application_id = :application_id
                    """),
                {"application_id": cmd.application_id},
            )
            .scalars()
            .all()
        )
        generated_codes = license_codes.make_unique_license_codes(
            count=cmd.number_of_licenses,
            existing_codes=existing_codes,
            prefix=cmd.code_prefix,
            pattern=cmd.code_pattern,
            character_set_name=cmd.code_character_set,
        )
        generated_ids = []
        for license_code in generated_codes:
            license_id = uuid4()
            license = protection.factories.license_factory(
                license_id,
                cmd.application_id,
                license_code,
                cmd.is_credentials_license,
                cmd.limited_to_minutes,
            )
            license.note = cmd.note
            generated_ids.append(license_id)
            uow.licenses.add(license)
        if cmd.license_type_id is not None or cmd.reseller_id is not None:
            uow.session.flush()
            for license_id in generated_ids:
                uow.session.execute(
                    text("""
                        UPDATE license
                        SET license_type_id = :license_type_id,
                            reseller_id = :reseller_id
                        WHERE application_id = :application_id AND id = :id
                        """),
                    {
                        "application_id": cmd.application_id,
                        "id": license_id,
                        "license_type_id": cmd.license_type_id,
                        "reseller_id": cmd.reseller_id,
                    },
                )
        uow.commit()
        emit_monitor_event(
            event_type="license_generated",
            code="license_bulk_generated",
            message="A batch of unique license keys was generated.",
            severity="info",
            application_id=str(cmd.application_id),
            target_type="license",
            metadata={
                "count": cmd.number_of_licenses,
                "limited_to_minutes": cmd.limited_to_minutes,
                "is_credentials_license": cmd.is_credentials_license,
                "license_type_id": (
                    str(cmd.license_type_id) if cmd.license_type_id else None
                ),
                "reseller_id": str(cmd.reseller_id) if cmd.reseller_id else None,
                "code_prefix": cmd.code_prefix,
                "code_pattern": cmd.code_pattern,
                "code_character_set": cmd.code_character_set,
            },
        )
        return generated_codes


def create_user(cmd, uow, password_hasher):
    with uow:
        if uow.users.get_by_username(cmd.username, cmd.application_id):
            raise exceptions.UsernameTaken()
        pw_hash = password_hasher.get_password_hash(cmd.password)
        username_password_credentials = protection.model.UsernamePasswordCredentials(
            cmd.username, pw_hash
        )
        obj = protection.factories.user_factory(
            uow.users.get_next_id(), cmd.application_id, username_password_credentials
        )
        uow.users.add(obj)
        uow.commit()
        return obj.id, obj.application_id


def update_user(cmd, uow):
    with uow:
        obj = uow.users.get(cmd.user_id, cmd.application_id)
        if not obj:
            raise exceptions.NotFoundException()
        obj.allowed_number_of_devices = cmd.allowed_number_of_devices
        obj.allowed_number_of_simultaneous_sessions = (
            cmd.allowed_number_of_simultaneous_sessions
        )
        for device_id in cmd.devices_to_unregister:
            obj.unregister_device(device_id, uow.sessions)
        for user_variable_id in cmd.user_variables_to_delete:
            user_variable = uow.user_variables.get(user_variable_id, cmd.application_id)
            if user_variable and user_variable.user_id == cmd.user_id:
                uow.user_variables.delete(user_variable)
        for upsert in cmd.user_variables_to_upsert:
            _upsert_user_variable(upsert, cmd, uow)
        uow.users.add(obj)
        uow.commit()
        return obj.id, obj.application_id


def _upsert_user_variable(upsert, cmd, uow):
    name_holder = uow.user_variables.get_by_name(
        upsert.name, cmd.user_id, cmd.application_id
    )
    if upsert.id is not None:
        variable = uow.user_variables.get(upsert.id, cmd.application_id)
        if not variable or variable.user_id != cmd.user_id:
            raise exceptions.NotFoundException()
        if name_holder is not None and name_holder.id != variable.id:
            raise exceptions.UserVariableNameTaken()
        variable.name = upsert.name
        variable.value = upsert.value
        uow.user_variables.add(variable)
    else:
        if name_holder is not None:
            raise exceptions.UserVariableNameTaken()
        variable = protection.model.UserVariable(
            id=uow.user_variables.get_next_id(),
            application_id=cmd.application_id,
            user_id=cmd.user_id,
            name=upsert.name,
            value=upsert.value,
        )
        uow.user_variables.add(variable)


def change_user_password(cmd, uow, password_hasher):
    with uow:
        user = uow.users.get(cmd.user_id, cmd.application_id)
        if not user:
            raise exceptions.NotFoundException()
        if not isinstance(
            user.credentials, protection.model.UsernamePasswordCredentials
        ):
            raise exceptions.InvalidCredentials()
        pw_hash = password_hasher.get_password_hash(cmd.new_password)
        user.credentials.password = pw_hash
        uow.users.add(user)
        uow.commit()
        return user.id, user.application_id


def delete_user(cmd, uow):
    with uow:
        user = uow.users.get(cmd.user_id, cmd.application_id)
        if not user:
            raise exceptions.NotFoundException()
        if isinstance(
            user.credentials, protection.model.LicenseCodeCredentials
        ):
            raise exceptions.LicenseUserDeletionNotAllowed()
        protection.model.revoke_all_user_sessions(user, uow.sessions)
        user.is_deleted = True
        user.anonymize_credentials()
        uow.users.add(user)
        uow.commit()
        return


def create_variable(cmd, uow):
    with uow:
        app = uow.applications.get(cmd.application_id)
        if not app:
            raise exceptions.NotFoundException()
        obj = app.add_variable(name=cmd.name, value=cmd.value, is_public=cmd.is_public)
        uow.applications.add(app)
        uow.commit()
        return obj.name, obj.application_id


def update_variable(cmd, uow):
    with uow:
        app = uow.applications.get(cmd.application_id)
        if not app:
            raise exceptions.NotFoundException()
        obj = app.edit_variable(
            current_name=cmd.current_name,
            name=cmd.name,
            value=cmd.value,
            is_public=cmd.is_public,
        )
        uow.applications.add(app)
        uow.commit()
        return obj.name, obj.application_id


def delete_variable(cmd, uow):
    with uow:
        app = uow.applications.get(cmd.application_id)
        if not app:
            raise exceptions.NotFoundException()
        try:
            app.delete_variable(name=cmd.name)
        except protection.exceptions.VariableNotFound:
            raise exceptions.NotFoundException()
        uow.applications.add(app)
        uow.commit()
        return


def sign_up(cmd, uow, password_hasher):
    with uow:
        application = uow.applications.get(cmd.application_id)
        if not application:
            raise exceptions.NotFoundException()
        if application.settings.use_device_authentication:
            if not cmd.hardware_id:
                raise exceptions.InvalidCredentials()
        if uow.users.get_by_username(cmd.username, cmd.application_id):
            raise exceptions.UsernameTaken()
        if _is_whitelisted(
            uow,
            cmd.application_id,
            (
                (protection.model.BanType.IP_ADDRESS.value, cmd.ip_address),
                (protection.model.BanType.HARDWARE_ID.value, cmd.hardware_id),
            ),
        ):
            status, affected_bans = "not_banned", []
        else:
            status, affected_bans = (
                protection.model.check_and_cross_ban_all_identifiers_in_request(
                    cmd.application_id,
                    cmd.ip_address,
                    cmd.hardware_id,
                    None,
                    None,
                    uow.sessions,
                    uow.bans,
                    "during signup",
                )
            )
        if status == "banned":
            for ban in affected_bans:
                uow.bans.add(ban)
            uow.commit()
            return "banned", None
        pw_hash = password_hasher.get_password_hash(cmd.password)
        username_password_credentials = protection.model.UsernamePasswordCredentials(
            cmd.username, pw_hash
        )
        user = protection.factories.user_factory(
            uow.users.get_next_id(), cmd.application_id, username_password_credentials
        )
        if cmd.email:
            user.email = cmd.email.lower()
        user.record_ip_address(cmd.ip_address)
        if application.settings.use_device_authentication:
            user.register_device(cmd.hardware_id, cmd.gpu_hardware_id)
        uow.users.add(user)
        uow.commit()
        return "success", (user.id, user.application_id)


def activate_license_as_user(cmd, uow, password_hasher):
    with uow:
        user = uow.users.get_by_username(cmd.username, cmd.application_id)
        if not user:
            raise exceptions.InvalidCredentials()
        credentials = user.credentials
        if not password_hasher.check_password(cmd.password, credentials.password):
            raise exceptions.InvalidCredentials()
        user.record_ip_address(cmd.ip_address)
        user_id = user.id
        uow.commit()
    with uow:
        _lock_application_license_gate(uow, cmd.application_id)
        user = uow.users.get(user_id, cmd.application_id)
        license = uow.licenses.get_by_code(cmd.code, cmd.application_id)
        if not license:
            raise exceptions.LicenseCodeInvalid()
        _raise_if_license_access_frozen(license)
        if getattr(license, "is_banned", False):
            raise exceptions.LicenseCodeInvalid()
        if _is_whitelisted(
            uow,
            cmd.application_id,
            (
                (protection.model.BanType.IP_ADDRESS.value, cmd.ip_address),
                (protection.model.BanType.USER.value, user.id),
                (protection.model.BanType.LICENSE.value, license.id),
            ),
        ):
            status, affected_bans = "not_banned", []
        else:
            status, affected_bans = (
                protection.model.check_and_cross_ban_all_identifiers_in_request(
                    cmd.application_id,
                    cmd.ip_address,
                    None,
                    user,
                    license.id,
                    uow.sessions,
                    uow.bans,
                    "during license activation",
                )
            )
        if status == "banned":
            for ban in affected_bans:
                uow.bans.add(ban)
            uow.commit()
            return "banned", None
        adjustment = protection.model.activate_license(license, user)
        uow.commit()
        return "success", (adjustment.id, adjustment.application_id)


def activate_license_as_admin(cmd, uow):
    with uow:
        _lock_application_license_gate(uow, cmd.application_id)
        user = uow.users.get(cmd.user_id, cmd.application_id)
        if not user:
            raise exceptions.NotFoundException()
        license = uow.licenses.get(cmd.license_id, cmd.application_id)
        if not license:
            raise exceptions.NotFoundException()
        _raise_if_license_access_frozen(license)
        protection.model.activate_license(license, user)
        uow.commit()
        _emit_license_state_change(
            "license_activated_by_admin",
            cmd.application_id,
            license.id,
            license.code,
            {"user_id": str(cmd.user_id)},
        )


def _get_license_and_optional_user_for_update(cmd, uow):
    license_row = (
        uow.session.execute(
            text("""
                SELECT activated
                FROM license
                WHERE application_id = :application_id
                  AND id = :license_id
                  AND is_deleted = false
                FOR UPDATE
                """),
            {
                "application_id": cmd.application_id,
                "license_id": cmd.license_id,
            },
        )
        .mappings()
        .one_or_none()
    )
    if not license_row:
        raise exceptions.NotFoundException()

    license = uow.licenses.get(cmd.license_id, cmd.application_id)
    if not license:
        raise exceptions.NotFoundException()
    if not license_row["activated"]:
        return license, None

    membership_id = uow.session.execute(
        text("""
            SELECT m.id
            FROM membership_license_adjustment mla
            JOIN membership m
              ON m.application_id = mla.application_id
             AND m.id = mla.membership_id
            WHERE mla.application_id = :application_id
              AND mla.license_id = :license_id
              AND mla.revoked_at IS NULL
            FOR UPDATE OF m
            """),
        {
            "application_id": cmd.application_id,
            "license_id": cmd.license_id,
        },
    ).scalar_one_or_none()
    if not membership_id:
        raise protection.exceptions.LicenseNotActivated()
    user = uow.users.get_by_license_id(cmd.license_id, cmd.application_id)
    if not user:
        raise protection.exceptions.LicenseNotActivated()
    return license, user


def freeze_license(cmd, uow):
    with uow:
        _lock_application_license_gate(uow, cmd.application_id)
        license, user = _get_license_and_optional_user_for_update(cmd, uow)
        if license.is_frozen:
            raise protection.exceptions.MembershipAlreadyFrozen()

        frozen_at = datetime.now(UTC)
        if user:
            membership = user.membership
            if membership.is_frozen:
                if membership.frozen_by_license_id != license.id:
                    raise protection.exceptions.MembershipFrozenByAnotherLicense()
                # Backward compatibility for freezes created before the
                # license-level state was introduced.
                frozen_at = membership.frozen_at
            elif membership._is_time_active_at(frozen_at):
                protection.model.freeze_activated_license(
                    license,
                    user,
                    uow.sessions,
                    frozen_at,
                )
            else:
                membership.invalidate_sessions(frozen_at)
                protection.model.revoke_all_user_sessions(user, uow.sessions)
            uow.users.add(user)

        license.freeze(frozen_at)
        uow.licenses.add(license)
        uow.commit()
        _emit_license_state_change(
            "license_frozen",
            cmd.application_id,
            license.id,
            license.code,
        )


def unfreeze_license(cmd, uow):
    with uow:
        _lock_application_license_gate(uow, cmd.application_id)
        license, user = _get_license_and_optional_user_for_update(cmd, uow)
        if not license.is_frozen:
            raise protection.exceptions.MembershipNotFrozen()

        unfrozen_at = datetime.now(UTC)
        if user:
            membership = user.membership
            if membership.is_frozen:
                protection.model.unfreeze_activated_license(
                    license,
                    user,
                    unfrozen_at,
                )
            else:
                membership.invalidate_sessions(unfrozen_at)
                protection.model.revoke_all_user_sessions(user, uow.sessions)
            uow.users.add(user)

        license.unfreeze()
        uow.licenses.add(license)
        uow.commit()
        _emit_license_state_change(
            "license_unfrozen",
            cmd.application_id,
            license.id,
            license.code,
        )


def sign_up_with_license_code(cmd, uow):
    with uow:
        application = uow.applications.get(cmd.application_id)
        if not application:
            raise exceptions.NotFoundException()
        _lock_application_license_gate(uow, cmd.application_id)
        if application.settings.use_device_authentication:
            if not cmd.hardware_id:
                raise exceptions.InvalidCredentials()
        license = uow.licenses.get_by_code(cmd.code, cmd.application_id)
        if not license:
            raise exceptions.LicenseCodeInvalid()
        _raise_if_license_access_frozen(license)
        if getattr(license, "is_banned", False):
            raise exceptions.LicenseCodeInvalid()
        if _is_whitelisted(
            uow,
            cmd.application_id,
            (
                (protection.model.BanType.IP_ADDRESS.value, cmd.ip_address),
                (protection.model.BanType.HARDWARE_ID.value, cmd.hardware_id),
                (protection.model.BanType.LICENSE.value, license.id),
            ),
        ):
            status, affected_bans = "not_banned", []
        else:
            status, affected_bans = (
                protection.model.check_and_cross_ban_all_identifiers_in_request(
                    cmd.application_id,
                    cmd.ip_address,
                    cmd.hardware_id,
                    None,
                    license.id,
                    uow.sessions,
                    uow.bans,
                    "during signup with license code",
                )
            )
        if status == "banned":
            for ban in affected_bans:
                uow.bans.add(ban)
            uow.commit()
            return "banned", None
        license_code_credentials = (
            protection.factories.license_code_credentials_factory(license)
        )
        user = protection.factories.user_factory(
            uow.users.get_next_id(), cmd.application_id, license_code_credentials
        )
        protection.model.activate_license(license, user)
        user.record_ip_address(cmd.ip_address)
        if application.settings.use_device_authentication:
            user.register_device(cmd.hardware_id, cmd.gpu_hardware_id)
        uow.users.add(user)
        uow.licenses.add(license)
        uow.commit()
        return "success", (user.id, user.application_id)


def update_admin_settings(cmd, uow):
    with uow:
        admin_obj = uow.admin.get()
        if not admin_obj:
            raise exceptions.NotFoundException()
        admin_obj.settings = admin.model.AdminSettings(
            cmd.time_zone, cmd.date_format, cmd.time_format
        )
        uow.commit()
        return admin_obj.id


def onboard_admin(cmd, uow):
    with uow:
        admin_obj = uow.admin.get()
        if not admin_obj:
            admin_obj = admin.factories.admin_factory(uow.admin.get_next_id())
        admin.model.onboard_admin(admin_obj, cmd.inferred_settings)
        uow.admin.add(admin_obj)
        uow.commit()
        return admin_obj.id


def admin_api_adjust_user_membership_time(cmd, uow):
    with uow:
        gate_state = _lock_application_license_gate_state(uow, cmd.application_id)
        gate_frozen_at = gate_state["license_gate_frozen_at"]
        user = uow.users.get(cmd.user_id, cmd.application_id)
        if not user:
            raise exceptions.NotFoundException()
        license = None
        license_id = getattr(user, "license_id", None)
        if license_id:
            license = uow.licenses.get(license_id, cmd.application_id)
        license_frozen_at = getattr(license, "frozen_at", None)
        if gate_frozen_at is not None:
            is_active_gate_member = uow.session.execute(
                text("""
                    SELECT 1
                    FROM application_license_gate_membership
                    WHERE application_id = :application_id
                      AND gate_revision = :gate_revision
                      AND membership_id = :membership_id
                    """),
                {
                    "application_id": cmd.application_id,
                    "gate_revision": gate_state["license_gate_revision"],
                    "membership_id": user.membership.id,
                },
            ).scalar_one_or_none()
            if cmd.adjustment_delta_minutes <= 0 or not is_active_gate_member:
                raise protection.exceptions.LicenseGateAdjustmentNotAllowed()

        adjustment = protection.model.MembershipAdminApiAdjustment(
            id=uuid4(),
            application_id=user.application_id,
            membership_id=user.membership.id,
            adjustment_delta_minutes=cmd.adjustment_delta_minutes,
            occurred_at=datetime.now(UTC),
        )
        user.membership.adjust(
            adjustment,
            effective_reference_time=(
                cmd.effective_reference_time or gate_frozen_at or license_frozen_at
            ),
        )
        if (
            license_frozen_at is not None
            and not user.membership.is_frozen
            and user.membership._is_time_active_at(license_frozen_at)
        ):
            user.membership.freeze(license.id, license_frozen_at)
            protection.model.revoke_all_user_sessions(user, uow.sessions)
        uow.users.add(user)
        uow.commit()


def _application_license_gate_counts(uow, application_id, gate_revision=None):
    row = (
        uow.session.execute(
            text("""
                SELECT
                    COUNT(*) FILTER (
                        WHERE l.is_deleted = false
                    )::integer AS total_licenses_covered,
                    COUNT(*) FILTER (
                        WHERE l.is_deleted = false AND l.activated = false
                    )::integer AS unused_licenses,
                    (
                        SELECT COUNT(*)::integer
                        FROM application_license_gate_membership snapshot
                        WHERE snapshot.application_id = :application_id
                          AND (
                            CAST(:gate_revision AS uuid) IS NULL
                            OR snapshot.gate_revision = :gate_revision
                          )
                    ) AS active_licenses,
                    (
                        SELECT COUNT(*)::integer
                        FROM license individually_frozen
                        WHERE individually_frozen.application_id = :application_id
                          AND individually_frozen.is_deleted = false
                          AND individually_frozen.frozen_at IS NOT NULL
                    ) AS individually_frozen_licenses
                FROM license l
                WHERE l.application_id = :application_id
                """),
            {
                "application_id": application_id,
                "gate_revision": gate_revision,
            },
        )
        .mappings()
        .one()
    )
    return dict(row)


def _revoke_application_sessions(uow, application_id, invalid_before):
    user_ids = (
        uow.session.execute(
            text("""
                SELECT id
                FROM "user"
                WHERE application_id = :application_id
                  AND is_deleted = false
                """),
            {"application_id": application_id},
        )
        .scalars()
        .all()
    )
    uow.session.execute(
        text("""
            UPDATE membership
            SET session_invalid_before = CASE
                    WHEN session_invalid_before IS NULL
                      OR session_invalid_before < :invalid_before
                        THEN :invalid_before
                    ELSE session_invalid_before
                END,
                updated_at = now()
            WHERE application_id = :application_id
            """),
        {
            "application_id": application_id,
            "invalid_before": invalid_before,
        },
    )

    revoked = 0
    deferred = False
    try:
        for user_id in user_ids:
            for session in uow.sessions.get_active_sessions_for_user(user_id):
                uow.sessions.delete(session)
                revoked += 1
    except RedisError:
        deferred = True
    return revoked, deferred


def freeze_application_license_gate(cmd, uow):
    frozen_at = datetime.now(UTC)
    with uow:
        state = _lock_application_license_gate_state(
            uow,
            cmd.application_id,
            for_update=True,
        )
        changed = state["license_gate_frozen_at"] is None
        if changed:
            revision = uuid4()
            uow.session.execute(
                text("""
                    DELETE FROM application_license_gate_membership
                    WHERE application_id = :application_id
                    """),
                {"application_id": cmd.application_id},
            )
            uow.session.execute(
                text("""
                    UPDATE application
                    SET license_gate_frozen_at = :frozen_at,
                        license_gate_updated_at = :frozen_at,
                        license_gate_revision = :revision,
                        updated_at = now()
                    WHERE id = :application_id
                    """),
                {
                    "application_id": cmd.application_id,
                    "frozen_at": frozen_at,
                    "revision": revision,
                },
            )
            uow.session.execute(
                text("""
                    INSERT INTO application_license_gate_membership (
                        application_id,
                        membership_id,
                        user_id,
                        license_id,
                        gate_revision,
                        was_lifetime,
                        active_until_at_freeze
                    )
                    SELECT
                        m.application_id,
                        m.id,
                        m.user_id,
                        activation.license_id,
                        :revision,
                        m.is_lifetime,
                        m.active_until
                    FROM membership m
                    JOIN "user" u
                      ON u.application_id = m.application_id
                     AND u.id = m.user_id
                     AND u.is_deleted = false
                    JOIN LATERAL (
                        SELECT mla.license_id
                        FROM membership_license_adjustment mla
                        JOIN membership_adjustment ma
                          ON ma.application_id = mla.application_id
                         AND ma.id = mla.id
                        JOIN license l
                          ON l.application_id = mla.application_id
                         AND l.id = mla.license_id
                        WHERE mla.application_id = m.application_id
                          AND mla.membership_id = m.id
                          AND mla.revoked_at IS NULL
                          AND l.activated = true
                          AND l.is_deleted = false
                          AND l.is_banned = false
                        ORDER BY ma.occurred_at DESC
                        LIMIT 1
                    ) activation ON true
                    WHERE m.application_id = :application_id
                      AND m.frozen_at IS NULL
                      AND (
                        m.is_lifetime = true
                        OR m.active_until > :frozen_at
                      )
                    """),
                {
                    "application_id": cmd.application_id,
                    "frozen_at": frozen_at,
                    "revision": revision,
                },
            )
        else:
            frozen_at = state["license_gate_frozen_at"]
            revision = state["license_gate_revision"]

        session_invalid_before = datetime.now(UTC)
        sessions_revoked, session_revocation_deferred = _revoke_application_sessions(
            uow, cmd.application_id, session_invalid_before
        )
        counts = _application_license_gate_counts(
            uow,
            cmd.application_id,
            revision,
        )
        uow.commit()

    result = {
        "application_id": cmd.application_id,
        "frozen": True,
        "frozen_at": frozen_at,
        "updated_at": frozen_at if changed else state["license_gate_updated_at"],
        "revision": revision,
        "changed": changed,
        "sessions_revoked": sessions_revoked,
        "session_revocation_deferred": session_revocation_deferred,
        **counts,
    }
    _emit_license_state_change(
        "application_license_gate_frozen",
        cmd.application_id,
        metadata={
            "revision": str(revision),
            "changed": changed,
            **counts,
            "sessions_revoked": sessions_revoked,
            "session_revocation_deferred": session_revocation_deferred,
        },
    )
    return result


def unfreeze_application_license_gate(cmd, uow):
    unfrozen_at = datetime.now(UTC)
    with uow:
        state = _lock_application_license_gate_state(
            uow,
            cmd.application_id,
            for_update=True,
        )
        frozen_at = state["license_gate_frozen_at"]
        revision = state["license_gate_revision"]
        if frozen_at is None:
            counts = _application_license_gate_counts(
                uow,
                cmd.application_id,
            )
            return {
                "application_id": cmd.application_id,
                "frozen": False,
                "frozen_at": None,
                "updated_at": state["license_gate_updated_at"],
                "revision": revision,
                "changed": False,
                "frozen_duration_seconds": 0,
                "finite_memberships_extended": 0,
                "lifetime_memberships_skipped": 0,
                "unused_licenses_adjusted": 0,
                **counts,
            }

        cohort_counts = (
            uow.session.execute(
                text("""
                    SELECT
                        COUNT(*) FILTER (
                            WHERE was_lifetime = false
                        )::integer AS finite_memberships_extended,
                        COUNT(*) FILTER (
                            WHERE was_lifetime = true
                        )::integer AS lifetime_memberships_skipped
                    FROM application_license_gate_membership
                    WHERE application_id = :application_id
                      AND gate_revision = :gate_revision
                    """),
                {
                    "application_id": cmd.application_id,
                    "gate_revision": revision,
                },
            )
            .mappings()
            .one()
        )
        counts = _application_license_gate_counts(
            uow,
            cmd.application_id,
            revision,
        )
        update_result = uow.session.execute(
            text("""
                UPDATE membership m
                SET active_until = m.active_until + (:unfrozen_at - :frozen_at),
                    updated_at = now()
                FROM application_license_gate_membership snapshot
                WHERE snapshot.application_id = :application_id
                  AND snapshot.gate_revision = :gate_revision
                  AND snapshot.was_lifetime = false
                  AND m.application_id = snapshot.application_id
                  AND m.id = snapshot.membership_id
                """),
            {
                "application_id": cmd.application_id,
                "gate_revision": revision,
                "frozen_at": frozen_at,
                "unfrozen_at": unfrozen_at,
            },
        )
        uow.session.execute(
            text("""
                UPDATE membership
                SET session_invalid_before = CASE
                        WHEN session_invalid_before IS NULL
                          OR session_invalid_before < :unfrozen_at
                            THEN :unfrozen_at
                        ELSE session_invalid_before
                    END,
                    updated_at = now()
                WHERE application_id = :application_id
                """),
            {
                "application_id": cmd.application_id,
                "unfrozen_at": unfrozen_at,
            },
        )
        uow.session.execute(
            text("""
                UPDATE application
                SET license_gate_frozen_at = NULL,
                    license_gate_updated_at = :unfrozen_at,
                    updated_at = now()
                WHERE id = :application_id
                  AND license_gate_revision = :gate_revision
                """),
            {
                "application_id": cmd.application_id,
                "gate_revision": revision,
                "unfrozen_at": unfrozen_at,
            },
        )
        uow.session.execute(
            text("""
                DELETE FROM application_license_gate_membership
                WHERE application_id = :application_id
                  AND gate_revision = :gate_revision
                """),
            {
                "application_id": cmd.application_id,
                "gate_revision": revision,
            },
        )
        uow.commit()

    frozen_duration_seconds = max(
        0,
        int((unfrozen_at - frozen_at).total_seconds()),
    )
    result = {
        "application_id": cmd.application_id,
        "frozen": False,
        "frozen_at": None,
        "updated_at": unfrozen_at,
        "revision": revision,
        "changed": True,
        "frozen_duration_seconds": frozen_duration_seconds,
        "finite_memberships_extended": update_result.rowcount or 0,
        "lifetime_memberships_skipped": (
            cohort_counts["lifetime_memberships_skipped"] or 0
        ),
        "unused_licenses_adjusted": 0,
        **counts,
    }
    _emit_license_state_change(
        "application_license_gate_unfrozen",
        cmd.application_id,
        metadata={
            "revision": str(revision),
            "frozen_duration_seconds": frozen_duration_seconds,
            "finite_memberships_extended": result["finite_memberships_extended"],
            "lifetime_memberships_skipped": result["lifetime_memberships_skipped"],
            "unused_licenses_adjusted": 0,
        },
    )
    return result


def add_time_to_frozen_application_licenses(cmd, uow):
    occurred_at = datetime.now(UTC)
    normalized_reason = (cmd.reason or "").strip() or None
    with uow:
        state = _lock_application_license_gate_state(
            uow,
            cmd.application_id,
            for_update=True,
        )
        existing = (
            uow.session.execute(
                text("""
                    SELECT
                        gate_revision,
                        minutes,
                        reason,
                        finite_memberships_extended,
                        lifetime_memberships_skipped,
                        created_at
                    FROM application_license_gate_adjustment
                    WHERE application_id = :application_id
                      AND id = :operation_id
                    """),
                {
                    "application_id": cmd.application_id,
                    "operation_id": cmd.operation_id,
                },
            )
            .mappings()
            .one_or_none()
        )
        if existing:
            if (
                existing["minutes"] != cmd.minutes
                or existing["reason"] != normalized_reason
            ):
                raise protection.exceptions.LicenseGateOperationConflict()
            return {
                "application_id": cmd.application_id,
                "operation_id": cmd.operation_id,
                "revision": existing["gate_revision"],
                "minutes": existing["minutes"],
                "reason": existing["reason"],
                "finite_memberships_extended": existing["finite_memberships_extended"],
                "lifetime_memberships_skipped": existing[
                    "lifetime_memberships_skipped"
                ],
                "unused_licenses_adjusted": 0,
                "idempotent_replay": True,
                "created_at": existing["created_at"],
            }

        frozen_at = state["license_gate_frozen_at"]
        revision = state["license_gate_revision"]
        if frozen_at is None or revision is None:
            raise protection.exceptions.LicenseGateNotFrozen()
        if cmd.minutes <= 0:
            raise protection.exceptions.LicenseGateAdjustmentNotAllowed()

        snapshots = (
            uow.session.execute(
                text("""
                    SELECT membership_id, was_lifetime
                    FROM application_license_gate_membership
                    WHERE application_id = :application_id
                      AND gate_revision = :gate_revision
                    ORDER BY membership_id
                    """),
                {
                    "application_id": cmd.application_id,
                    "gate_revision": revision,
                },
            )
            .mappings()
            .all()
        )
        finite_membership_ids = [
            row["membership_id"] for row in snapshots if not row["was_lifetime"]
        ]
        lifetime_memberships_skipped = sum(
            1 for row in snapshots if row["was_lifetime"]
        )

        adjustment_rows = [
            {
                "id": uuid4(),
                "application_id": cmd.application_id,
                "membership_id": membership_id,
                "occurred_at": occurred_at,
                "minutes": cmd.minutes,
                "reason": normalized_reason,
            }
            for membership_id in finite_membership_ids
        ]
        if adjustment_rows:
            update_result = uow.session.execute(
                text("""
                    UPDATE membership m
                    SET active_until = m.active_until
                            + make_interval(mins => CAST(:minutes AS integer)),
                        updated_at = now()
                    FROM application_license_gate_membership snapshot
                    WHERE snapshot.application_id = :application_id
                      AND snapshot.gate_revision = :gate_revision
                      AND snapshot.was_lifetime = false
                      AND m.application_id = snapshot.application_id
                      AND m.id = snapshot.membership_id
                    """),
                {
                    "application_id": cmd.application_id,
                    "gate_revision": revision,
                    "minutes": cmd.minutes,
                },
            )
            uow.session.execute(
                text("""
                    INSERT INTO membership_adjustment (
                        id,
                        membership_id,
                        application_id,
                        type,
                        occurred_at,
                        minutes,
                        grants_lifetime_access,
                        revokes_lifetime_access
                    )
                    VALUES (
                        :id,
                        :membership_id,
                        :application_id,
                        'bulk',
                        :occurred_at,
                        :minutes,
                        false,
                        false
                    )
                    """),
                adjustment_rows,
            )
            uow.session.execute(
                text("""
                    INSERT INTO membership_admin_bulk_adjustment (
                        id,
                        membership_id,
                        application_id,
                        adjustment_delta_minutes,
                        set_lifetime,
                        remove_lifetime,
                        reason
                    )
                    VALUES (
                        :id,
                        :membership_id,
                        :application_id,
                        :minutes,
                        false,
                        false,
                        :reason
                    )
                    """),
                adjustment_rows,
            )
            finite_memberships_extended = update_result.rowcount or 0
        else:
            finite_memberships_extended = 0

        uow.session.execute(
            text("""
                INSERT INTO application_license_gate_adjustment (
                    application_id,
                    id,
                    gate_revision,
                    minutes,
                    reason,
                    finite_memberships_extended,
                    lifetime_memberships_skipped,
                    created_at
                )
                VALUES (
                    :application_id,
                    :operation_id,
                    :gate_revision,
                    :minutes,
                    :reason,
                    :finite_memberships_extended,
                    :lifetime_memberships_skipped,
                    :created_at
                )
                """),
            {
                "application_id": cmd.application_id,
                "operation_id": cmd.operation_id,
                "gate_revision": revision,
                "minutes": cmd.minutes,
                "reason": normalized_reason,
                "finite_memberships_extended": finite_memberships_extended,
                "lifetime_memberships_skipped": lifetime_memberships_skipped,
                "created_at": occurred_at,
            },
        )
        uow.commit()

    result = {
        "application_id": cmd.application_id,
        "operation_id": cmd.operation_id,
        "revision": revision,
        "minutes": cmd.minutes,
        "reason": normalized_reason,
        "finite_memberships_extended": finite_memberships_extended,
        "lifetime_memberships_skipped": lifetime_memberships_skipped,
        "unused_licenses_adjusted": 0,
        "idempotent_replay": False,
        "created_at": occurred_at,
    }
    _emit_license_state_change(
        "application_license_gate_time_added",
        cmd.application_id,
        metadata={
            "operation_id": str(cmd.operation_id),
            "revision": str(revision),
            "minutes": cmd.minutes,
            "finite_memberships_extended": finite_memberships_extended,
            "lifetime_memberships_skipped": lifetime_memberships_skipped,
            "unused_licenses_adjusted": 0,
        },
    )
    return result


def bulk_adjust_memberships(cmd, uow):
    with uow:
        gate_state = _lock_application_license_gate_state(uow, cmd.application_id)
        gate_frozen_at = gate_state["license_gate_frozen_at"]
        users = uow.users.get_by_ids(cmd.user_ids, cmd.application_id)
        if len(users) != len(cmd.user_ids):
            raise exceptions.NotFoundException()
        if gate_frozen_at is not None:
            if (
                cmd.adjustment_delta_minutes is None
                or cmd.adjustment_delta_minutes <= 0
                or cmd.set_lifetime
                or cmd.remove_lifetime
            ):
                raise protection.exceptions.LicenseGateAdjustmentNotAllowed()
            allowed_membership_ids = set(
                uow.session.execute(
                    text("""
                        SELECT membership_id
                        FROM application_license_gate_membership
                        WHERE application_id = :application_id
                          AND gate_revision = :gate_revision
                        """),
                    {
                        "application_id": cmd.application_id,
                        "gate_revision": gate_state["license_gate_revision"],
                    },
                ).scalars()
            )
            if any(user.membership.id not in allowed_membership_ids for user in users):
                raise protection.exceptions.LicenseGateAdjustmentNotAllowed()
        adjustments = protection.model.bulk_adjust_memberships(
            users,
            cmd.adjustment_delta_minutes,
            cmd.set_lifetime,
            cmd.remove_lifetime,
            cmd.reason,
            effective_reference_time=gate_frozen_at,
        )
        for user in users:
            uow.users.add(user)
        uow.commit()
        return [
            (adjustment.id, adjustment.application_id) for adjustment in adjustments
        ]


def bulk_delete_users(cmd, uow):
    with uow:
        users = uow.users.get_by_ids(cmd.user_ids, cmd.application_id)
        if len(users) != len(cmd.user_ids):
            raise exceptions.NotFoundException()
        if any(
            isinstance(user.credentials, protection.model.LicenseCodeCredentials)
            for user in users
        ):
            raise exceptions.LicenseUserDeletionNotAllowed()
        for user in users:
            protection.model.revoke_all_user_sessions(user, uow.sessions)
            user.is_deleted = True
            user.anonymize_credentials()
            uow.users.add(user)
        uow.commit()
        return [(user.id, user.application_id) for user in users]


def bulk_set_user_variable(cmd, uow):
    with uow:
        users = uow.users.get_by_ids(cmd.user_ids, cmd.application_id)
        if len(users) != len(cmd.user_ids):
            raise exceptions.NotFoundException()
        affected = []
        for user in users:
            existing = uow.user_variables.get_by_name(
                cmd.name, user.id, cmd.application_id
            )
            if existing:
                existing.value = cmd.value
                uow.user_variables.add(existing)
                affected.append((existing.id, existing.application_id))
            else:
                variable = protection.model.UserVariable(
                    id=uow.user_variables.get_next_id(),
                    application_id=cmd.application_id,
                    user_id=user.id,
                    name=cmd.name,
                    value=cmd.value,
                )
                uow.user_variables.add(variable)
                affected.append((variable.id, variable.application_id))
        uow.commit()
        return affected


def bulk_delete_user_variable(cmd, uow):
    with uow:
        users = uow.users.get_by_ids(cmd.user_ids, cmd.application_id)
        if len(users) != len(cmd.user_ids):
            raise exceptions.NotFoundException()
        affected = []
        for user in users:
            existing = uow.user_variables.get_by_name(
                cmd.name, user.id, cmd.application_id
            )
            if existing:
                uow.user_variables.delete(existing)
                affected.append((existing.id, existing.application_id))
        uow.commit()
        return affected


def create_file(cmd, uow):
    with uow:
        app = uow.applications.get(cmd.application_id)
        if not app:
            raise exceptions.NotFoundException()
        file_by_name = uow.files.get_by_name(cmd.name, cmd.application_id)
        if file_by_name:
            raise exceptions.FilenameAlreadyTaken()
        obj = protection.factories.file_factory(
            uow.files.get_next_id(),
            cmd.application_id,
            cmd.name,
            cmd.mime_type,
            cmd.is_public,
            cmd.original_filename,
            cmd.store_encrypted,
            cmd.source,
        )
        uow.files.add(obj)
        uow.commit()
        return obj.id


def update_file(cmd, uow):
    with uow:
        file_obj = uow.files.get(cmd.file_id, cmd.application_id)
        if not file_obj:
            raise exceptions.NotFoundException()
        file_by_name = uow.files.get_by_name(cmd.name, cmd.application_id)
        if file_by_name and file_by_name.id != file_obj.id:
            raise exceptions.FilenameAlreadyTaken()
        file_obj.name = cmd.name
        file_obj.is_public = cmd.is_public
        file_obj.store_encrypted = cmd.store_encrypted
        file_obj.source = cmd.source
        if cmd.new_file:
            if cmd.rotate_file_id:
                file_obj.id = uow.files.get_next_id()
            file_obj.mime_type = cmd.new_file.new_mime_type
            file_obj.original_filename = cmd.new_file.new_original_filename
            file_obj.mark_pending()
        uow.files.add(file_obj)
        uow.commit()
        return file_obj.id, file_obj.application_id


def process_file(cmd, uow, file_storage, file_crypto):
    with uow:
        app = uow.applications.get(cmd.application_id)
        if not app:
            raise exceptions.NotFoundException()
        file_obj = uow.files.get(cmd.file_id, cmd.application_id)
        if not file_obj:
            raise exceptions.NotFoundException()
        if cmd.temp_file_path:
            old_storage_path = file_obj.storage_path
            file_obj.mark_processing()
            uow.files.add(file_obj)
            uow.commit()
            try:
                protection.model.store_file_from_temp(
                    file_obj, file_storage, cmd.temp_file_path
                )
                uow.files.add(file_obj)
                uow.commit()
                if old_storage_path:
                    file_storage.delete(old_storage_path)
            except Exception:
                file_obj.mark_failed()
                uow.files.add(file_obj)
                uow.commit()
                raise
        if (
            file_obj.store_encrypted
            and file_obj.storage_status == protection.model.StorageStatus.STORED_PLAIN
        ):
            file_obj.mark_processing()
            uow.files.add(file_obj)
            uow.commit()
            try:
                file_obj = protection.model.encrypt_file(
                    file_obj, app.keys, file_storage, file_crypto
                )
                uow.files.add(file_obj)
                uow.commit()
            except Exception:
                file_obj.mark_failed()
                uow.files.add(file_obj)
                uow.commit()
                raise
        if (
            not file_obj.store_encrypted
            and file_obj.storage_status
            == protection.model.StorageStatus.STORED_ENCRYPTED
        ):
            file_obj.mark_processing()
            uow.files.add(file_obj)
            uow.commit()
            try:
                file_obj = protection.model.decrypt_file(
                    file_obj, app.keys, file_storage, file_crypto
                )
                uow.files.add(file_obj)
                uow.commit()
            except Exception:
                file_obj.mark_failed()
                uow.files.add(file_obj)
                uow.commit()
                raise
        return file_obj.id


def delete_file(cmd, uow, file_storage):
    with uow:
        file_obj = uow.files.get(cmd.file_id, cmd.application_id)
        if not file_obj:
            raise exceptions.NotFoundException()
        if file_obj.storage_path:
            file_storage.delete(file_obj.storage_path)
        uow.files.delete(file_obj)
        uow.commit()
        return


def create_ban(cmd, uow):
    with uow:
        application = uow.applications.get(cmd.application_id)
        if not application:
            raise exceptions.NotFoundException()
        existing_ban = uow.bans.get_by_type_and_identifier(
            cmd.application_id, cmd.type, cmd.identifier
        )
        if existing_ban:
            raise exceptions.BanAlreadyExists()
        if cmd.type == protection.model.BanType.IP_ADDRESS:
            ban = protection.model.ban_ip_address(
                cmd.application_id,
                cmd.identifier,
                cmd.reason,
                protection.model.DecidedBy.ADMIN,
            )
        elif cmd.type == protection.model.BanType.HARDWARE_ID:
            ban = protection.model.ban_hardware_id(
                cmd.application_id,
                cmd.identifier,
                cmd.reason,
                protection.model.DecidedBy.ADMIN,
            )
        else:
            raise exceptions.InvalidBanType()
        uow.bans.add(ban)
        uow.commit()
        return ban.id


def ban_user(cmd, uow):
    with uow:
        application = uow.applications.get(cmd.application_id)
        if not application:
            raise exceptions.NotFoundException()
        user = uow.users.get(cmd.user_id, cmd.application_id)
        if not user:
            raise exceptions.NotFoundException()
        ban = uow.bans.get_by_type_and_identifier(
            cmd.application_id, protection.model.BanType.USER, str(cmd.user_id)
        )
        if not ban:
            bans = protection.model.ban_user(
                user,
                cmd.reason,
                protection.model.DecidedBy.ADMIN,
                uow.sessions,
                uow.bans,
            )
        else:
            bans = protection.model.reban_user(
                ban,
                user,
                cmd.reason,
                protection.model.DecidedBy.ADMIN,
                uow.sessions,
                uow.bans,
            )
        for ban in bans:
            uow.bans.add(ban)
        uow.commit()
        return [ban.id for ban in bans]


def report(cmd, uow):
    with uow:
        ban = uow.bans.get(cmd.ban_id, cmd.application_id)
        if not ban:
            raise exceptions.NotFoundException()
        ban.report(cmd.reason, protection.model.DecidedBy.ADMIN)
        uow.bans.add(ban)
        uow.commit()
        return ban.id


def unban(cmd, uow):
    with uow:
        ban = uow.bans.get(cmd.ban_id, cmd.application_id)
        if not ban:
            raise exceptions.NotFoundException()
        ban.unban(cmd.reason, protection.model.DecidedBy.ADMIN)
        uow.bans.add(ban)
        uow.commit()
        return ban.id


def delete_ban(cmd, uow):
    with uow:
        ban = uow.bans.get(cmd.ban_id, cmd.application_id)
        if not ban:
            raise exceptions.NotFoundException()
        ban.is_deleted = True
        uow.bans.add(ban)
        uow.commit()
        return


def bulk_delete_bans(cmd, uow):
    with uow:
        bans = uow.bans.get_by_ids(cmd.ban_ids, cmd.application_id)
        if len(bans) != len(cmd.ban_ids):
            raise exceptions.NotFoundException()
        for ban in bans:
            ban.is_deleted = True
            uow.bans.add(ban)
        uow.commit()
        return [(ban.id, ban.application_id) for ban in bans]


def login(cmd, uow, password_hasher):
    with uow:
        application = uow.applications.get(cmd.application_id)
        if not application:
            raise exceptions.NotFoundException()
        user = uow.users.get_by_credentials(cmd.credentials, cmd.application_id)
        if not user:
            raise exceptions.InvalidCredentials()
        if isinstance(user.credentials, protection.model.UsernamePasswordCredentials):
            if not password_hasher.check_password(
                cmd.credentials.password, user.credentials.password
            ):
                raise exceptions.InvalidCredentials()
        user.record_ip_address(cmd.ip_address)
        uow.commit()
    with uow:
        application = uow.applications.get(cmd.application_id)
        _lock_application_license_gate(uow, cmd.application_id)
        user = uow.users.get(user.id, cmd.application_id)
        _raise_if_user_license_access_denied(uow, user)
        if _is_whitelisted(
            uow,
            cmd.application_id,
            (
                (protection.model.BanType.IP_ADDRESS.value, cmd.ip_address),
                (protection.model.BanType.HARDWARE_ID.value, cmd.hardware_id),
                (protection.model.BanType.USER.value, user.id),
                (
                    protection.model.BanType.LICENSE.value,
                    getattr(user, "license_id", None),
                ),
            ),
        ):
            status, affected_bans = "not_banned", []
        else:
            status, affected_bans = (
                protection.model.check_and_cross_ban_all_identifiers_in_request(
                    cmd.application_id,
                    cmd.ip_address,
                    cmd.hardware_id,
                    user,
                    None,
                    uow.sessions,
                    uow.bans,
                    "during login",
                )
            )
        if status == "banned":
            for ban in affected_bans:
                uow.bans.add(ban)
            uow.commit()
            return "banned", None
        session = protection.model.login(
            application,
            user,
            cmd.duration_in_seconds,
            cmd.ip_address,
            cmd.user_agent,
            cmd.auth_method,
            cmd.hardware_id,
            cmd.gpu_hardware_id,
            uow.sessions,
        )
        uow.sessions.add(session)
        uow.commit()
        return "success", session.session_token


def logout(cmd, uow):
    with uow:
        protection.model.logout(cmd.session_token, uow.sessions)
        uow.commit()


def rotate_session(cmd, uow):
    with uow:
        _lock_application_license_gate(uow, cmd.application_id)
        session = uow.sessions.get(cmd.session_token)
        if not session or session.application_id != cmd.application_id:
            raise protection.exceptions.InvalidSessionToken()
        user = uow.users.get(session.user_id, session.application_id)
        if not user:
            raise protection.exceptions.InvalidSessionToken()
        _raise_if_user_license_access_denied(uow, user)
        replacement = protection.model.rotate_session(
            session,
            user,
            cmd.duration_in_seconds,
        )
        uow.sessions.add(replacement)
        uow.commit()
        return replacement.session_token


def record_ip_address(cmd, uow):
    with uow:
        user = uow.users.get(cmd.user_id, cmd.application_id)
        if not user:
            raise exceptions.NotFoundException()
        user.record_ip_address(cmd.ip_address)
        uow.commit()
        return


def reset_devices(cmd, uow, password_hasher):
    with uow:
        application = uow.applications.get(cmd.application_id)
        if not application:
            raise exceptions.NotFoundException()
        user = uow.users.get_by_credentials(cmd.credentials, cmd.application_id)
        if not user:
            raise exceptions.InvalidCredentials()
        if isinstance(user.credentials, protection.model.UsernamePasswordCredentials):
            if not password_hasher.check_password(
                cmd.credentials.password, user.credentials.password
            ):
                raise exceptions.InvalidCredentials()
        devices_to_remove = list(user.registered_devices)
        for device in devices_to_remove:
            user.unregister_device(device.id, uow.sessions)
        uow.users.add(user)
        uow.commit()
        return


def identify_application(cmd, uow):
    with uow:
        application = uow.applications.get_by_api_key(cmd.api_key)
        if not application:
            raise exceptions.NotFoundException()
        return application


def verify_request_signature(cmd, uow, signature_provider, nonce_manager):
    with uow:
        return protection.model.verify_request_signature(
            cmd.identified_application,
            cmd.signature_data,
            cmd.canonical_request,
            signature_provider,
            nonce_manager,
        )


def generate_response_signature(cmd, uow, signature_provider):
    with uow:
        return protection.model.generate_response_signature(
            cmd.authenticated_application, cmd.canonical_response, signature_provider
        )


def authenticate_application(cmd, uow):
    with uow:
        return protection.model.authenticate_application(
            cmd.identified_application, cmd.api_secret
        )


def authenticate_user(cmd, uow):
    with uow:
        _lock_application_license_gate(uow, cmd.authenticated_application.id)
        try:
            session = protection.model.authenticate_user(
                cmd.authenticated_application, cmd.session_token, uow.sessions
            )
        except protection.exceptions.SessionExpired:
            session = uow.sessions.get(cmd.session_token)
            if session:
                uow.sessions.delete(session)
                uow.commit()
            raise
    with uow:
        _lock_application_license_gate(uow, cmd.authenticated_application.id)
        session = uow.sessions.get(cmd.session_token)
        if not session:
            raise protection.exceptions.InvalidSessionToken()
        user = uow.users.get(session.user_id, session.application_id)
        if not user:
            uow.sessions.delete(session)
            uow.commit()
            raise protection.exceptions.InvalidSessionToken()
        _raise_if_user_license_access_denied(uow, user)
        if user.membership.is_frozen:
            uow.sessions.delete(session)
            uow.commit()
            raise protection.exceptions.FrozenMembership()
        if not user.membership.is_active:
            uow.sessions.delete(session)
            uow.commit()
            raise protection.exceptions.InactiveMembership()
        if user.membership.invalidates_session_issued_at(session.issued_at):
            uow.sessions.delete(session)
            uow.commit()
            raise protection.exceptions.InvalidSessionToken()
        if _is_whitelisted(
            uow,
            session.application_id,
            (
                (protection.model.BanType.IP_ADDRESS.value, cmd.ip_address),
                (protection.model.BanType.USER.value, user.id),
                (
                    protection.model.BanType.LICENSE.value,
                    getattr(user, "license_id", None),
                ),
            ),
        ):
            status, affected_bans = "not_banned", []
        else:
            status, affected_bans = (
                protection.model.check_and_cross_ban_all_identifiers_in_request(
                    session.application_id,
                    cmd.ip_address,
                    None,
                    user,
                    None,
                    uow.sessions,
                    uow.bans,
                    "during user authentication",
                )
            )
        if status == "banned":
            for ban in affected_bans:
                uow.bans.add(ban)
            uow.commit()
            return "banned", None
        seen_at = datetime.now(UTC)
        if not uow.sessions.touch_presence(session.session_token, seen_at):
            raise protection.exceptions.InvalidSessionToken()
        session.record_seen(seen_at)
        return "success", session


def check_anonymous_ip_ban(cmd, uow):
    with uow:
        application = uow.applications.get(cmd.application_id)
        if not application:
            raise exceptions.NotFoundException()
        bans = uow.bans.get_by_type_and_identifier(
            cmd.application_id, protection.model.BanType.IP_ADDRESS, cmd.ip_address
        )
        is_banned = bool(bans) and not _is_whitelisted(
            uow,
            cmd.application_id,
            ((protection.model.BanType.IP_ADDRESS.value, cmd.ip_address),),
        )
        return is_banned


def set_user_variable(cmd, uow):
    with uow:
        user = uow.users.get(cmd.user_id, cmd.application_id)
        if not user:
            raise exceptions.NotFoundException()
        existing = uow.user_variables.get_by_name(
            cmd.name, cmd.user_id, cmd.application_id
        )
        if existing:
            existing.value = cmd.value
            uow.user_variables.add(existing)
            uow.commit()
            return existing.id, existing.application_id
        else:
            user_variable = protection.model.UserVariable(
                id=uow.user_variables.get_next_id(),
                application_id=cmd.application_id,
                user_id=cmd.user_id,
                name=cmd.name,
                value=cmd.value,
            )
            uow.user_variables.add(user_variable)
            uow.commit()
            return user_variable.id, user_variable.application_id
