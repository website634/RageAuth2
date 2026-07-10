from datetime import UTC, datetime
from uuid import uuid4
from sqlalchemy import text
from authgate.domain import admin, protection
from authgate.domain.protection import license_codes
from . import exceptions, interfaces, unit_of_work


def _is_whitelisted(uow, application_id, identifiers):
    for identifier_type, identifier in identifiers:
        if not identifier:
            continue
        row = (
            uow.session.execute(
                text(
                    """
                    SELECT 1
                    FROM whitelist_entry
                    WHERE application_id = :application_id
                      AND type = :type
                      AND identifier = :identifier
                      AND is_active = true
                    LIMIT 1
                    """
                ),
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
                text(
                    """
                    UPDATE license
                    SET license_type_id = :license_type_id
                    WHERE application_id = :application_id AND id = :id
                    """
                ),
                {
                    "application_id": cmd.application_id,
                    "id": obj.id,
                    "license_type_id": cmd.license_type_id,
                },
            )
        uow.commit()
        return obj.id


def update_license(cmd, uow):
    with uow:
        obj = uow.licenses.get(cmd.id, cmd.application_id)
        if not obj:
            raise exceptions.NotFoundException()
        if obj.activated:
            raise exceptions.ActivatedLicenseImmutable()
        license_by_code = uow.licenses.get_by_code(cmd.code, cmd.application_id)
        if license_by_code and license_by_code.id != obj.id:
            raise exceptions.LicenseCodeTaken()
        obj.code = cmd.code
        obj.limited_to_minutes = cmd.limited_to_minutes
        obj.is_credentials_license = cmd.is_credentials_license
        uow.licenses.add(obj)
        uow.session.execute(
            text(
                """
                UPDATE license
                SET license_type_id = :license_type_id
                WHERE application_id = :application_id AND id = :id
                """
            ),
            {
                "application_id": cmd.application_id,
                "id": cmd.id,
                "license_type_id": cmd.license_type_id,
            },
        )
        uow.commit()
        return obj.id, obj.application_id


def delete_license(cmd, uow):
    with uow:
        obj = uow.licenses.get(cmd.id, cmd.application_id)
        if not obj:
            raise exceptions.NotFoundException()
        if obj.activated and cmd.revoke_granted_time:
            user = uow.users.get_by_license_id(obj.id, cmd.application_id)
            if user:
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
        return


def bulk_delete_licenses(cmd, uow):
    with uow:
        licenses = uow.licenses.get_by_ids(cmd.license_ids, cmd.application_id)
        if len(licenses) != len(cmd.license_ids):
            raise exceptions.NotFoundException()
        for license in licenses:
            if license.activated and cmd.revoke_granted_time:
                user = uow.users.get_by_license_id(license.id, cmd.application_id)
                if user:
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
        return [(license.id, license.application_id) for license in licenses]


def generate_licenses_in_bulk(cmd, uow):
    with uow:
        app = uow.applications.get(cmd.application_id)
        if not app:
            raise exceptions.NotFoundException()
        existing_codes = (
            uow.session.execute(
                text(
                    """
                    SELECT code
                    FROM license
                    WHERE application_id = :application_id
                    """
                ),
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
        if cmd.license_type_id:
            uow.session.flush()
            for license_id in generated_ids:
                uow.session.execute(
                    text(
                        """
                        UPDATE license
                        SET license_type_id = :license_type_id
                        WHERE application_id = :application_id AND id = :id
                        """
                    ),
                    {
                        "application_id": cmd.application_id,
                        "id": license_id,
                        "license_type_id": cmd.license_type_id,
                    },
                )
        uow.commit()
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
        user = uow.users.get(user_id, cmd.application_id)
        license = uow.licenses.get_by_code(cmd.code, cmd.application_id)
        if not license:
            raise exceptions.LicenseCodeInvalid()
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
        user = uow.users.get(cmd.user_id, cmd.application_id)
        if not user:
            raise exceptions.NotFoundException()
        license = uow.licenses.get(cmd.license_id, cmd.application_id)
        if not license:
            raise exceptions.NotFoundException()
        protection.model.activate_license(license, user)
        uow.commit()


def sign_up_with_license_code(cmd, uow):
    with uow:
        application = uow.applications.get(cmd.application_id)
        if not application:
            raise exceptions.NotFoundException()
        if application.settings.use_device_authentication:
            if not cmd.hardware_id:
                raise exceptions.InvalidCredentials()
        license = uow.licenses.get_by_code(cmd.code, cmd.application_id)
        if not license:
            raise exceptions.LicenseCodeInvalid()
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
        user = uow.users.get(cmd.user_id, cmd.application_id)
        if not user:
            raise exceptions.NotFoundException()
        from datetime import UTC, datetime

        adjustment = protection.model.MembershipAdminApiAdjustment(
            id=uuid4(),
            application_id=user.application_id,
            membership_id=user.membership.id,
            adjustment_delta_minutes=cmd.adjustment_delta_minutes,
            occurred_at=datetime.now(UTC),
        )
        user.membership.adjust(adjustment)
        uow.users.add(user)
        uow.commit()


def bulk_adjust_memberships(cmd, uow):
    with uow:
        users = uow.users.get_by_ids(cmd.user_ids, cmd.application_id)
        if len(users) != len(cmd.user_ids):
            raise exceptions.NotFoundException()
        adjustments = protection.model.bulk_adjust_memberships(
            users,
            cmd.adjustment_delta_minutes,
            cmd.set_lifetime,
            cmd.remove_lifetime,
            cmd.reason,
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
        user = uow.users.get(user.id, cmd.application_id)
        if _is_whitelisted(
            uow,
            cmd.application_id,
            (
                (protection.model.BanType.IP_ADDRESS.value, cmd.ip_address),
                (protection.model.BanType.HARDWARE_ID.value, cmd.hardware_id),
                (protection.model.BanType.USER.value, user.id),
                (protection.model.BanType.LICENSE.value, getattr(user, "license_id", None)),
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
        session = uow.sessions.get(cmd.session_token)
        if not session:
            raise protection.exceptions.InvalidSessionToken()
        user = uow.users.get(session.user_id, session.application_id)
        if _is_whitelisted(
            uow,
            session.application_id,
            (
                (protection.model.BanType.IP_ADDRESS.value, cmd.ip_address),
                (protection.model.BanType.USER.value, user.id),
                (protection.model.BanType.LICENSE.value, getattr(user, "license_id", None)),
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
