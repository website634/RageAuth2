import base64
from uuid import UUID
from sqlalchemy import text
from authgate import config
from authgate.adapters import unit_of_work
from authgate.adapters.key_crypto import CryptographyKeyCrypto
from authgate.service_layer import view_calculators

_request_signing_key_crypto = CryptographyKeyCrypto(
    config.REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64
)
_response_signing_key_crypto = CryptographyKeyCrypto(
    config.RESPONSE_SIGNING_KEY_CRYPTO_MASTER_KEY_B64
)
_file_encryption_key_crypto = CryptographyKeyCrypto(config.FILE_CRYPTO_MASTER_KEY_B64)


def get_admin_settings(uow):
    with uow:
        result = (
            uow.session.execute(
                text("SELECT time_zone, date_format, time_format FROM admin LIMIT 1")
            )
            .mappings()
            .one_or_none()
        )
    if not result:
        return
    return dict(result)


def is_admin_onboarded(uow):
    with uow:
        result = uow.session.execute(
            text("SELECT is_onboarded FROM admin LIMIT 1")
        ).scalar_one_or_none()
        if result is None:
            result = False
    return result


def get_application(id, uow):
    with uow:
        result = (
            uow.session.execute(
                text(
                    "SELECT id, name, api_key, api_secret, admin_api_key, allow_anonymous_access, enable_token_auth, enable_request_signing, enable_response_signing, enable_legacy_auth, use_device_authentication, files_encryption_key, request_signing_key, response_signing_key FROM application WHERE id = :id"
                ),
                dict(id=id),
            )
            .mappings()
            .one_or_none()
        )
        if not result:
            return
        files_encryption_key_bytes = _file_encryption_key_crypto.decrypt_key_bytes(
            result["files_encryption_key"]
        )
        request_signing_key_bytes = _request_signing_key_crypto.decrypt_key_bytes(
            result["request_signing_key"]
        )
        response_signing_key_bytes = _response_signing_key_crypto.decrypt_key_bytes(
            result["response_signing_key"]
        )
        result = {
            "id": result["id"],
            "name": result["name"],
            "api_key": result["api_key"],
            "api_secret": result["api_secret"],
            "admin_api_key": result["admin_api_key"],
            "files_encryption_key": base64.b64encode(files_encryption_key_bytes).decode(
                "utf-8"
            ),
            "request_signing_key": base64.b64encode(request_signing_key_bytes).decode(
                "utf-8"
            ),
            "response_signing_key": base64.b64encode(response_signing_key_bytes).decode(
                "utf-8"
            ),
            "settings": {
                "allow_anonymous_access": result["allow_anonymous_access"],
                "enable_token_auth": result["enable_token_auth"],
                "enable_request_signing": result["enable_request_signing"],
                "enable_response_signing": result["enable_response_signing"],
                "enable_legacy_auth": result["enable_legacy_auth"],
                "use_device_authentication": result["use_device_authentication"],
            },
        }
        return result


def list_applications(uow):
    with uow:
        return (
            uow.session.execute(
                text("SELECT id, name FROM application ORDER BY created_at DESC")
            )
            .mappings()
            .all()
        )


def get_license(application_id, id, uow):
    with uow:
        return (
            uow.session.execute(
                text(
                    """
                    SELECT
                        l.application_id,
                        l.id,
                        l.code,
                        l.created_at,
                        l.is_credentials_license,
                        l.limited_to_minutes,
                        l.note,
                        l.is_banned,
                        l.license_type_id,
                        lt.name AS license_type_name,
                        l.reseller_id,
                        r.name AS reseller_name,
                        m.user_id AS activated_by_user_id,
                        m.active_until,
                        m.is_lifetime,
                        COALESCE(l.frozen_at, m.frozen_at) AS frozen_at,
                        (
                            l.frozen_at IS NOT NULL
                            OR COALESCE(m.frozen_by_license_id = l.id, false)
                        ) AS is_frozen,
                        CASE
                            WHEN m.user_id IS NULL OR m.is_lifetime THEN NULL
                            WHEN m.active_until IS NULL THEN 0
                            ELSE GREATEST(
                                0,
                                FLOOR(EXTRACT(EPOCH FROM (
                                    m.active_until - COALESCE(
                                        m.frozen_at,
                                        l.frozen_at,
                                        now()
                                    )
                                )))::bigint
                            )
                        END AS remaining_seconds,
                        ARRAY(
                            SELECT d.hardware_id
                            FROM device d
                            WHERE d.application_id = l.application_id
                              AND d.user_id = m.user_id
                              AND d.hardware_id_reset_at IS NULL
                            ORDER BY d.registered_at DESC
                        ) AS hardware_ids,
                        ARRAY(
                            SELECT d.gpu_hardware_id
                            FROM device d
                            WHERE d.application_id = l.application_id
                              AND d.user_id = m.user_id
                              AND d.gpu_hardware_id IS NOT NULL
                            ORDER BY d.registered_at DESC
                        ) AS gpu_hardware_ids,
                        COALESCE(
                            (
                                SELECT json_agg(
                                    json_build_object(
                                        'ip_address', kip.ip_address,
                                        'last_seen_at', kip.last_seen_at
                                    )
                                    ORDER BY kip.last_seen_at DESC
                                )
                                FROM known_ip_address kip
                                WHERE kip.application_id = l.application_id
                                  AND kip.user_id = m.user_id
                            ),
                            '[]'::json
                        ) AS known_ip_addresses
                    FROM license l
                    LEFT JOIN license_type lt ON lt.application_id = l.application_id AND lt.id = l.license_type_id
                    LEFT JOIN reseller r ON r.application_id = l.application_id AND r.id = l.reseller_id
                    LEFT JOIN membership_license_adjustment mla ON l.id = mla.license_id AND l.application_id = mla.application_id AND mla.revoked_at IS NULL
                    LEFT JOIN membership m ON mla.membership_id = m.id AND mla.application_id = m.application_id
                    WHERE l.application_id = :application_id AND l.id = :id AND l.is_deleted = false
                    """
                ),
                dict(application_id=application_id, id=id),
            )
            .mappings()
            .one_or_none()
        )


def check_license_exists_by_code(application_id, code, uow):
    with uow:
        result = uow.session.execute(
            text(
                "SELECT EXISTS (SELECT 1 FROM license WHERE application_id = :application_id AND code = :code)"
            ),
            dict(application_id=application_id, code=code),
        )
        return result.scalar()


def get_variable(application_id, name, uow):
    with uow:
        return (
            uow.session.execute(
                text(
                    "SELECT application_id, name, value, is_public FROM variable WHERE application_id = :application_id AND name = :name"
                ),
                dict(application_id=application_id, name=name),
            )
            .mappings()
            .one_or_none()
        )


def is_variable_name_taken(application_id, name, uow):
    with uow:
        result = uow.session.execute(
            text(
                "SELECT EXISTS (SELECT 1 FROM variable WHERE application_id = :application_id AND name = :name)"
            ),
            dict(application_id=application_id, name=name),
        )
        return result.scalar()


def list_licenses(application_id, uow):
    with uow:
        return (
            uow.session.execute(
                text(
                    """
                    SELECT
                        l.application_id,
                        l.id,
                        l.code,
                        l.created_at,
                        l.is_credentials_license,
                        l.limited_to_minutes,
                        l.note,
                        l.is_banned,
                        l.license_type_id,
                        lt.name AS license_type_name,
                        l.reseller_id,
                        r.name AS reseller_name,
                        m.user_id AS activated_by_user_id,
                        m.active_until,
                        m.is_lifetime,
                        COALESCE(l.frozen_at, m.frozen_at) AS frozen_at,
                        (
                            l.frozen_at IS NOT NULL
                            OR COALESCE(m.frozen_by_license_id = l.id, false)
                        ) AS is_frozen,
                        CASE
                            WHEN m.user_id IS NULL OR m.is_lifetime THEN NULL
                            WHEN m.active_until IS NULL THEN 0
                            ELSE GREATEST(
                                0,
                                FLOOR(EXTRACT(EPOCH FROM (
                                    m.active_until - COALESCE(
                                        m.frozen_at,
                                        l.frozen_at,
                                        now()
                                    )
                                )))::bigint
                            )
                        END AS remaining_seconds,
                        ARRAY[]::text[] AS hardware_ids,
                        ARRAY[]::text[] AS gpu_hardware_ids,
                        '[]'::json AS known_ip_addresses
                    FROM license l
                    LEFT JOIN license_type lt ON lt.application_id = l.application_id AND lt.id = l.license_type_id
                    LEFT JOIN reseller r ON r.application_id = l.application_id AND r.id = l.reseller_id
                    LEFT JOIN membership_license_adjustment mla ON l.id = mla.license_id AND l.application_id = mla.application_id AND mla.revoked_at IS NULL
                    LEFT JOIN membership m ON mla.membership_id = m.id AND mla.application_id = m.application_id
                    WHERE l.application_id = :application_id AND l.is_deleted = false
                    ORDER BY l.created_at DESC
                    """
                ),
                dict(application_id=application_id),
            )
            .mappings()
            .all()
        )


def list_variables(application_id, uow):
    with uow:
        return (
            uow.session.execute(
                text(
                    "SELECT application_id, name, value, is_public FROM variable WHERE application_id = :application_id ORDER BY created_at DESC"
                ),
                dict(application_id=application_id),
            )
            .mappings()
            .all()
        )


def get_user(application_id, id, uow):
    with uow:
        result = (
            uow.session.execute(
                text(
                    "\n                    SELECT\n                        u.application_id AS user_application_id,\n                        u.id AS user_id,\n                        u.credentials_type AS credential_type,\n                        u.username,\n                        u.license_code,\n                        u.allowed_number_of_devices,\n                        u.allowed_number_of_simultaneous_sessions,\n                        m.application_id AS membership_application_id,\n                        m.user_id AS membership_user_id,\n                        m.active_until,\n                        m.is_lifetime,\n                        ma.id AS adjustment_id,\n                        ma.type AS adjustment_type,\n                        ma.occurred_at,\n                        ma.minutes AS adjustment_minutes,\n                        ma.grants_lifetime_access,\n                        ma.revokes_lifetime_access,\n                        CASE\n                            WHEN ma.type = 'license' THEN mla.license_id\n                            ELSE NULL\n                        END AS license_id,\n                        CASE\n                            WHEN ma.type = 'bulk' THEN maba.adjustment_delta_minutes\n                            ELSE NULL\n                        END AS bulk_adjustment_delta_minutes,\n                        CASE\n                            WHEN ma.type = 'bulk' THEN maba.set_lifetime\n                            ELSE NULL\n                        END AS bulk_set_lifetime,\n                        CASE\n                            WHEN ma.type = 'bulk' THEN maba.remove_lifetime\n                            ELSE NULL\n                        END AS bulk_remove_lifetime,\n                        CASE\n                            WHEN ma.type = 'bulk' THEN maba.reason\n                            ELSE NULL\n                        END AS bulk_reason,\n                        CASE\n                            WHEN ma.type = 'license_deleted' THEN mlda.license_id\n                            ELSE NULL\n                        END AS license_deleted_license_id,\n                        CASE\n                            WHEN ma.type = 'license_deleted' THEN mlda.license_limited_to_minutes\n                            ELSE NULL\n                        END AS license_deleted_limited_to_minutes,\n                        CASE\n                            WHEN ma.type = 'admin_api' THEN maaa.adjustment_delta_minutes\n                            ELSE NULL\n                        END AS admin_api_adjustment_delta_minutes\n                    FROM\n                        \"user\" u\n                    JOIN\n                        membership m ON u.id = m.user_id AND u.application_id = m.application_id\n                    LEFT JOIN\n                        membership_adjustment ma ON m.id = ma.membership_id AND m.application_id = ma.application_id\n                    LEFT JOIN\n                        membership_license_adjustment mla ON ma.id = mla.id AND ma.application_id = mla.application_id AND ma.membership_id = mla.membership_id\n                    LEFT JOIN\n                        membership_admin_bulk_adjustment maba ON ma.id = maba.id AND ma.application_id = maba.application_id AND ma.membership_id = maba.membership_id\n                    LEFT JOIN\n                        membership_license_deleted_adjustment mlda ON ma.id = mlda.id AND ma.application_id = mlda.application_id AND ma.membership_id = mlda.membership_id\n                    LEFT JOIN\n                        membership_admin_api_adjustment maaa ON ma.id = maaa.id AND ma.application_id = maaa.application_id AND ma.membership_id = maaa.membership_id\n                    WHERE\n                        u.application_id = :application_id AND u.id = :id AND u.is_deleted = false\n                    ORDER BY\n                        ma.occurred_at ASC\n                    "
                ),
                dict(application_id=application_id, id=id),
            )
            .mappings()
            .all()
        )
        if not result:
            return
        freeze_state = (
            uow.session.execute(
                text(
                    """
                    SELECT frozen_at, frozen_by_license_id
                    FROM membership
                    WHERE application_id = :application_id
                      AND user_id = :user_id
                    """
                ),
                {"application_id": application_id, "user_id": id},
            )
            .mappings()
            .one()
        )
        username_value = (
            result[0]["username"]
            if result[0]["credential_type"] == "username_password"
            else f"license-user-{result[0]['user_id']}"
        )
        devices = (
            uow.session.execute(
                text(
                    """
                    SELECT
                        id,
                        CASE WHEN hardware_id_reset_at IS NULL
                            THEN hardware_id ELSE NULL END AS hardware_id,
                        gpu_hardware_id,
                        hardware_id_reset_at IS NOT NULL
                            AS machine_hwid_reset_pending,
                        hardware_id_reset_at,
                        registered_at
                    FROM device
                    WHERE application_id = :application_id AND user_id = :user_id
                    ORDER BY registered_at DESC
                    """
                ),
                dict(application_id=application_id, user_id=id),
            )
            .mappings()
            .all()
        )
        known_ips = (
            uow.session.execute(
                text(
                    "\n                    SELECT id, ip_address, last_seen_at\n                    FROM known_ip_address\n                    WHERE application_id = :application_id AND user_id = :user_id\n                    ORDER BY last_seen_at DESC\n                    "
                ),
                dict(application_id=application_id, user_id=id),
            )
            .mappings()
            .all()
        )
        user_variables = (
            uow.session.execute(
                text(
                    "\n                    SELECT id, name, value\n                    FROM user_variable\n                    WHERE application_id = :application_id AND user_id = :user_id\n                    ORDER BY name ASC\n                    "
                ),
                dict(application_id=application_id, user_id=id),
            )
            .mappings()
            .all()
        )
        user_ban_result = (
            uow.session.execute(
                text(
                    "\n                    SELECT\n                        b.id,\n                        bd.status,\n                        bd.decided_at\n                    FROM\n                        ban b\n                    LEFT JOIN\n                        ban_decision bd ON b.id = bd.ban_id AND b.application_id = bd.application_id\n                    WHERE\n                        b.application_id = :application_id \n                        AND b.type = 'user' \n                        AND b.identifier = :user_id\n                        AND b.is_deleted = false\n                    ORDER BY\n                        bd.sequence DESC\n                    LIMIT 1\n                    "
                ),
                dict(application_id=application_id, user_id=str(id)),
            )
            .mappings()
            .one_or_none()
        )
        if user_ban_result and user_ban_result["status"]:
            ban_status = {
                "status": user_ban_result["status"],
                "decided_at": user_ban_result["decided_at"],
            }
        else:
            ban_status = {"status": "never_banned", "decided_at": None}
        user = {
            "application_id": result[0]["user_application_id"],
            "id": result[0]["user_id"],
            "credential_type": result[0]["credential_type"],
            "username": username_value,
            "allowed_number_of_devices": result[0]["allowed_number_of_devices"],
            "allowed_number_of_simultaneous_sessions": result[0][
                "allowed_number_of_simultaneous_sessions"
            ],
            "known_ip_addresses": [dict(kip) for kip in known_ips],
            "registered_devices": [dict(device) for device in devices],
            "user_variables": [dict(uv) for uv in user_variables],
            "membership": {
                "application_id": result[0]["membership_application_id"],
                "user_id": result[0]["membership_user_id"],
                "active_until": result[0]["active_until"],
                "is_lifetime": result[0]["is_lifetime"],
                "is_frozen": freeze_state["frozen_at"] is not None,
                "frozen_at": freeze_state["frozen_at"],
                "frozen_by_license_id": freeze_state["frozen_by_license_id"],
                "is_active": view_calculators.calculate_membership_is_active(
                    result[0]["active_until"],
                    result[0]["is_lifetime"],
                    freeze_state["frozen_at"],
                ),
                "remaining_seconds": view_calculators.calculate_membership_remaining_seconds(
                    result[0]["active_until"],
                    result[0]["is_lifetime"],
                    freeze_state["frozen_at"],
                ),
                "adjustments": [],
            },
            "ban_status": ban_status,
        }
        for row in result:
            if row["adjustment_id"]:
                adjustment = {
                    "id": row["adjustment_id"],
                    "type": row["adjustment_type"],
                    "occurred_at": row["occurred_at"],
                    "minutes": row["adjustment_minutes"],
                    "grants_lifetime_access": row["grants_lifetime_access"],
                    "revokes_lifetime_access": row["revokes_lifetime_access"],
                }
                if adjustment["type"] == "license":
                    adjustment["license_id"] = row["license_id"]
                elif adjustment["type"] == "bulk":
                    adjustment["adjustment_delta_minutes"] = row[
                        "bulk_adjustment_delta_minutes"
                    ]
                    adjustment["set_lifetime"] = row["bulk_set_lifetime"]
                    adjustment["remove_lifetime"] = row["bulk_remove_lifetime"]
                    adjustment["reason"] = row["bulk_reason"]
                elif adjustment["type"] == "license_deleted":
                    adjustment["license_id"] = row["license_deleted_license_id"]
                    adjustment["license_limited_to_minutes"] = row[
                        "license_deleted_limited_to_minutes"
                    ]
                elif adjustment["type"] == "admin_api":
                    adjustment["adjustment_delta_minutes"] = row[
                        "admin_api_adjustment_delta_minutes"
                    ]
                user["membership"]["adjustments"].append(adjustment)
        return user


def list_users(application_id, uow):
    with uow:
        result = (
            uow.session.execute(
                text(
                    "\n                    SELECT\n                        u.application_id AS user_application_id,\n                        u.id AS user_id,\n                        u.credentials_type AS credential_type,\n                        u.username,\n                        u.license_code,\n                        m.application_id AS membership_application_id,\n                        m.user_id AS membership_user_id,\n                        m.active_until,\n                        m.is_lifetime,\n                        (\n                            SELECT COUNT(*)\n                            FROM membership_adjustment ma_count\n                            WHERE ma_count.membership_id = m.id\n                            AND ma_count.application_id = u.application_id\n                        ) AS adjustment_count,\n                        (\n                            SELECT bd.status\n                            FROM ban b\n                            LEFT JOIN ban_decision bd ON b.id = bd.ban_id AND b.application_id = bd.application_id\n                            WHERE b.application_id = u.application_id \n                                AND b.type = 'user' \n                                AND b.identifier = CAST(u.id AS TEXT)\n                                AND b.is_deleted = false\n                            ORDER BY bd.sequence DESC\n                            LIMIT 1\n                        ) AS ban_status\n                    FROM\n                        \"user\" u\n                    JOIN \n                        membership m ON u.id = m.user_id AND u.application_id = m.application_id\n                    WHERE\n                        u.application_id = :application_id AND u.is_deleted = false\n                    ORDER BY u.created_at DESC\n                    "
                ),
                dict(application_id=application_id),
            )
            .mappings()
            .all()
        )
        freeze_rows = (
            uow.session.execute(
                text(
                    """
                    SELECT user_id, frozen_at, frozen_by_license_id
                    FROM membership
                    WHERE application_id = :application_id
                    """
                ),
                {"application_id": application_id},
            )
            .mappings()
            .all()
        )
        freeze_state_by_user = {row["user_id"]: row for row in freeze_rows}
    rv = []
    for row in result:
        freeze_state = freeze_state_by_user[row["user_id"]]
        username_value = (
            row["username"]
            if row["credential_type"] == "username_password"
            else f"license-user-{row['user_id']}"
        )
        is_banned = row["ban_status"] == "banned" if row["ban_status"] else False
        rv.append(
            {
                "id": row["user_id"],
                "application_id": row["user_application_id"],
                "credential_type": row["credential_type"],
                "username": username_value,
                "membership": {
                    "active_until": row["active_until"],
                    "is_lifetime": row["is_lifetime"],
                    "is_frozen": freeze_state["frozen_at"] is not None,
                    "frozen_at": freeze_state["frozen_at"],
                    "frozen_by_license_id": freeze_state["frozen_by_license_id"],
                    "is_active": view_calculators.calculate_membership_is_active(
                        row["active_until"],
                        row["is_lifetime"],
                        freeze_state["frozen_at"],
                    ),
                    "remaining_seconds": view_calculators.calculate_membership_remaining_seconds(
                        row["active_until"],
                        row["is_lifetime"],
                        freeze_state["frozen_at"],
                    ),
                    "adjustment_count": row["adjustment_count"],
                },
                "is_banned": is_banned,
            }
        )
    return rv


def get_task(id, uow):
    with uow:
        return (
            uow.session.execute(
                text(
                    "\n                    SELECT \n                        id, \n                        type,\n                        command_data,\n                        status, \n                        created_at, \n                        updated_at, \n                        started_at, \n                        finished_at, \n                        error, \n                        result,\n                        visible_to_user\n                    FROM task \n                    WHERE id = :id\n                    "
                ),
                dict(id=id),
            )
            .mappings()
            .one_or_none()
        )


def get_visible_tasks_of_application(application_id, task_types, uow):
    with uow:
        return (
            uow.session.execute(
                text(
                    "\n                    SELECT \n                        id, \n                        type,\n                        command_data,\n                        status, \n                        created_at, \n                        updated_at, \n                        started_at, \n                        finished_at, \n                        error, \n                        result,\n                        visible_to_user\n                    FROM task \n                    WHERE visible_to_user = true \n                    AND command_data ->> 'application_id' = :application_id\n                    AND type = ANY(:task_types)\n                    ORDER BY created_at DESC\n                    "
                ),
                dict(application_id=str(application_id), task_types=task_types),
            )
            .mappings()
            .all()
        )


def get_file(application_id, file_id, uow):
    with uow:
        return (
            uow.session.execute(
                text(
                    "\n                    SELECT \n                        id, \n                        application_id,\n                        name,\n                        is_public,\n                        processing_status,\n                        storage_status,\n                        mime_type,\n                        size_bytes,\n                        storage_path,\n                        original_filename,\n                        store_encrypted,\n                        source,\n                        created_at\n                    FROM file\n                    WHERE application_id = :application_id AND id = :file_id\n                    "
                ),
                dict(application_id=application_id, file_id=file_id),
            )
            .mappings()
            .one_or_none()
        )


def list_files(application_id, uow):
    with uow:
        return (
            uow.session.execute(
                text(
                    "\n                    SELECT \n                        id, \n                        application_id,\n                        name,\n                        is_public,\n                        processing_status,\n                        storage_status,\n                        mime_type,\n                        size_bytes,\n                        storage_path,\n                        original_filename,\n                        store_encrypted,\n                        source,\n                        created_at\n                    FROM file\n                    WHERE application_id = :application_id\n                    ORDER BY created_at DESC\n                    "
                ),
                dict(application_id=application_id),
            )
            .mappings()
            .all()
        )


def get_ban(application_id, id, uow):
    with uow:
        result = (
            uow.session.execute(
                text(
                    "\n                    SELECT\n                        b.id,\n                        b.application_id,\n                        b.type,\n                        b.identifier,\n                        bd.sequence,\n                        bd.ban_id,\n                        bd.application_id AS decision_application_id,\n                        bd.status,\n                        bd.reason,\n                        bd.decided_by,\n                        bd.decided_at,\n                        CASE \n                            WHEN b.type = 'user' AND u.credentials_type = 'username_password' THEN u.username\n                            WHEN b.type = 'user' AND u.credentials_type = 'license_code' THEN u.license_code\n                            ELSE NULL\n                        END AS username,\n                        CASE\n                            WHEN b.type = 'license' THEN l.code\n                            ELSE NULL\n                        END AS license_code\n                    FROM\n                        ban b\n                    LEFT JOIN\n                        ban_decision bd ON b.id = bd.ban_id AND b.application_id = bd.application_id\n                    LEFT JOIN\n                        \"user\" u ON b.type = 'user' AND b.identifier = CAST(u.id AS TEXT) AND b.application_id = u.application_id\n                    LEFT JOIN\n                        license l ON b.type = 'license' AND b.identifier = CAST(l.id AS TEXT) AND b.application_id = l.application_id\n                    WHERE\n                        b.application_id = :application_id AND b.id = :id AND b.is_deleted = false\n                    ORDER BY\n                        bd.sequence ASC\n                    "
                ),
                dict(application_id=application_id, id=id),
            )
            .mappings()
            .all()
        )
        if not result:
            return
        ban_data = {
            "id": result[0]["id"],
            "application_id": result[0]["application_id"],
            "type": result[0]["type"],
            "identifier": result[0]["identifier"],
            "username": result[0]["username"],
            "license_code": result[0]["license_code"],
            "decisions": [],
        }
        for row in result:
            if row["sequence"] is not None:
                ban_data["decisions"].append(
                    {
                        "sequence": row["sequence"],
                        "ban_id": row["ban_id"],
                        "application_id": row["decision_application_id"],
                        "status": row["status"],
                        "reason": row["reason"],
                        "decided_by": row["decided_by"],
                        "decided_at": row["decided_at"],
                    }
                )
        if ban_data["decisions"]:
            latest_decision = max(ban_data["decisions"], key=lambda d: d["sequence"])
            ban_data["status"] = latest_decision["status"]
            ban_data["is_active"] = latest_decision["status"] == "banned"
        else:
            ban_data["status"] = "banned"
            ban_data["is_active"] = True
        return ban_data


def list_bans(application_id, uow):
    with uow:
        result = (
            uow.session.execute(
                text(
                    "\n                    SELECT\n                        b.id,\n                        b.application_id,\n                        b.type,\n                        b.identifier,\n                        COUNT(bd.sequence) AS decision_count,\n                        MAX(bd.decided_at) AS latest_decision_at,\n                        (\n                            SELECT bd_latest.status\n                            FROM ban_decision bd_latest\n                            WHERE bd_latest.ban_id = b.id \n                                AND bd_latest.application_id = b.application_id\n                            ORDER BY bd_latest.sequence DESC\n                            LIMIT 1\n                        ) AS status,\n                        CASE \n                            WHEN b.type = 'user' AND u.credentials_type = 'username_password' THEN u.username\n                            WHEN b.type = 'user' AND u.credentials_type = 'license_code' THEN u.license_code\n                            ELSE NULL\n                        END AS username,\n                        CASE\n                            WHEN b.type = 'license' THEN l.code\n                            ELSE NULL\n                        END AS license_code\n                    FROM\n                        ban b\n                    LEFT JOIN\n                        ban_decision bd ON b.id = bd.ban_id AND b.application_id = bd.application_id\n                    LEFT JOIN\n                        \"user\" u ON b.type = 'user' AND b.identifier = CAST(u.id AS TEXT) AND b.application_id = u.application_id\n                    LEFT JOIN\n                        license l ON b.type = 'license' AND b.identifier = CAST(l.id AS TEXT) AND b.application_id = l.application_id\n                    WHERE\n                        b.application_id = :application_id AND b.is_deleted = false\n                    GROUP BY\n                        b.id, b.application_id, b.type, b.identifier, u.username, u.credentials_type, u.license_code, l.code\n                    ORDER BY\n                        latest_decision_at DESC\n                    "
                ),
                dict(application_id=application_id),
            )
            .mappings()
            .all()
        )
        bans = []
        for row in result:
            status = row["status"] if row["status"] else "banned"
            is_active = status == "banned"
            bans.append(
                {
                    "id": row["id"],
                    "application_id": row["application_id"],
                    "type": row["type"],
                    "identifier": row["identifier"],
                    "username": row["username"],
                    "license_code": row["license_code"],
                    "status": status,
                    "is_active": is_active,
                    "decision_count": row["decision_count"],
                    "latest_decision_at": row["latest_decision_at"],
                }
            )
        return bans
