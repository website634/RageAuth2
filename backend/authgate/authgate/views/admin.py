from uuid import UUID
from sqlalchemy import text
from authgate.adapters import unit_of_work
from authgate.service_layer import view_calculators

_USER_QUERY_BASE = "\n    SELECT\n        u.application_id AS user_application_id,\n        u.id AS user_id,\n        u.credentials_type AS credential_type,\n        u.username,\n        u.license_code,\n        u.allowed_number_of_devices,\n        u.allowed_number_of_simultaneous_sessions,\n        m.application_id AS membership_application_id,\n        m.user_id AS membership_user_id,\n        m.active_until,\n        m.is_lifetime,\n        ma.id AS adjustment_id,\n        ma.type AS adjustment_type,\n        ma.occurred_at,\n        ma.minutes AS adjustment_minutes,\n        ma.grants_lifetime_access,\n        ma.revokes_lifetime_access,\n        CASE\n            WHEN ma.type = 'license' THEN mla.license_id\n            ELSE NULL\n        END AS license_id,\n        CASE\n            WHEN ma.type = 'bulk' THEN maba.adjustment_delta_minutes\n            ELSE NULL\n        END AS bulk_adjustment_delta_minutes,\n        CASE\n            WHEN ma.type = 'bulk' THEN maba.set_lifetime\n            ELSE NULL\n        END AS bulk_set_lifetime,\n        CASE\n            WHEN ma.type = 'bulk' THEN maba.remove_lifetime\n            ELSE NULL\n        END AS bulk_remove_lifetime,\n        CASE\n            WHEN ma.type = 'bulk' THEN maba.reason\n            ELSE NULL\n        END AS bulk_reason,\n        CASE\n            WHEN ma.type = 'license_deleted' THEN mlda.license_id\n            ELSE NULL\n        END AS license_deleted_license_id,\n        CASE\n            WHEN ma.type = 'license_deleted' THEN mlda.license_limited_to_minutes\n            ELSE NULL\n        END AS license_deleted_limited_to_minutes,\n        CASE\n            WHEN ma.type = 'admin_api' THEN maaa.adjustment_delta_minutes\n            ELSE NULL\n        END AS admin_api_adjustment_delta_minutes\n    FROM\n        \"user\" u\n    JOIN\n        membership m ON u.id = m.user_id AND u.application_id = m.application_id\n    LEFT JOIN\n        membership_adjustment ma ON m.id = ma.membership_id AND m.application_id = ma.application_id\n    LEFT JOIN\n        membership_license_adjustment mla ON ma.id = mla.id AND ma.application_id = mla.application_id AND ma.membership_id = mla.membership_id\n    LEFT JOIN\n        membership_admin_bulk_adjustment maba ON ma.id = maba.id AND ma.application_id = maba.application_id AND ma.membership_id = maba.membership_id\n    LEFT JOIN\n        membership_license_deleted_adjustment mlda ON ma.id = mlda.id AND ma.application_id = mlda.application_id AND ma.membership_id = mlda.membership_id\n    LEFT JOIN\n        membership_admin_api_adjustment maaa ON ma.id = maaa.id AND ma.application_id = maaa.application_id AND ma.membership_id = maaa.membership_id\n"


def _build_user_from_rows(rows, uow):
    username_value = (
        rows[0]["username"]
        if rows[0]["credential_type"] == "username_password"
        else rows[0]["license_code"]
    )
    devices = (
        uow.session.execute(
            text(
                "\n                SELECT id, hardware_id, gpu_hardware_id, registered_at\n                FROM device\n                WHERE application_id = :application_id AND user_id = :user_id\n                ORDER BY registered_at DESC\n                "
            ),
            dict(
                application_id=rows[0]["user_application_id"],
                user_id=rows[0]["user_id"],
            ),
        )
        .mappings()
        .all()
    )
    user = {
        "application_id": rows[0]["user_application_id"],
        "id": rows[0]["user_id"],
        "credential_type": rows[0]["credential_type"],
        "username": username_value,
        "allowed_number_of_devices": rows[0]["allowed_number_of_devices"],
        "allowed_number_of_simultaneous_sessions": rows[0][
            "allowed_number_of_simultaneous_sessions"
        ],
        "registered_devices": [dict(device) for device in devices],
        "membership": {
            "application_id": rows[0]["membership_application_id"],
            "user_id": rows[0]["membership_user_id"],
            "active_until": rows[0]["active_until"],
            "is_lifetime": rows[0]["is_lifetime"],
            "is_active": view_calculators.calculate_membership_is_active(
                rows[0]["active_until"], rows[0]["is_lifetime"]
            ),
            "adjustments": [],
        },
    }
    for row in rows:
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


def get_user_by_username_or_license_code(application_id, username_or_license_code, uow):
    with uow:
        result = (
            uow.session.execute(
                text(
                    _USER_QUERY_BASE
                    + "\n                    WHERE\n                        u.application_id = :application_id AND\n                        (\n                            (u.credentials_type = 'username_password' AND u.username = :username_or_license_code) OR\n                            (u.credentials_type = 'license_code' AND u.license_code = :username_or_license_code)\n                        )\n                    ORDER BY\n                        ma.occurred_at ASC\n                    "
                ),
                dict(
                    application_id=application_id,
                    username_or_license_code=username_or_license_code,
                ),
            )
            .mappings()
            .all()
        )
        if not result:
            return
        return _build_user_from_rows(result, uow)


def get_user_by_id(application_id, user_id, uow):
    with uow:
        result = (
            uow.session.execute(
                text(
                    _USER_QUERY_BASE
                    + "\n                    WHERE\n                        u.application_id = :application_id AND u.id = :user_id\n                    ORDER BY\n                        ma.occurred_at ASC\n                    "
                ),
                dict(application_id=application_id, user_id=user_id),
            )
            .mappings()
            .all()
        )
        if not result:
            return
        return _build_user_from_rows(result, uow)


def get_license_by_code(application_id, code, uow):
    with uow:
        return (
            uow.session.execute(
                text(
                    "\n                    SELECT \n                        l.application_id, \n                        l.id, \n                        l.code, \n                        l.is_credentials_license, \n                        l.limited_to_minutes, \n                        m.user_id AS activated_by_user_id\n                    FROM license l\n                    LEFT JOIN membership_license_adjustment mla ON l.id = mla.license_id AND l.application_id = mla.application_id\n                    LEFT JOIN membership m ON mla.membership_id = m.id AND mla.application_id = m.application_id\n                    WHERE l.application_id = :application_id AND l.code = :code\n                    "
                ),
                dict(application_id=application_id, code=code),
            )
            .mappings()
            .one_or_none()
        )


def get_user_credentials_for_verification(
    application_id, username_or_license_code, uow
):
    with uow:
        result = (
            uow.session.execute(
                text(
                    "\n                SELECT\n                    u.id,\n                    u.credentials_type,\n                    u.username,\n                    u.license_code,\n                    u.password,\n                    m.active_until,\n                    m.is_lifetime\n                FROM \"user\" u\n                JOIN membership m ON u.id = m.user_id AND u.application_id = m.application_id\n                WHERE\n                    u.application_id = :application_id\n                    AND u.is_deleted = false\n                    AND (\n                        (u.credentials_type = 'username_password' AND u.username = :username_or_license_code) OR\n                        (u.credentials_type = 'license_code' AND u.license_code = :username_or_license_code)\n                    )\n                "
                ),
                dict(
                    application_id=application_id,
                    username_or_license_code=username_or_license_code,
                ),
            )
            .mappings()
            .one_or_none()
        )
        if not result:
            return
        user_data = dict(result)
        user_data["membership_is_active"] = (
            view_calculators.calculate_membership_is_active(
                user_data["active_until"], user_data["is_lifetime"]
            )
        )
        return user_data


_FILE_COLUMNS = "\n    id,\n    application_id,\n    name,\n    is_public,\n    processing_status,\n    storage_status,\n    mime_type,\n    size_bytes,\n    storage_path,\n    original_filename,\n    store_encrypted,\n    source,\n    created_at\n"


def get_file(application_id, file_id, uow):
    with uow:
        return (
            uow.session.execute(
                text(
                    f"\n                    SELECT {_FILE_COLUMNS}\n                    FROM file\n                    WHERE application_id = :application_id AND id = :file_id\n                    "
                ),
                dict(application_id=application_id, file_id=file_id),
            )
            .mappings()
            .one_or_none()
        )


def get_file_by_name(application_id, name, uow):
    with uow:
        return (
            uow.session.execute(
                text(
                    f"\n                    SELECT {_FILE_COLUMNS}\n                    FROM file\n                    WHERE application_id = :application_id AND name = :name\n                    "
                ),
                dict(application_id=application_id, name=name),
            )
            .mappings()
            .one_or_none()
        )


def list_files(application_id, uow):
    with uow:
        return (
            uow.session.execute(
                text(f"""
                    SELECT {_FILE_COLUMNS}
                    FROM file
                    WHERE application_id = :application_id
                    ORDER BY created_at DESC
                    """),
                dict(application_id=application_id),
            )
            .mappings()
            .all()
        )


def get_active_users(application_id, uow):
    with uow:
        session_prefix = "session:"
        cursor = 0
        user_ids = set()
        while True:
            cursor, keys = uow.redis_client.scan(
                cursor=cursor, match=f"{session_prefix}*", count=100
            )
            for key in keys:
                session_data = uow.redis_client.get(key)
                if session_data:
                    import json

                    session = json.loads(session_data.decode())
                    if session.get("application_id") == str(application_id):
                        user_ids.add(UUID(session["user_id"]))
            if cursor == 0:
                break
        if not user_ids:
            return []
        result = (
            uow.session.execute(
                text(
                    '\n                    SELECT\n                        u.id AS user_id,\n                        u.credentials_type AS credential_type,\n                        u.username,\n                        u.license_code,\n                        m.active_until\n                    FROM\n                        "user" u\n                    JOIN \n                        membership m ON u.id = m.user_id AND u.application_id = m.application_id\n                    WHERE\n                        u.application_id = :application_id AND u.id = ANY(:user_ids)\n                    ORDER BY u.created_at DESC\n                    '
                ),
                dict(application_id=application_id, user_ids=list(user_ids)),
            )
            .mappings()
            .all()
        )
        rv = []
        for row in result:
            username_value = (
                row["username"]
                if row["credential_type"] == "username_password"
                else row["license_code"]
            )
            rv.append(
                {
                    "id": row["user_id"],
                    "username": username_value,
                    "active_until": row["active_until"],
                }
            )
        return rv
