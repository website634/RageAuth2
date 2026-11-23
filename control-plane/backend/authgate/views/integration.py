from uuid import UUID
from sqlalchemy import text
from authgate.adapters import unit_of_work
from authgate.service_layer import view_calculators


def get_application(id, only_public_variables, only_public_files, uow):
    with uow:
        if only_public_variables:
            is_public_variables_param = [True]
        else:
            is_public_variables_param = [True, False]
        if only_public_files:
            is_public_files_param = [True]
        else:
            is_public_files_param = [True, False]
        result = (
            uow.session.execute(
                text(
                    "\n                    SELECT \n                        app.id AS application_id, \n                        app.name AS application_name,\n                        app.allow_anonymous_access AS application_allow_anonymous_access,\n                        app.enable_token_auth AS application_enable_token_auth,\n                        app.enable_request_signing AS application_enable_request_signing,\n                        app.enable_response_signing AS application_enable_response_signing,\n                        app.enable_legacy_auth AS application_enable_legacy_auth,\n                        var.name AS variable_name,\n                        var.value AS variable_value,\n                        f.id AS file_id,\n                        f.name AS file_name,\n                        f.mime_type AS file_mime_type,\n                        f.storage_status AS file_storage_status\n                    FROM \n                        application app\n                    LEFT JOIN \n                        variable var \n                        ON \n                            var.application_id = app.id \n                        AND \n                            var.is_public = ANY(:is_public_variables_param)\n                    LEFT JOIN \n                        file f \n                        ON \n                            f.application_id = app.id \n                        AND \n                            f.is_public = ANY(:is_public_files_param)\n                    WHERE \n                        app.id = :id\n                    "
                ),
                dict(
                    id=id,
                    is_public_variables_param=is_public_variables_param,
                    is_public_files_param=is_public_files_param,
                ),
            )
            .mappings()
            .all()
        )
        if not result:
            return
        variables_dict = {}
        files_dict = {}
        for r in result:
            if r["variable_name"]:
                variables_dict[r["variable_name"]] = {
                    "name": r["variable_name"],
                    "value": r["variable_value"],
                }
            if r["file_id"]:
                files_dict[r["file_id"]] = {
                    "id": r["file_id"],
                    "name": r["file_name"],
                    "mime_type": r["file_mime_type"],
                    "is_encrypted": r["file_storage_status"] == "STORED_ENCRYPTED",
                }
        rv = {
            "id": result[0]["application_id"],
            "name": result[0]["application_name"],
            "variables": list(variables_dict.values()),
            "files": list(files_dict.values()),
            "settings": {
                "allow_anonymous_access": result[0][
                    "application_allow_anonymous_access"
                ],
                "enable_token_auth": result[0]["application_enable_token_auth"],
                "enable_request_signing": result[0][
                    "application_enable_request_signing"
                ],
                "enable_response_signing": result[0][
                    "application_enable_response_signing"
                ],
                "enable_legacy_auth": result[0]["application_enable_legacy_auth"],
            },
        }
        return rv


def get_user(application_id, id, uow):
    with uow:
        result = (
            uow.session.execute(
                text(
                    """
                    SELECT
                        u.id AS user_id,
                        u.credentials_type AS credential_type,
                        u.username,
                        m.active_until,
                        m.is_lifetime,
                        m.frozen_at,
                        m.frozen_by_license_id
                    FROM "user" u
                    JOIN membership m
                      ON u.id = m.user_id
                     AND u.application_id = m.application_id
                    WHERE u.application_id = :application_id
                      AND u.id = :id
                    """
                ),
                dict(application_id=application_id, id=id),
            )
            .mappings()
            .one_or_none()
        )
        if not result:
            return
        username_value = (
            result["username"]
            if result["credential_type"] == "username_password"
            else f"license-user-{result['user_id']}"
        )
        user = {
            "id": result["user_id"],
            "credential_type": result["credential_type"],
            "username": username_value,
            "membership": {
                "is_active": view_calculators.calculate_membership_is_active(
                    result["active_until"],
                    result["is_lifetime"],
                    result["frozen_at"],
                ),
                "is_lifetime": result["is_lifetime"],
                "active_until": result["active_until"],
                "is_frozen": result["frozen_at"] is not None,
                "frozen_at": result["frozen_at"],
                "frozen_by_license_id": result["frozen_by_license_id"],
                "remaining_seconds": view_calculators.calculate_membership_remaining_seconds(
                    result["active_until"],
                    result["is_lifetime"],
                    result["frozen_at"],
                ),
            },
        }
        return user


def get_membership_license_adjustment(application_id, id, uow):
    with uow:
        result = (
            uow.session.execute(
                text(
                    "\n                    SELECT\n                        ma.id,\n                        ma.type,\n                        ma.occurred_at,\n                        ma.minutes,\n                        ma.grants_lifetime_access,\n                        ma.revokes_lifetime_access,\n                        mla.license_id,\n                        l.limited_to_minutes\n                    FROM\n                        membership_adjustment ma\n                    JOIN\n                        membership_license_adjustment mla ON ma.id = mla.id AND ma.application_id = mla.application_id AND ma.membership_id = mla.membership_id\n                    JOIN\n                        license l ON l.id = mla.license_id AND l.application_id = mla.application_id\n                    WHERE\n                        ma.application_id = :application_id \n                    AND\n                        ma.id = :id\n                    "
                ),
                dict(application_id=application_id, id=id),
            )
            .mappings()
            .one_or_none()
        )
        return result


def get_file(application_id, file_id, only_public_files, uow):
    with uow:
        query = "\n            SELECT\n                f.id,\n                f.name,\n                f.original_filename,\n                f.mime_type,\n                f.storage_status,\n                f.storage_path,\n                f.size_bytes\n            FROM\n                file f\n            WHERE\n                f.application_id = :application_id\n            AND\n                f.id = :file_id\n        "
        params = dict(application_id=application_id, file_id=file_id)
        if only_public_files:
            query += " AND f.is_public = :is_public"
            params["is_public"] = True
        result = uow.session.execute(text(query), params).mappings().one_or_none()
        return result


def get_user_variable(application_id, user_id, name, uow):
    with uow:
        result = (
            uow.session.execute(
                text(
                    "\n                    SELECT\n                        uv.id,\n                        uv.name,\n                        uv.value\n                    FROM\n                        user_variable uv\n                    WHERE\n                        uv.application_id = :application_id\n                    AND\n                        uv.user_id = :user_id\n                    AND\n                        uv.name = :name\n                    "
                ),
                dict(application_id=application_id, user_id=user_id, name=name),
            )
            .mappings()
            .one_or_none()
        )
        return result


def get_user_variables(application_id, user_id, uow):
    with uow:
        result = (
            uow.session.execute(
                text(
                    "\n                    SELECT\n                        uv.id,\n                        uv.name,\n                        uv.value\n                    FROM\n                        user_variable uv\n                    WHERE\n                        uv.application_id = :application_id\n                    AND\n                        uv.user_id = :user_id\n                    ORDER BY\n                        uv.name ASC\n                    "
                ),
                dict(application_id=application_id, user_id=user_id),
            )
            .mappings()
            .all()
        )
        return result
