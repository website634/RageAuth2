from uuid import UUID

from fastapi import APIRouter
from sqlalchemy import text

from authgate.entrypoints.fastapi.dependencies import SqlAlchemyUnitOfWork


router = APIRouter()


@router.get("/{application_id}/analytics", status_code=200)
async def get_admin_analytics(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
) -> dict:
    with uow:
        summary = (
            uow.session.execute(
                text(
                    """
                    SELECT
                      (SELECT count(*) FROM "user" WHERE application_id = :application_id AND is_deleted = false) AS total_users,
                      (SELECT count(*) FROM membership WHERE application_id = :application_id AND frozen_at IS NULL AND (is_lifetime OR active_until > now())) AS active_users,
                      (SELECT count(*) FROM license WHERE application_id = :application_id AND is_deleted = false) AS total_licenses,
                      (SELECT count(*) FROM license WHERE application_id = :application_id AND activated = false AND is_deleted = false) AS unused_licenses,
                      (SELECT count(*) FROM license WHERE application_id = :application_id AND reseller_id IS NOT NULL AND is_deleted = false) AS reseller_licenses,
                      (SELECT count(*) FROM reseller WHERE application_id = :application_id AND is_active = true) AS active_resellers,
                      (SELECT count(*) FROM license_type WHERE application_id = :application_id AND is_active = true) AS active_license_types,
                      (
                        SELECT count(*)
                        FROM ban b
                        LEFT JOIN LATERAL (
                          SELECT status FROM ban_decision bd
                          WHERE bd.application_id = b.application_id AND bd.ban_id = b.id
                          ORDER BY sequence DESC
                          LIMIT 1
                        ) latest ON true
                        WHERE b.application_id = :application_id
                          AND b.is_deleted = false
                          AND coalesce(latest.status, 'banned') = 'banned'
                      ) AS active_bans
                    """
                ),
                dict(application_id=application_id),
            )
            .mappings()
            .one()
        )
        daily = (
            uow.session.execute(
                text(
                    """
                    WITH days AS (
                      SELECT generate_series(
                        date_trunc('day', now()) - interval '13 days',
                        date_trunc('day', now()),
                        interval '1 day'
                      ) AS day
                    )
                    SELECT
                      day::date AS date,
                      (SELECT count(*) FROM "user" u WHERE u.application_id = :application_id AND u.created_at >= day AND u.created_at < day + interval '1 day') AS users,
                      (SELECT count(*) FROM license l WHERE l.application_id = :application_id AND l.created_at >= day AND l.created_at < day + interval '1 day') AS licenses,
                      (SELECT count(*) FROM membership_license_adjustment mla JOIN membership_adjustment ma ON ma.application_id = mla.application_id AND ma.id = mla.id WHERE mla.application_id = :application_id AND ma.occurred_at >= day AND ma.occurred_at < day + interval '1 day') AS activations
                    FROM days
                    ORDER BY day
                    """
                ),
                dict(application_id=application_id),
            )
            .mappings()
            .all()
        )
        resellers = (
            uow.session.execute(
                text(
                    """
                    SELECT
                      r.id,
                      r.name,
                      r.username,
                      r.is_active,
                      count(l.id) AS generated_licenses,
                      count(l.id) FILTER (WHERE l.activated) AS activated_licenses,
                      max(l.created_at) AS last_key_created_at
                    FROM reseller r
                    LEFT JOIN license l ON l.application_id = r.application_id AND l.reseller_id = r.id AND l.is_deleted = false
                    WHERE r.application_id = :application_id
                    GROUP BY r.id, r.name, r.username, r.is_active, r.created_at
                    ORDER BY generated_licenses DESC, r.created_at DESC
                    """
                ),
                dict(application_id=application_id),
            )
            .mappings()
            .all()
        )
        users = (
            uow.session.execute(
                text(
                    """
                    SELECT
                      u.id,
                      CASE WHEN u.credentials_type = 'license_code' THEN u.license_code ELSE u.username END AS username,
                      u.credentials_type,
                      m.is_lifetime,
                      m.active_until,
                      m.frozen_at,
                      m.frozen_by_license_id,
                      GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (m.active_until - COALESCE(m.frozen_at, now()))) / 60))::int AS minutes_left,
                      COALESCE(json_agg(DISTINCT d.hardware_id) FILTER (
                        WHERE d.hardware_id IS NOT NULL
                          AND d.hardware_id_reset_at IS NULL
                      ), '[]') AS hardware_ids,
                      COALESCE(json_agg(DISTINCT d.gpu_hardware_id) FILTER (WHERE d.gpu_hardware_id IS NOT NULL), '[]') AS gpu_hardware_ids,
                      COALESCE(json_agg(DISTINCT kip.ip_address) FILTER (WHERE kip.ip_address IS NOT NULL), '[]') AS ip_addresses,
                      max(kip.last_seen_at) AS last_seen_at
                    FROM "user" u
                    JOIN membership m ON m.application_id = u.application_id AND m.user_id = u.id
                    LEFT JOIN device d ON d.application_id = u.application_id AND d.user_id = u.id
                    LEFT JOIN known_ip_address kip ON kip.application_id = u.application_id AND kip.user_id = u.id
                    WHERE u.application_id = :application_id AND u.is_deleted = false
                    GROUP BY u.id, u.credentials_type, u.username, u.license_code, m.is_lifetime, m.active_until, m.frozen_at, m.frozen_by_license_id
                    ORDER BY last_seen_at DESC NULLS LAST, username ASC
                    LIMIT 100
                    """
                ),
                dict(application_id=application_id),
            )
            .mappings()
            .all()
        )
    return {
        "summary": dict(summary),
        "daily": [dict(row) for row in daily],
        "resellers": [dict(row) for row in resellers],
        "users": [dict(row) for row in users],
    }
