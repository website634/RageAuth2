from datetime import timedelta
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "membership",
        sa.Column("active_until", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column("membership", sa.Column("is_lifetime", sa.Boolean(), nullable=True))
    op.create_table(
        "membership_adjustment",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("type", sa.String(length=16), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("minutes", sa.Integer(), nullable=True),
        sa.Column("grants_lifetime_access", sa.Boolean(), nullable=False),
        sa.Column("revokes_lifetime_access", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name="membership_adjustment_application_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "membership_id"],
            ["membership.application_id", "membership.id"],
            name="membership_adjustment_application_id_membership_id_fkey",
        ),
        sa.PrimaryKeyConstraint(
            "application_id", "id", name="membership_adjustment_pkey"
        ),
    )
    op.create_table(
        "membership_license_adjustment",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("license_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name="membership_license_adjustment_application_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "membership_id"],
            ["membership.application_id", "membership.id"],
            name="membership_license_adjustment_application_id_membership_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "id"],
            ["membership_adjustment.application_id", "membership_adjustment.id"],
            name="membership_license_adjustment_application_id_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "license_id"],
            ["license.application_id", "license.id"],
            name="membership_license_adjustment_application_id_license_id_fkey",
        ),
        sa.PrimaryKeyConstraint(
            "application_id", "id", name="membership_license_adjustment_pkey"
        ),
    )
    conn = op.get_bind()
    extensions_data = conn.execute(
        sa.text(
            "\n        SELECT \n            me.id,\n            me.membership_id,\n            me.application_id,\n            me.type,\n            me.occurred_at,\n            me.extends_from,\n            COALESCE(l.limited_to_minutes, 0) as limited_to_minutes,\n            CASE WHEN l.limited_to_minutes IS NULL THEN true ELSE false END as is_lifetime_license\n        FROM membership_extension me\n        LEFT JOIN membership_license_extension mle ON me.id = mle.id AND me.application_id = mle.application_id\n        LEFT JOIN license l ON mle.license_id = l.id AND mle.application_id = l.application_id\n    "
        )
    ).fetchall()
    op.create_table(
        "membership_extension_backup",
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("extends_from", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("application_id", "id"),
    )
    for ext in extensions_data:
        grants_lifetime = ext.is_lifetime_license if ext.type == "license" else False
        minutes = (
            ext.limited_to_minutes
            if ext.type == "license" and not grants_lifetime
            else None
        )
        conn.execute(
            sa.text(
                "\n            INSERT INTO membership_adjustment \n            (id, membership_id, application_id, type, occurred_at, minutes, grants_lifetime_access, revokes_lifetime_access)\n            VALUES (:id, :membership_id, :application_id, :type, :occurred_at, :minutes, :grants_lifetime, false)\n        "
            ),
            {
                "id": ext.id,
                "membership_id": ext.membership_id,
                "application_id": ext.application_id,
                "type": ext.type,
                "occurred_at": ext.occurred_at,
                "minutes": minutes,
                "grants_lifetime": grants_lifetime,
            },
        )
        conn.execute(
            sa.text(
                "\n            INSERT INTO membership_extension_backup (application_id, id, extends_from)\n            VALUES (:application_id, :id, :extends_from)\n        "
            ),
            {
                "application_id": ext.application_id,
                "id": ext.id,
                "extends_from": ext.extends_from,
            },
        )
    license_extensions = conn.execute(
        sa.text(
            "\n        SELECT id, membership_id, application_id, license_id\n        FROM membership_license_extension\n    "
        )
    ).fetchall()
    for lic_ext in license_extensions:
        conn.execute(
            sa.text(
                "\n            INSERT INTO membership_license_adjustment \n            (id, membership_id, application_id, license_id)\n            VALUES (:id, :membership_id, :application_id, :license_id)\n        "
            ),
            {
                "id": lic_ext.id,
                "membership_id": lic_ext.membership_id,
                "application_id": lic_ext.application_id,
                "license_id": lic_ext.license_id,
            },
        )
    memberships_with_adjustments = conn.execute(
        sa.text(
            "\n        SELECT DISTINCT m.id, m.application_id\n        FROM membership m\n        INNER JOIN membership_adjustment ma ON m.id = ma.membership_id AND m.application_id = ma.application_id\n    "
        )
    ).fetchall()
    for membership in memberships_with_adjustments:
        adjustments = conn.execute(
            sa.text(
                "\n            SELECT occurred_at, minutes, grants_lifetime_access\n            FROM membership_adjustment \n            WHERE membership_id = :membership_id AND application_id = :app_id\n            ORDER BY occurred_at ASC\n        "
            ),
            {"membership_id": membership.id, "app_id": membership.application_id},
        ).fetchall()
        has_lifetime = False
        current_active_until = None
        for adj in adjustments:
            if adj.grants_lifetime_access:
                has_lifetime = True
                break
            if adj.minutes and adj.minutes > 0:
                adjustment_expires_at = adj.occurred_at + timedelta(minutes=adj.minutes)
                if (
                    current_active_until is None
                    or adj.occurred_at > current_active_until
                ):
                    current_active_until = adjustment_expires_at
                else:
                    current_active_until = current_active_until + timedelta(
                        minutes=adj.minutes
                    )
        if has_lifetime:
            conn.execute(
                sa.text(
                    "\n                UPDATE membership \n                SET is_lifetime = true, active_until = NULL\n                WHERE id = :id AND application_id = :app_id\n            "
                ),
                {"id": membership.id, "app_id": membership.application_id},
            )
        elif current_active_until is not None:
            conn.execute(
                sa.text(
                    "\n                UPDATE membership \n                SET is_lifetime = false, active_until = :active_until\n                WHERE id = :id AND application_id = :app_id\n            "
                ),
                {
                    "id": membership.id,
                    "app_id": membership.application_id,
                    "active_until": current_active_until,
                },
            )
        else:
            conn.execute(
                sa.text(
                    "\n                UPDATE membership \n                SET is_lifetime = false, active_until = NULL\n                WHERE id = :id AND application_id = :app_id\n            "
                ),
                {"id": membership.id, "app_id": membership.application_id},
            )
    memberships_without_adjustments = conn.execute(
        sa.text(
            "\n        SELECT m.id, m.application_id\n        FROM membership m\n        LEFT JOIN membership_adjustment ma ON m.id = ma.membership_id AND m.application_id = ma.application_id\n        WHERE ma.id IS NULL\n    "
        )
    ).fetchall()
    for membership in memberships_without_adjustments:
        conn.execute(
            sa.text(
                "\n            UPDATE membership \n            SET is_lifetime = false, active_until = NULL\n            WHERE id = :id AND application_id = :app_id\n        "
            ),
            {"id": membership.id, "app_id": membership.application_id},
        )
    op.alter_column("membership", "is_lifetime", nullable=False)
    op.drop_table("membership_license_extension")
    op.drop_table("membership_extension")


def downgrade():
    op.create_table(
        "membership_extension",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("type", sa.String(length=16), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("extends_from", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name="membership_extension_application_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "membership_id"],
            ["membership.application_id", "membership.id"],
            name="membership_extension_application_id_membership_id_fkey",
        ),
        sa.PrimaryKeyConstraint(
            "application_id", "id", name="membership_extension_pkey"
        ),
    )
    op.create_table(
        "membership_license_extension",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("license_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name="membership_license_extension_application_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "membership_id"],
            ["membership.application_id", "membership.id"],
            name="membership_license_extension_application_id_membership_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "id"],
            ["membership_extension.application_id", "membership_extension.id"],
            name="membership_license_extension_application_id_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "license_id"],
            ["license.application_id", "license.id"],
            name="membership_license_extension_application_id_license_id_fkey",
        ),
        sa.PrimaryKeyConstraint(
            "application_id", "id", name="membership_license_extension_pkey"
        ),
    )
    conn = op.get_bind()
    adjustments = conn.execute(
        sa.text(
            "\n        SELECT \n            ma.id as adjustment_id,\n            ma.membership_id,\n            ma.application_id,\n            ma.type,\n            ma.occurred_at,\n            meb.extends_from\n        FROM membership_adjustment ma\n        JOIN membership_extension_backup meb ON ma.application_id = meb.application_id AND ma.id = meb.id\n        ORDER BY ma.application_id, ma.membership_id, ma.occurred_at ASC\n    "
        )
    ).fetchall()
    adjustments_to_insert = []
    for adj in adjustments:
        adjustments_to_insert.append(
            {
                "id": adj.adjustment_id,
                "membership_id": adj.membership_id,
                "application_id": adj.application_id,
                "type": adj.type,
                "occurred_at": adj.occurred_at,
                "extends_from": adj.extends_from,
            }
        )
    for adj in adjustments_to_insert:
        conn.execute(
            sa.text(
                "\n            INSERT INTO membership_extension \n            (id, membership_id, application_id, type, occurred_at, extends_from)\n            VALUES (:id, :membership_id, :application_id, :type, :occurred_at, :extends_from)\n        "
            ),
            adj,
        )
    license_adjustments = conn.execute(
        sa.text(
            "\n        SELECT id, membership_id, application_id, license_id\n        FROM membership_license_adjustment\n    "
        )
    ).fetchall()
    for lic_adj in license_adjustments:
        conn.execute(
            sa.text(
                "\n            INSERT INTO membership_license_extension \n            (id, membership_id, application_id, license_id)\n            VALUES (:id, :membership_id, :application_id, :license_id)\n        "
            ),
            {
                "id": lic_adj.id,
                "membership_id": lic_adj.membership_id,
                "application_id": lic_adj.application_id,
                "license_id": lic_adj.license_id,
            },
        )
    op.drop_table("membership_license_adjustment")
    op.drop_table("membership_adjustment")
    op.drop_table("membership_extension_backup")
    op.drop_column("membership", "is_lifetime")
    op.drop_column("membership", "active_until")
