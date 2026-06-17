import uuid
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("membership", sa.Column("id", sa.Uuid(), nullable=True))
    op.add_column(
        "membership_extension", sa.Column("membership_id", sa.Uuid(), nullable=True)
    )
    op.add_column(
        "membership_license_extension",
        sa.Column("membership_id", sa.Uuid(), nullable=True),
    )
    conn = op.get_bind()
    memberships = conn.execute(
        sa.text("SELECT application_id, user_id FROM membership")
    ).fetchall()
    for m in memberships:
        membership_id = uuid.uuid4()
        conn.execute(
            sa.text(
                "UPDATE membership SET id = :id WHERE application_id = :app_id AND user_id = :user_id"
            ),
            {"id": membership_id, "app_id": m[0], "user_id": m[1]},
        )
        conn.execute(
            sa.text(
                "UPDATE membership_extension SET membership_id = :m_id WHERE application_id = :app_id AND user_id = :user_id"
            ),
            {"m_id": membership_id, "app_id": m[0], "user_id": m[1]},
        )
        conn.execute(
            sa.text(
                "UPDATE membership_license_extension SET membership_id = :m_id WHERE application_id = :app_id AND user_id = :user_id"
            ),
            {"m_id": membership_id, "app_id": m[0], "user_id": m[1]},
        )
    op.alter_column("membership", "id", nullable=False)
    op.alter_column("membership_extension", "membership_id", nullable=False)
    op.alter_column("membership_license_extension", "membership_id", nullable=False)
    op.drop_constraint(
        op.f("membership_extension_application_id_user_id_fkey"),
        "membership_extension",
        type_="foreignkey",
    )
    op.drop_constraint(
        op.f("membership_license_extension_application_id_user_id_id_fkey"),
        "membership_license_extension",
        type_="foreignkey",
    )
    op.drop_constraint(op.f("membership_pkey"), "membership", type_="primary")
    op.drop_constraint(
        op.f("membership_extension_pkey"), "membership_extension", type_="primary"
    )
    op.drop_constraint(
        op.f("membership_license_extension_pkey"),
        "membership_license_extension",
        type_="primary",
    )
    op.create_primary_key(
        op.f("membership_pkey"), "membership", ["application_id", "id"]
    )
    op.create_primary_key(
        op.f("membership_extension_pkey"),
        "membership_extension",
        ["application_id", "id"],
    )
    op.create_primary_key(
        op.f("membership_license_extension_pkey"),
        "membership_license_extension",
        ["application_id", "id"],
    )
    op.create_foreign_key(
        op.f("membership_extension_application_id_membership_id_fkey"),
        "membership_extension",
        "membership",
        ["application_id", "membership_id"],
        ["application_id", "id"],
    )
    op.create_foreign_key(
        op.f("membership_license_extension_application_id_membership_id_fkey"),
        "membership_license_extension",
        "membership",
        ["application_id", "membership_id"],
        ["application_id", "id"],
    )
    op.create_foreign_key(
        op.f("membership_license_extension_application_id_id_fkey"),
        "membership_license_extension",
        "membership_extension",
        ["application_id", "id"],
        ["application_id", "id"],
    )
    op.create_unique_constraint(
        op.f("membership_application_id_user_id_key"),
        "membership",
        ["application_id", "user_id"],
    )
    op.drop_column("membership_extension", "user_id")
    op.drop_column("membership_license_extension", "user_id")


def downgrade():
    op.add_column(
        "membership_extension", sa.Column("user_id", sa.Uuid(), nullable=True)
    )
    op.add_column(
        "membership_license_extension", sa.Column("user_id", sa.Uuid(), nullable=True)
    )
    conn = op.get_bind()
    memberships = conn.execute(
        sa.text("SELECT application_id, id, user_id FROM membership")
    ).fetchall()
    membership_map = {(m[0], m[1]): m[2] for m in memberships}
    extensions = conn.execute(
        sa.text("SELECT application_id, membership_id FROM membership_extension")
    ).fetchall()
    for e in extensions:
        user_id = membership_map.get((e[0], e[1]))
        if user_id:
            conn.execute(
                sa.text(
                    "UPDATE membership_extension SET user_id = :user_id WHERE application_id = :app_id AND membership_id = :m_id"
                ),
                {"user_id": user_id, "app_id": e[0], "m_id": e[1]},
            )
        else:
            raise Exception(f"User ID not found for membership_extension: {e}")
    lic_extensions = conn.execute(
        sa.text(
            "SELECT application_id, membership_id FROM membership_license_extension"
        )
    ).fetchall()
    for e in lic_extensions:
        user_id = membership_map.get((e[0], e[1]))
        if user_id:
            conn.execute(
                sa.text(
                    "UPDATE membership_license_extension SET user_id = :user_id WHERE application_id = :app_id AND membership_id = :m_id"
                ),
                {"user_id": user_id, "app_id": e[0], "m_id": e[1]},
            )
    op.alter_column("membership_extension", "user_id", nullable=False)
    op.alter_column("membership_license_extension", "user_id", nullable=False)
    op.drop_constraint(
        op.f("membership_application_id_user_id_key"), "membership", type_="unique"
    )
    op.drop_constraint(
        op.f("membership_license_extension_application_id_id_fkey"),
        "membership_license_extension",
        type_="foreignkey",
    )
    op.drop_constraint(
        op.f("membership_license_extension_application_id_membership_id_fkey"),
        "membership_license_extension",
        type_="foreignkey",
    )
    op.drop_constraint(
        op.f("membership_extension_application_id_membership_id_fkey"),
        "membership_extension",
        type_="foreignkey",
    )
    op.drop_constraint(op.f("membership_pkey"), "membership", type_="primary")
    op.drop_constraint(
        op.f("membership_extension_pkey"), "membership_extension", type_="primary"
    )
    op.drop_constraint(
        op.f("membership_license_extension_pkey"),
        "membership_license_extension",
        type_="primary",
    )
    op.create_primary_key(
        op.f("membership_pkey"), "membership", ["application_id", "user_id"]
    )
    op.create_primary_key(
        op.f("membership_extension_pkey"),
        "membership_extension",
        ["application_id", "user_id", "id"],
    )
    op.create_primary_key(
        op.f("membership_license_extension_pkey"),
        "membership_license_extension",
        ["application_id", "user_id", "id"],
    )
    op.create_foreign_key(
        op.f("membership_extension_application_id_user_id_fkey"),
        "membership_extension",
        "membership",
        ["application_id", "user_id"],
        ["application_id", "user_id"],
    )
    op.create_foreign_key(
        op.f("membership_license_extension_application_id_user_id_id_fkey"),
        "membership_license_extension",
        "membership_extension",
        ["application_id", "user_id", "id"],
        ["application_id", "user_id", "id"],
    )
    op.drop_column("membership_license_extension", "membership_id")
    op.drop_column("membership_extension", "membership_id")
    op.drop_column("membership", "id")
