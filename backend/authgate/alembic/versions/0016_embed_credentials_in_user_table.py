import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "user", sa.Column("credentials_type", sa.String(length=32), nullable=True)
    )
    op.add_column("user", sa.Column("username", sa.String(length=255), nullable=True))
    op.add_column("user", sa.Column("password", sa.String(length=255), nullable=True))
    op.add_column("user", sa.Column("license_id", sa.Uuid(), nullable=True))
    op.add_column(
        "user", sa.Column("license_code", sa.String(length=64), nullable=True)
    )
    conn = op.get_bind()
    conn.execute(
        sa.text(
            '\n            UPDATE "user" \n            SET \n                credentials_type = \'username_password\',\n                username = up.username,\n                password = up.password\n            FROM username_password_credentials up\n            JOIN credentials c ON c.id = up.id AND c.application_id = up.application_id\n            WHERE "user".id = c.user_id AND "user".application_id = c.application_id\n            '
        )
    )
    conn.execute(
        sa.text(
            '\n            UPDATE "user"\n            SET \n                credentials_type = \'license_code\',\n                license_id = lc.license_id,\n                license_code = lc.license_code\n            FROM license_code_credentials lc\n            JOIN credentials c ON c.id = lc.id AND c.application_id = lc.application_id\n            WHERE "user".id = c.user_id AND "user".application_id = c.application_id\n            '
        )
    )
    op.alter_column("user", "credentials_type", nullable=False)
    op.create_foreign_key(
        op.f("user_application_id_license_id_fkey"),
        "user",
        "license",
        ["application_id", "license_id"],
        ["application_id", "id"],
    )
    op.create_unique_constraint(
        op.f("user_application_id_username_key"), "user", ["application_id", "username"]
    )
    op.drop_table("username_password_credentials")
    op.drop_table("license_code_credentials")
    op.drop_table("credentials")


def downgrade():
    op.create_table(
        "credentials",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=True),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("type", sa.String(length=32), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id", "user_id"],
            ["user.application_id", "user.id"],
            name=op.f("credentials_application_id_user_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name=op.f("credentials_application_id_fkey"),
        ),
        sa.PrimaryKeyConstraint("application_id", "id", name=op.f("credentials_pkey")),
    )
    op.create_table(
        "username_password_credentials",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=True),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("username", sa.String(length=255), nullable=False),
        sa.Column("password", sa.String(length=255), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id", "id"],
            ["credentials.application_id", "credentials.id"],
            name=op.f("username_password_credentials_application_id_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "user_id"],
            ["user.application_id", "user.id"],
            name=op.f("username_password_credentials_application_id_user_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name=op.f("username_password_credentials_application_id_fkey"),
        ),
        sa.PrimaryKeyConstraint(
            "application_id", "id", name=op.f("username_password_credentials_pkey")
        ),
        sa.UniqueConstraint(
            "application_id",
            "username",
            name=op.f("username_password_credentials_application_id_username_key"),
        ),
    )
    op.create_table(
        "license_code_credentials",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=True),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("license_id", sa.Uuid(), nullable=False),
        sa.Column("license_code", sa.String(length=64), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id", "id"],
            ["credentials.application_id", "credentials.id"],
            name=op.f("license_code_credentials_application_id_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "license_id"],
            ["license.application_id", "license.id"],
            name=op.f("license_code_credentials_application_id_license_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "user_id"],
            ["user.application_id", "user.id"],
            name=op.f("license_code_credentials_application_id_user_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name=op.f("license_code_credentials_application_id_fkey"),
        ),
        sa.PrimaryKeyConstraint(
            "application_id", "id", name=op.f("license_code_credentials_pkey")
        ),
    )
    conn = op.get_bind()
    users_with_creds = conn.execute(
        sa.text(
            '\n            SELECT id, application_id, credentials_type, username, password, license_id, license_code\n            FROM "user"\n            WHERE credentials_type IS NOT NULL\n            '
        )
    ).fetchall()
    import uuid

    for user in users_with_creds:
        user_id, app_id, cred_type, username, password, license_id, license_code = user
        credential_id = uuid.uuid4()
        conn.execute(
            sa.text(
                "INSERT INTO credentials (id, user_id, application_id, type) VALUES (:id, :user_id, :app_id, :type)"
            ),
            {
                "id": credential_id,
                "user_id": user_id,
                "app_id": app_id,
                "type": cred_type,
            },
        )
        if cred_type == "username_password":
            conn.execute(
                sa.text(
                    "INSERT INTO username_password_credentials (id, user_id, application_id, username, password) VALUES (:id, :user_id, :app_id, :username, :password)"
                ),
                {
                    "id": credential_id,
                    "user_id": user_id,
                    "app_id": app_id,
                    "username": username,
                    "password": password,
                },
            )
        elif cred_type == "license_code":
            conn.execute(
                sa.text(
                    "INSERT INTO license_code_credentials (id, user_id, application_id, license_id, license_code) VALUES (:id, :user_id, :app_id, :license_id, :license_code)"
                ),
                {
                    "id": credential_id,
                    "user_id": user_id,
                    "app_id": app_id,
                    "license_id": license_id,
                    "license_code": license_code,
                },
            )
    op.drop_constraint(op.f("user_application_id_username_key"), "user", type_="unique")
    op.drop_constraint(
        op.f("user_application_id_license_id_fkey"), "user", type_="foreignkey"
    )
    op.drop_column("user", "license_code")
    op.drop_column("user", "license_id")
    op.drop_column("user", "password")
    op.drop_column("user", "username")
    op.drop_column("user", "credentials_type")
