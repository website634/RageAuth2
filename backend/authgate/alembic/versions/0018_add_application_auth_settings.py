import sqlalchemy as sa
from alembic import op

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "application", sa.Column("enable_token_auth", sa.Boolean, nullable=True)
    )
    op.add_column(
        "application", sa.Column("enable_request_signing", sa.Boolean, nullable=True)
    )
    op.add_column(
        "application", sa.Column("enable_legacy_auth", sa.Boolean, nullable=True)
    )
    connection = op.get_bind()
    connection.execute(
        sa.text(
            "\n            UPDATE application \n            SET \n                enable_token_auth = true,\n                enable_request_signing = false,\n                enable_legacy_auth = false\n            WHERE \n                enable_token_auth IS NULL\n                OR enable_request_signing IS NULL \n                OR enable_legacy_auth IS NULL\n        "
        )
    )
    op.alter_column("application", "enable_token_auth", nullable=False)
    op.alter_column("application", "enable_request_signing", nullable=False)
    op.alter_column("application", "enable_legacy_auth", nullable=False)


def downgrade():
    op.drop_column("application", "enable_legacy_auth")
    op.drop_column("application", "enable_request_signing")
    op.drop_column("application", "enable_token_auth")
