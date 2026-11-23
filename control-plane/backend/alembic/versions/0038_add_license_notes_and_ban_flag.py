import sqlalchemy as sa
from alembic import op

revision = "0038"
down_revision = "0037"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("license", sa.Column("note", sa.Text(), nullable=True))
    op.add_column("license", sa.Column("is_banned", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_index("license_application_id_is_banned_idx", "license", ["application_id", "is_banned"])


def downgrade():
    op.drop_index("license_application_id_is_banned_idx", table_name="license")
    op.drop_column("license", "is_banned")
    op.drop_column("license", "note")
