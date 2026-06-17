from alembic import op

revision = "0034"
down_revision = "0033"
branch_labels = None
depends_on = None


def upgrade():
    op.execute(
        "\n        CREATE TYPE filesource AS ENUM ('DASHBOARD', 'ADMIN_API')\n        "
    )
    op.execute("\n        ALTER TABLE file ADD COLUMN source filesource\n        ")
    op.execute(
        "\n        UPDATE file SET source = 'DASHBOARD' WHERE source IS NULL\n        "
    )
    op.execute("\n        ALTER TABLE file ALTER COLUMN source SET NOT NULL\n        ")


def downgrade():
    op.drop_column("file", "source")
    op.execute("DROP TYPE filesource")
