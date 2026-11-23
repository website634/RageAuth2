import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0036"
down_revision = "0035"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "management_token",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("token_prefix", sa.String(length=16), nullable=False),
        sa.Column("scopes", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["application_id"], ["application.id"], name="management_token_application_id_fkey"),
        sa.PrimaryKeyConstraint("application_id", "id", name="management_token_pkey"),
        sa.UniqueConstraint("application_id", "token_hash", name="management_token_application_id_token_hash_key"),
    )
    op.create_index("management_token_application_id_revoked_at_idx", "management_token", ["application_id", "revoked_at"])

    op.create_table(
        "subscription_plan",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("description", sa.String(length=500), nullable=True),
        sa.Column("limited_to_minutes", sa.Integer(), nullable=True),
        sa.Column("price_cents", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("currency", sa.String(length=3), nullable=False, server_default="USD"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["application_id"], ["application.id"], name="subscription_plan_application_id_fkey"),
        sa.PrimaryKeyConstraint("application_id", "id", name="subscription_plan_pkey"),
        sa.UniqueConstraint("application_id", "name", name="subscription_plan_application_id_name_key"),
    )

    op.create_table(
        "chat_channel",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("topic", sa.String(length=500), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["application_id"], ["application.id"], name="chat_channel_application_id_fkey"),
        sa.PrimaryKeyConstraint("application_id", "id", name="chat_channel_pkey"),
        sa.UniqueConstraint("application_id", "name", name="chat_channel_application_id_name_key"),
    )

    op.create_table(
        "chat_message",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("channel_id", sa.Uuid(), nullable=False),
        sa.Column("author_type", sa.String(length=32), nullable=False),
        sa.Column("author_name", sa.String(length=100), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["application_id"], ["application.id"], name="chat_message_application_id_fkey"),
        sa.ForeignKeyConstraint(["application_id", "channel_id"], ["chat_channel.application_id", "chat_channel.id"], name="chat_message_application_id_channel_id_fkey"),
        sa.PrimaryKeyConstraint("application_id", "id", name="chat_message_pkey"),
    )
    op.create_index("chat_message_application_id_channel_id_created_at_idx", "chat_message", ["application_id", "channel_id", "created_at"])

    op.create_table(
        "webhook",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("url", sa.String(length=2000), nullable=False),
        sa.Column("secret", sa.String(length=128), nullable=False),
        sa.Column("event_types", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("last_status", sa.String(length=32), nullable=True),
        sa.Column("last_delivery_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["application_id"], ["application.id"], name="webhook_application_id_fkey"),
        sa.PrimaryKeyConstraint("application_id", "id", name="webhook_pkey"),
        sa.UniqueConstraint("application_id", "name", name="webhook_application_id_name_key"),
    )

    op.create_table(
        "app_log",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("level", sa.String(length=16), nullable=False),
        sa.Column("source", sa.String(length=100), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("context", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["application_id"], ["application.id"], name="app_log_application_id_fkey"),
        sa.PrimaryKeyConstraint("application_id", "id", name="app_log_pkey"),
    )
    op.create_index("app_log_application_id_created_at_idx", "app_log", ["application_id", "created_at"])
    op.create_index("app_log_application_id_level_idx", "app_log", ["application_id", "level"])

    op.create_table(
        "audit_log",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("actor_type", sa.String(length=32), nullable=False),
        sa.Column("actor_id", sa.String(length=100), nullable=True),
        sa.Column("action", sa.String(length=100), nullable=False),
        sa.Column("target_type", sa.String(length=100), nullable=False),
        sa.Column("target_id", sa.String(length=100), nullable=True),
        sa.Column("metadata", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("ip_address", sa.String(length=45), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["application_id"], ["application.id"], name="audit_log_application_id_fkey"),
        sa.PrimaryKeyConstraint("application_id", "id", name="audit_log_pkey"),
    )
    op.create_index("audit_log_application_id_created_at_idx", "audit_log", ["application_id", "created_at"])
    op.create_index("audit_log_application_id_action_idx", "audit_log", ["application_id", "action"])

    op.create_table(
        "whitelist_entry",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("type", sa.String(length=32), nullable=False),
        sa.Column("identifier", sa.String(length=255), nullable=False),
        sa.Column("note", sa.String(length=500), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["application_id"], ["application.id"], name="whitelist_entry_application_id_fkey"),
        sa.PrimaryKeyConstraint("application_id", "id", name="whitelist_entry_pkey"),
        sa.UniqueConstraint("application_id", "type", "identifier", name="whitelist_entry_application_id_type_identifier_key"),
    )
    op.create_index("whitelist_entry_lookup_idx", "whitelist_entry", ["application_id", "type", "identifier", "is_active"])


def downgrade():
    op.drop_index("whitelist_entry_lookup_idx", table_name="whitelist_entry")
    op.drop_table("whitelist_entry")
    op.drop_index("audit_log_application_id_action_idx", table_name="audit_log")
    op.drop_index("audit_log_application_id_created_at_idx", table_name="audit_log")
    op.drop_table("audit_log")
    op.drop_index("app_log_application_id_level_idx", table_name="app_log")
    op.drop_index("app_log_application_id_created_at_idx", table_name="app_log")
    op.drop_table("app_log")
    op.drop_table("webhook")
    op.drop_index("chat_message_application_id_channel_id_created_at_idx", table_name="chat_message")
    op.drop_table("chat_message")
    op.drop_table("chat_channel")
    op.drop_table("subscription_plan")
    op.drop_index("management_token_application_id_revoked_at_idx", table_name="management_token")
    op.drop_table("management_token")
