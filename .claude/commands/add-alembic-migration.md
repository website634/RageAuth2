Create an Alembic migration script for: $ARGUMENTS

Rules:
- Continue the existing numbering scheme in `backend/authgate/alembic/versions/`
- Assume a live database with existing data needs to be migrated
- Do NOT add server defaults unless explicitly asked
- For non-nullable new columns: create as nullable first, backfill values, then alter to NOT NULL
- If the backend has generation functions for values, copy them into the migration script
- For enum changes: we use TEXT columns (not DB enum types). Update existing rows to new enum values.
- Do NOT run or test the migration — the user will test manually
