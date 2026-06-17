Propagate changes across architecture layers for: $ARGUMENTS

Make the necessary changes in:
- Repositories
- `adapters/orm.py`
- `service_layer/handlers.py`
- Views
- `entrypoints/bootstrap.py` (if necessary)
- API endpoints (if necessary)
- Fix broken tests

Do NOT:
- Touch code already implemented in the current context
- Add new tests unless explicitly asked
- Add Alembic migrations unless explicitly asked
- Add frontend changes unless explicitly asked
- Use default parameters unless explicitly asked
