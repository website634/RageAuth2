# Backend — Architecture & Patterns

## Clean Architecture Layers

| Layer | Directory | Role |
|-------|-----------|------|
| Entities | `domain/` | Business rules, aggregates. Core domain: `protection/` |
| Use Cases | `service_layer/` | Command/event handlers, UoW, repositories interface |
| Infrastructure | `adapters/` | ORM, cache, file storage, crypto, concrete repos |
| Presentation | `entrypoints/` | FastAPI routes, background worker, bootstrap |

Business logic belongs in `domain/`. Database operations go through `service_layer/` via UoW. Never import adapters from domain.

## DDD

Subdomains are subfolders inside `domain/`. The core domain is `protection/`.

## CQRS

- **Writes**: Command handlers in `service_layer/handlers.py` using UoW
- **Reads**: Views in `views/` grouped by API (e.g., `ui_admin.py`, `integration.py`). Each view module serves its respective API only.

## Executor

Commands are dispatched through an executor. Command → handler mappings and dependency injection live in `entrypoints/bootstrap.py`.

## When a Model Changes

1. **Migration**: Create a numbered Alembic migration in `alembic/versions/`. Assume live data. For non-nullable new columns: first add as nullable, backfill, then alter to non-nullable. Don't add server defaults unless explicitly asked. For enum changes (TEXT columns), migrate existing rows to new values.
2. **ORM**: Update `adapters/orm.py`
3. **Test factories**: Update `tests/factories.py` (factory_boy)
4. **Views**: Update views if the query shape changed
5. **API schemas**: Update request/response Pydantic models if exposed

## Testing

Tests live in `tests/` with three tiers:

- **`e2e/`**: Full API calls, real adapters (SqlAlchemyUnitOfWork), test entrypoints
- **`integration/`**: Test adapters and views against real DB
- **`unit/`**: Isolated logic, fake adapters (FakeUnitOfWork from `tests/fakes.py`)

Place new tests in the correct tier and in thematic order within the file. If a new fake is reusable, add it to `tests/fakes.py`; otherwise keep it local to the test file.

## Virtual Environment

Activate `backend/authgate/venv` before running any Python command (pytest, alembic, uvicorn).
