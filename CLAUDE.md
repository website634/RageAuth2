# RageAuth

Self-hosted backend-as-a-service for desktop apps. Provides user management, licensing, server-sided variables, and file storage. Customers integrate via single-file API clients (C++, Python) in `clients/`.

A future goal is making RageAuth ready for a SaaS offering - prefer solutions that support multi-tenancy.

## Tech Stack

- **Backend**: Python 3.12+, FastAPI, SQLAlchemy, Alembic, PostgreSQL, Redis, RQ (background jobs)
- **Frontend**: Next.js 14 (App Router), React 18, TypeScript, Tailwind CSS, Radix UI, shadcn/ui
- **Auth**: NextAuth (frontend), PyJWT + Passlib (backend)
- **Forms**: React Hook Form + Zod
- **Docs**: Next.js + Nextra (MDX), in `docs/authgate-docs/`
- **Deployment**: Docker Compose with Nginx reverse proxy

## Project Layout

```
backend/authgate/authgate/     Python backend (Clean Architecture + DDD + CQRS)
  domain/                      Entities & business rules (core domain: protection/)
  service_layer/               Use cases, command/event handlers, UoW, executor
  adapters/                    Infrastructure (ORM, cache, file storage, crypto)
  entrypoints/                 FastAPI apps, background worker, bootstrap
  views/                       Read-side query views (per API)
backend/authgate/alembic/      Database migrations (numbered sequentially)
backend/authgate/tests/        e2e/, integration/, unit/ (pytest)
frontend/authgate-webapp/      Next.js admin dashboard
clients/                       Single-file API client libraries (C++, Python)
docker/                        Docker Compose, Nginx config, env.example
scripts/                       VPS setup and update scripts
```

## Common Commands

### Backend (from `backend/authgate/`, venv active)

```sh
source venv/bin/activate
uvicorn authgate.entrypoints.asgi:app --reload --port 8500  # Dev server
pytest -m "not slow"                                        # Fast tests first
pytest -m "slow"                                            # Then slow tests
alembic upgrade head                                        # Run migrations
```

### Frontend (from `frontend/authgate-webapp/`)

```sh
npm run dev -- -p 3500                              # Dev server
```

### Regenerate Frontend API Types

Backend must be running. From `frontend/authgate-webapp/`:

```sh
npx openapi-typescript http://127.0.0.1:8500/api/ui/admin/openapi.json -o src/lib/api/openapi.d.ts
```

## Code Quality

Enforced via pre-commit hooks - don't duplicate these as instructions:
- **Python**: black, isort, flake8
- **JS/TS**: prettier (with import sorting + Tailwind plugin), eslint

## APIs

The backend mounts multiple FastAPI apps in `entrypoints/fastapi/__init__.py`:
- **integration**: Customer app <-> RageAuth communication
- **ui_admin**: Admin frontend API
