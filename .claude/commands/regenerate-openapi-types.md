Regenerate the frontend OpenAPI TypeScript types to sync with the backend.

1. Start the backend in `backend/authgate/` (venv active): `uvicorn authgate.entrypoints.asgi:app --port 6565`
2. From `frontend/authgate-webapp/`, run: `npx openapi-typescript http://127.0.0.1:6565/api/ui/admin/openapi.json -o src/lib/api/openapi.d.ts`
3. Shut down the backend
