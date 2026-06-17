# Frontend — Patterns & Conventions

## Component Scoping

- **Page-local**: Used by one page only → lives inside that page's folder
- **Shared across pages**: e.g., used in both `/app/admin/users` and `/app/admin/licenses` → `src/app/app/admin/components/`
- **Global**: `src/components/` (not `src/components/ui/` — that's reserved for shadcn/ui)

## Forms

React Hook Form + Zod for validation. All forms follow this pattern.

## OpenAPI Types

Generated into `src/lib/api/openapi.d.ts` via `openapi-typescript`. Usage:

```typescript
import { components } from "@/lib/api/openapi";

type Application = components["schemas"]["Application"];
```

When multiple sub-pages need the same type, create a `types.d.ts` that re-exports it so sub-pages import from there instead of directly from `openapi.d.ts`.

## Backend Validation Error Bridging

The backend returns errors keyed by snake_case request field names. Frontend forms use camelCase. Bridge with `setBackendValidationErrors()` and a `nameMap`:

```typescript
const nameMap = [
  { src: "adjustment_delta_minutes", dst: "duration" },
  { src: "set_lifetime", dst: "setLifetime" },
];
setBackendValidationErrors(res, form, nameMap);
```

`src` = request body field name, `dst` = form field name.
