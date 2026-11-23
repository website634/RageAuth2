# Rob Run V2 License Generation API

Application ID: `9f043da8-ad1e-4418-bff9-2e088d03e0a9`

## Lovable setup and verification

`POST /licenses/generate` relative to a **verified Rob Run V2 server-to-server Admin API base**.

No Rob Run staging Admin API base URL has been verified. The shared public V2 base, `https://api.ragebyte.xyz/v2-control-api/admin`, returns HTTP 401 from `GET /licenses` without credentials. That confirms the public authentication boundary is reachable, not that Rob Run is routed or provisioned there. The UI Admin API and the C++ loader gateway are separate; neither is the license-generation base.

Use the existing [Lovable V2 TypeScript client](../integrations/lovable-v2/rageauth-v2.ts) in a server-side Edge Function. Use a separate Rob Run configuration, for example:

- `RAGEAUTH_V2_ROB_RUN_ADMIN_BASE_URL`: explicit, verified signing endpoint for the intended environment; no fallback to the client's default URL.
- `RAGEAUTH_V2_ROB_RUN_ADMIN_API_KEY`: Rob Run application-scoped bearer credential.
- `RAGEAUTH_V2_ROB_RUN_REQUEST_SIGNING_KEY` and `RAGEAUTH_V2_ROB_RUN_RESPONSE_SIGNING_KEY`: separate base64-encoded 32-byte HMAC keys for the same Rob Run application and environment.

These are Lovable configuration names, not HTTP header names. Store credential values only in the Edge Function secret store. Authenticate the Lovable caller, enforce the Rob Run action allowlist server-side, and never take the upstream URL or application selection from browser input. In the signed API the bearer key selects the application; adding a UUID to a request does not change its scope. Do not reuse COD/Arc credentials or SDK session tokens.

## Signed license administration

Send `Authorization: Bearer <Rob Run Admin API key>`, `Accept: application/json`, `X-Timestamp` (Unix seconds), `X-Nonce` (fresh random base64url; client uses 24 bytes), and `X-Signature`. The client also sends `X-Request-ID` and sets `Content-Type: application/json` when sending JSON.

The request HMAC covers these LF-delimited parts with no trailing newline: uppercase method, percent-encoded path (keep `/`), sorted percent-encoded query pairs, sorted signed headers as lowercase `name:value` lines, lowercase SHA-256 hex of exact body bytes (empty bytes for no body), timestamp, nonce. Include the controlled headers used by the supplied client: `accept`, `authorization`, `host`, `x-request-id`, and `content-type` when present. Send the exact bytes that were hashed. Both request and response signatures use `v1,hmac-sha256,<unpadded-base64url-HMAC>`. Do not use `X-Admin-*` headers or a pathname-only canonical string.

Verify response `X-Signature` and `X-Timestamp` using the response key before accepting a success. The response HMAC covers HTTP status, lowercase SHA-256 hex of the exact response bytes, original request signature, original request timestamp, original nonce, and response timestamp, joined with LF. The supplied client allows 60 seconds for a response timestamp. The current backend **source** allows 10 seconds of request clock skew; deployed settings were not verified. Use a fresh nonce for every request, maintain clock sync, and reject redirects and unsigned successes.

Other signed license routes include `GET /licenses`, `GET /licenses/{license_id}`, `GET /licenses/by-code/{code}`, `DELETE /licenses/{license_id}`, and `POST /licenses/{license_id}/{action}` for `freeze`, `unfreeze`, `ban`, `unban`, `add-time`, `reset-hwid`, and `reset-gpu-hwid`. For `add-time`, send `{"minutes": 60}`. Enable only the operations Lovable needs and verify them for Rob Run in staging.

## Separate UI Admin API for loader status

The public UI API base is `https://api.ragebyte.xyz/v2-control-api/ui/admin`. This is the appropriate API family for Lovable's `RAGEAUTH_ROB_RUN_ADMIN_BASE_URL` username/password connector, not the signed license client. Use the verified base for the intended environment; no staging UI base was verified either.

The UI API contract in source is:

- `POST /auth/token`: form-encoded `username` and `password` for a dedicated Rob Run-scoped admin. Store the returned access and refresh tokens server-side and use `Authorization: Bearer <access token>` on subsequent UI calls.
- `GET /applications/9f043da8-ad1e-4418-bff9-2e088d03e0a9/v2/overview` and `GET /applications/9f043da8-ad1e-4418-bff9-2e088d03e0a9/v2/loader-status`: public URLs returned HTTP 401 without credentials; authenticated Rob Run behavior was not checked.
- `PUT /applications/9f043da8-ad1e-4418-bff9-2e088d03e0a9/v2/loader-status`: send `status` (`online` or `update`), optional `title` and `message`, plus `approver_username` and `approver_password` entered for that request by an authorized independent approver. Never persist or log approver credentials. Keep status changes disabled until the approved flow is verified in staging.

## Example request

```json
{
  "count": 1,
  "duration_minutes": 1440,
  "code_prefix": "rob-",
  "code_pattern": "xxxxxx-xxxxxx-xxxxxx-xxxxxx",
  "code_character_set": "lower_alnum",
  "note": "Order reference"
}
```

- `count`: required, 1 to 1,000.
- Duration: send exactly one of `duration_minutes` (integer, 1 to 5,256,000), `lifetime: true`, or `license_type_id` (existing Rob Run license plan UUID). For one day use `1440`.
- `reseller_id`: optional Rob Run reseller UUID for attribution. Do not pass a reseller ID from another application.
- `code_prefix` and `code_pattern`: optional. Each `x` or `X` in the pattern is randomly filled; other allowed characters are literals. Prefix max 32 characters; combined code max 64. The example mask satisfies the 80-bit randomness floor in current local source.
- `code_character_set`: optional. Supported: `upper_alnum`, `lower_alnum`, `mixed_alnum`, `letters`, `lower_letters`, `mixed_letters`, `numbers`, `hex`.
- `note`: optional, maximum 500 characters. Do not put credentials in notes.

## Response and errors

`201 Created` returns `count`, `codes` (array of generated license strings), `duration_minutes`, `lifetime`, `license_type_id`, and `reseller_id`. Nullable fields can be `null`; `duration_minutes` is `null` for lifetime keys.

Treat codes as credentials. Store them only where needed for fulfillment and never log them. Handle auth or scope rejection, invalid input, missing plan or reseller, timeouts, and upstream failures. Do not automatically retry an ambiguous timeout: the request may already have issued keys.

## Verification before enabling checkout

1. Confirm the staging origin, full signed API path, and dedicated Rob Run credential scope. Make a signed read with that configuration, verify its response signature, and confirm the returned data belongs to Rob Run through the staging dashboard.
2. Issue one short-lived test license in staging and confirm it appears under Rob Run only. Verify other application credentials cannot operate on that license, and expose codes only to the authorized recipient.
3. Verify the Rob Run-scoped UI login, overview and read/write loader status. Confirm that missing or invalid approval cannot change status and that neither connector can operate on another application.

Local verification: the supplied Lovable client's seven protocol tests passed. Public checks were unauthenticated reads only; no keys were issued and no live status was changed.

Source: [generation schema and handlers](../control-plane/backend/authgate/entrypoints/fastapi/api/admin/license_management_endpoints.py#L61), [request signature parsing](../control-plane/backend/authgate/entrypoints/fastapi/api/integration/dependencies/_02_verify_signature.py#L31), [request time window](../control-plane/backend/authgate/domain/protection/model.py#L12), and [UI loader-status update](../control-plane/backend/authgate/entrypoints/fastapi/api/ui_admin/endpoints/v2_control.py#L651).
