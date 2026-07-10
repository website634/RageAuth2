# RageAuth Secure Loader Gateway

This gateway is the server-side boundary between a desktop loader and RageAuth.
The loader only knows this gateway URL. RageAuth API keys, admin keys, signing
keys, database credentials, encryption keys, and private third-party API keys
stay on this backend as environment variables.

## Flow

1. The loader sends `license`, `hardware_id`, `gpu_hardware_id`, and `loader_version` to `POST /auth/login`.
2. The gateway checks the loader version and rate limits by IP and HWID.
3. The gateway calls RageAuth `/auth/login` with the license key and HWID.
4. RageAuth validates the license, creates the license user on first valid use, checks membership and device rules, and returns a RageAuth session token.
5. The gateway verifies `/app_context`, creates its own short-lived backend session, stores only hashed tokens/HWIDs, and encrypts the RageAuth session token and session proof key if stored.
6. The loader checks `/loader/status`. If status is `update`, the SDK raises `loader_update_required` with the configured title/message.
7. The loader encrypts authenticated request bodies with AES-256-GCM, then signs the encrypted envelope with the per-session proof key.
8. The gateway decrypts, verifies HWID/GPU HWID/version, rotates short-lived sessions when needed, runs the action, and encrypts authenticated responses back to the SDK.
9. Security events are recorded for replay attempts, bad signatures, device mismatches, payload failures, and rate limits.

## Run

```bash
npm install
npm run dev
```

For production:

```bash
npm run build
npm start
```

`SESSION_ENCRYPTION_KEY` must be a base64-encoded 32-byte key. Generate one with:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
```

Set `RAGEAUTH_BASE_URL` to the integration API base, for example:

```text
https://api.ragebyte.xyz/api/integration
```

If request signing is enabled in the RageAuth application settings, set
`RAGEAUTH_REQUEST_SIGNING_KEY` to the application request signing key from the
admin panel. Do not put this key in the loader.

## Endpoints

### `POST /auth/login`

```json
{
  "license": "rage-x-x-x",
  "hardware_id": "stable-device-hwid",
  "gpu_hardware_id": "stable-gpu-hwid",
  "loader_version": "1.0.0"
}
```

Response:

```json
{
  "success": true,
  "session": "backend-session-token",
  "proof_key": "session-proof-key",
  "expires_in": 300,
  "expires_at": "2026-07-10T00:05:00.000Z"
}
```

The proof key is for SDK memory only. Do not persist it or expose it to the
protected application.

If the loader is in update mode, login is blocked:

```json
{
  "success": false,
  "code": "loader_update_required",
  "title": "Loader update required",
  "message": "Download the latest loader before continuing."
}
```

### `POST /loader/status`

Public SDK preflight. It returns the current loader state and contains no
secrets.

```json
{
  "success": true,
  "status": "online",
  "title": "Loader online",
  "message": "The loader is accepting sign-ins.",
  "revision": "status-revision",
  "updated_at": "2026-07-10T00:00:00.000Z",
  "manifest_signature": "v1,hmac-sha256,base64url-hmac"
}
```

If the SDK is configured with `loader_manifest_signing_key`, it verifies this
signature before trusting update-mode status.

### `POST /auth/rotate`

Rotates the short-lived gateway session and proof key. The request uses the same
encrypted body and HMAC headers as `/auth/session`. The response is encrypted
with the old session proof key so the SDK can safely receive the new token pair.

Decrypted response body:

```json
{
  "success": true,
  "session": "new-backend-session-token",
  "proof_key": "new-session-proof-key",
  "expires_in": 300,
  "expires_at": "2026-07-10T00:10:00.000Z"
}
```

### `POST /protected/action`

Headers:

```text
Authorization: Bearer backend-session-token
x-session-payload: encrypted-v1
x-session-timestamp: unix-seconds
x-session-nonce: url-safe-random-nonce
x-session-signature: v1,hmac-sha256,base64url-hmac
```

Body before SDK encryption:

```json
{
  "hardware_id": "stable-device-hwid",
  "gpu_hardware_id": "stable-gpu-hwid",
  "loader_version": "1.0.0"
}
```

Wire body after SDK encryption:

```json
{
  "enc": "v1",
  "alg": "aes-256-gcm",
  "iv": "base64url",
  "ciphertext": "base64url",
  "tag": "base64url"
}
```

The canonical string for `x-session-signature` is:

```text
POST
/protected/action
sha256-hex(raw-encrypted-json-envelope)
unix-seconds
nonce
backend-session-token
```

Use the `proof_key` as the HMAC-SHA256 key. The AES-256-GCM key is derived from
the proof key and backend session token with HKDF-SHA256. `/auth/session`,
`/presence/heartbeat`, and `/auth/logout` use the same format with their own path. When
`REQUIRE_ENCRYPTED_SESSION_PAYLOADS=true`, authenticated unencrypted request
bodies are rejected.

### `POST /presence/heartbeat`

Securely refreshes server-derived online presence. It requires the encrypted
device body, one-time nonce, proof signature, machine HWID, GPU HWID, and loader
version. The client cannot submit a status or timestamp.

Decrypted response body:

```json
{
  "success": true,
  "presence_status": "online",
  "server_time": "2026-07-10T00:00:00.000Z",
  "next_heartbeat_seconds": 20
}
```

The backend marks a session offline after its configured presence timeout when
heartbeats stop. This covers process termination and network loss.

### `POST /auth/logout`

Headers:

```text
Authorization: Bearer backend-session-token
x-session-payload: encrypted-v1
x-session-timestamp: unix-seconds
x-session-nonce: url-safe-random-nonce
x-session-signature: v1,hmac-sha256,base64url-hmac
```

Response:

```json
{ "success": true }
```

An authenticated logout also marks the upstream RageAuth session offline before
the gateway token is revoked.

## Security Notes

- Never ship RageAuth secrets in the loader.
- Never log raw license keys, session tokens, API secrets, signing keys, or HWIDs.
- Backend sessions are short-lived and stored server-side by token hash.
- Session proof keys are encrypted server-side and never logged.
- Authenticated SDK bodies and successful authenticated responses are encrypted with AES-256-GCM.
- Session requests require HMAC proof, a recent timestamp, and a one-use nonce.
- The SDK can rotate sessions before expiry through `/auth/rotate`.
- Loader status responses include an HMAC-signed manifest.
- Security events are retained for admin review.
- Optional trusted-client mode can require an nginx-supplied client certificate fingerprint.
- Loader update mode is enforced server-side on login, session checks, and protected actions.
- Only trusted server-side tools should call the gateway admin API.
- HWIDs are stored as HMAC hashes.
- The RageAuth session token is encrypted before storage.
- The in-memory session store is for development. Replace `SessionService` with Redis or PostgreSQL before horizontal scaling.

## Admin Loader Status API

Use this only from trusted backend/admin infrastructure. Never expose
`LOADER_GATEWAY_ADMIN_KEY` in browser JavaScript or the loader.

Every admin request requires the static key plus a fresh HMAC proof:

```text
x-admin-api-key
x-admin-timestamp
x-admin-nonce
x-admin-signature: v1,hmac-sha256,<base64url-hmac>
```

The signed canonical value is `METHOD`, the complete gateway path including its
query string, SHA-256 of the exact request body, timestamp, and nonce joined by
newlines. The HMAC key is `LOADER_GATEWAY_ADMIN_KEY`. Timestamps must be within
`ADMIN_SIGNATURE_WINDOW_SECONDS`, and each nonce is accepted once.

Admin endpoints:

```text
GET /admin/loader-status
PUT /admin/loader-status
GET /admin/security-events?limit=50&minutes=60
```

The response includes a summary and recent records for codes such as
`session_nonce_replayed`, `session_signature_invalid`, `hwid_mismatch`,
`gpu_hwid_mismatch`, `session_payload_missing`, and `rate_limited`.
