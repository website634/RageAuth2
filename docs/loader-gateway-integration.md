# RageAuth Secure Loader Gateway

The secure loader gateway is the only backend a desktop loader should call. The
loader sends a license key and device identifiers to the gateway. The gateway
validates the license with RageAuth using server-side secrets, creates a short
backend session, and returns only that temporary session token to the loader.

## Production URL

```text
https://api.ragebyte.xyz/loader-gateway
```

## What the loader developer receives

Send the developer:

```text
Gateway URL: https://api.ragebyte.xyz/loader-gateway
Loader version: 1.0.0
C++ SDK path: loader/rageauth-loader-gateway-sdk/rageauth_loader_gateway.hpp
Example path: loader/rageauth-loader-gateway-sdk/example.cpp
```

Optional:

```text
TLS public key pin: sha256//... value, only if you decide to pin certificates
Loader manifest signing key: optional status-manifest verification key
```

Never send the developer:

```text
RageAuth API key
RageAuth API secret
Files encryption key
Request signing key
Response signing key
Admin API key
Database credentials
Backend session secret
Session encryption key
```

## Endpoints

### `GET /health`

Checks gateway availability.

Response:

```json
{
  "ok": true,
  "session_store": "redis"
}
```

### `POST /auth/login`

Authenticates a license and binds the temporary gateway session to the submitted
HWID, optional GPU HWID, and loader version.

Request:

```json
{
  "license": "rage-j-d-9-6-i-1-50-c",
  "hardware_id": "stable-machine-hwid",
  "gpu_hardware_id": "optional-stable-gpu-hwid",
  "loader_version": "1.0.0"
}
```

Response:

```json
{
  "success": true,
  "session": "temporary-gateway-session-token",
  "proof_key": "temporary-session-proof-key",
  "expires_in": 300
}
```

### `POST /auth/session`

Checks whether the temporary gateway session is still valid.

Headers:

```text
Authorization: Bearer temporary-gateway-session-token
```

Request:

```json
{
  "hardware_id": "stable-machine-hwid",
  "gpu_hardware_id": "optional-stable-gpu-hwid",
  "loader_version": "1.0.0"
}
```

Response:

```json
{
  "success": true,
  "user_id": "rageauth-user-id",
  "expires_at": "2026-07-09T20:00:00.000Z"
}
```

### `POST /auth/rotate`

Rotates the temporary gateway session before expiry. This uses the same encrypted
payload and HMAC proof headers as `/auth/session`.

Response:

```json
{
  "success": true,
  "session": "new-temporary-gateway-session-token",
  "proof_key": "new-temporary-session-proof-key",
  "expires_in": 300,
  "expires_at": "2026-07-09T20:05:00.000Z"
}
```

### `POST /protected/action`

Example protected call. Keep sensitive loader operations behind gateway routes
like this instead of trusting local-only checks.

Headers:

```text
Authorization: Bearer temporary-gateway-session-token
```

Request:

```json
{
  "hardware_id": "stable-machine-hwid",
  "gpu_hardware_id": "optional-stable-gpu-hwid",
  "loader_version": "1.0.0"
}
```

Response:

```json
{
  "success": true,
  "message": "Protected server-side action completed."
}
```

### `POST /auth/logout`

Revokes the temporary gateway session.

Headers:

```text
Authorization: Bearer temporary-gateway-session-token
```

Response:

```json
{
  "success": true
}
```

## Server environment

These are configured only on the server in the Docker `.env` file:

```text
LOADER_GATEWAY_RAGEAUTH_API_KEY=
LOADER_GATEWAY_RAGEAUTH_API_SECRET=
LOADER_GATEWAY_RAGEAUTH_REQUEST_SIGNING_KEY=
LOADER_GATEWAY_SESSION_SECRET=
LOADER_GATEWAY_SESSION_ENCRYPTION_KEY=
LOADER_GATEWAY_ALLOWED_VERSIONS=1.0.0
LOADER_GATEWAY_SESSION_TTL_SECONDS=300
LOADER_GATEWAY_SESSION_ROTATION_WINDOW_SECONDS=60
LOADER_GATEWAY_MANIFEST_SIGNING_KEY=
LOADER_GATEWAY_SECURITY_EVENTS_RETENTION=500
LOADER_GATEWAY_LOGIN_IP_RATE_LIMIT=12
LOADER_GATEWAY_LOGIN_HWID_RATE_LIMIT=5
LOADER_GATEWAY_STATUS_RATE_LIMIT=120
LOADER_GATEWAY_SESSION_RATE_LIMIT=90
LOADER_GATEWAY_ADMIN_RATE_LIMIT=60
LOADER_GATEWAY_TRUSTED_CLIENT_MODE=off
LOADER_GATEWAY_TRUSTED_CLIENT_FINGERPRINTS=
LOADER_GATEWAY_RAGEAUTH_REQUEST_TIMEOUT_MS=8000
LOADER_GATEWAY_RECHECK_RAGEAUTH=true
```

Generate `LOADER_GATEWAY_SESSION_SECRET` with at least 32 random characters.
Generate `LOADER_GATEWAY_SESSION_ENCRYPTION_KEY` as a base64 encoded 32-byte key:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
```

## C++ setup

Copy `loader/rageauth-loader-gateway-sdk/rageauth_loader_gateway.hpp` into the
loader project. Install or vendor `nlohmann/json.hpp` and link libcurl.

```cpp
#include "rageauth_loader_gateway.hpp"

rageauth_loader_gateway::Client client({
    "https://api.ragebyte.xyz/loader-gateway",
    "1.0.0",
    "",       // Optional TLS public key pin
    15,
    "",       // Optional loader manifest signing key
    60,
    false,
    false,
    true,
});

rageauth_loader_gateway::HardwareIds hardware{
    get_machine_hwid(),
    get_gpu_hwid(),
};

auto login = client.login(license_from_user, hardware);
auto status = client.check_session(hardware);
auto protected_result = client.protected_action(hardware);
client.logout(hardware);
```

## Production security behavior

- Gateway sessions are stored in Redis by HMAC token hash.
- RageAuth session tokens are encrypted with AES-256-GCM before storage.
- Machine HWID and GPU HWID are HMAC-hashed before storage.
- Sessions are short-lived.
- The SDK can auto-rotate the temporary gateway session before expiry.
- Authenticated request and response bodies are AES-256-GCM encrypted envelopes.
- Authenticated requests are signed with nonce + timestamp replay protection.
- Loader update/status responses include a signed manifest.
- Admins can view security alerts for replay attempts, invalid signatures,
  payload failures, HWID/GPU mismatch, and rate limits.
- Protected calls verify the session token, HWID, GPU HWID when present, and
  loader version.
- The gateway can recheck RageAuth on each protected action.
- Login is rate-limited by IP and HWID.
- The loader never receives any RageAuth secret.
