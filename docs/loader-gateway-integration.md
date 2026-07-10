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
    "",
    15,
});

rageauth_loader_gateway::HardwareIds hardware{
    get_machine_hwid(),
    get_gpu_hwid(),
};

auto login = client.login(license_from_user, hardware);
auto status = client.check_session(hardware);
auto protected_result = client.protected_action(hardware);
client.logout();
```

## Production security behavior

- Gateway sessions are stored in Redis by HMAC token hash.
- RageAuth session tokens are encrypted with AES-256-GCM before storage.
- Machine HWID and GPU HWID are HMAC-hashed before storage.
- Sessions are short-lived.
- Protected calls verify the session token, HWID, GPU HWID when present, and
  loader version.
- The gateway can recheck RageAuth on each protected action.
- Login is rate-limited by IP and HWID.
- The loader never receives any RageAuth secret.
