# RageAuth API Reference Notes

Source pages:

- https://docs.authgate.app/api-reference
- https://docs.authgate.app/admin-api-reference
- https://docs.authgate.app/introduction
- https://docs.authgate.app/howitworks
- https://docs.authgate.app/features/users
- https://docs.authgate.app/features/licenses
- https://docs.authgate.app/features/server-sided-variables
- https://docs.authgate.app/features/user-variables
- https://docs.authgate.app/features/files
- https://docs.authgate.app/features/bans
- https://docs.authgate.app/features/auth-security/token-auth
- https://docs.authgate.app/features/auth-security/legacy-auth
- https://docs.authgate.app/features/auth-security/anonymous-access
- https://docs.authgate.app/features/auth-security/device-authentication
- https://docs.authgate.app/features/auth-security/request-signing
- https://docs.authgate.app/features/auth-security/response-signing
- https://docs.authgate.app/sdk
- https://docs.authgate.app/sdk/cplusplus
- https://docs.authgate.app/sdk/python
- Captured: 2026-07-05

## Product Model

RageAuth is a self-hosted platform for desktop apps. It manages users, subscriptions, licenses, hosted files, authorization, and encryption.

Architecture:

- Application: our desktop app, using the REST API directly or the C++/Python SDKs.
- Frontend service: the dashboard/web UI for managing users, licenses, variables, files, settings, and analytics.
- Backend service: the authorization/API layer that handles login, access checks, license activation, and file downloads.
- Background worker: handles long-running jobs such as bulk license generation, bulk subscription updates, and file encryption.

## API Families

RageAuth exposes two separate API surfaces.

| API | Base path | Intended use | Authentication |
| --- | --- | --- | --- |
| Integration API | `/api/integration` | Desktop app client flows: login, signup, app context, license activation, file download | `x-api-key` and `x-api-secret`; user auth where required |
| Admin API | `/api/admin` | Server-to-server management: users, licenses, devices, active sessions, membership time, file management | `Authorization: Bearer <admin_api_key>` |

Never expose the Admin API key in a desktop/client application. Use it only from trusted backend code or private tooling.

## Integration API Authentication

Every Integration API request requires application credentials:

```http
x-api-key: <api_key>
x-api-secret: <api_secret>
```

User authentication is either a session token, a license code, or legacy username/password headers:

```http
Authorization: Bearer <session_token>
```

```http
x-api-license-code: <license_code>
x-hardware-id: <hardware_id>  # if device auth is enabled
```

```http
x-api-username: <username>
x-api-password: <password>
x-hardware-id: <hardware_id>  # if device auth is enabled
```

Token authentication is the preferred flow. Legacy auth sends credentials on every request and is less efficient.

## Device Authentication

When device authentication is enabled:

- Token auth: pass `hardware_id` in login and signup request bodies.
- Legacy auth: pass `x-hardware-id` with every request.
- Signups and license activations can fail if the IP address, hardware ID, user, or license is banned.

Device authentication is enabled by default. Devices are registered automatically during signup, login from a new device, or license activation from a new device. Users are constrained by allowed device count and simultaneous session count. Logging in again on a registered device revokes old sessions for that device.

Keep hardware ID generation stable across restarts. Device auth does not apply to anonymous users.

Common device errors:

- `Device authentication is required`: include `hardware_id`.
- `Maximum number of devices reached`: admin must unregister/reset devices first.
- `Maximum number of simultaneous sessions reached`: user must log out from another device.

## Auth And Security Features

### Token Auth

Token auth is the recommended user authentication mode. It is a two-step flow: send credentials once to `/auth/login`, receive a session token, then send `Authorization: Bearer <token>` on future requests.

Sessions expire after 5 minutes. The SDK clients automatically fetch a new token and retry when a token expires, using the stored original credentials.

### Legacy Auth

Legacy auth is disabled by default and must be enabled in application settings. It sends username/password or license-code credentials with every request. RageAuth creates a short 10-second internal session for that request.

Use token auth unless there is a specific reason not to.

### Anonymous Access

Anonymous access is off by default. When enabled, requests need only the application API key and secret, and can access public variables, public files, and basic application information.

Anonymous access is useful for demos, trial experiences, and public content. Keep it disabled when all features require authentication, user tracking matters, or security is critical.

### Request Signing

Request signing protects against tampering and replay attacks. When enabled, the SDK signs each request with `request_signing_key`, a timestamp, and a nonce. Signatures are valid for a 10-second window, so client clocks should be NTP-synchronized.

### Response Signing

Response signing lets the client verify that responses came from RageAuth and were not tampered with. Signed responses include `x-signature` and `x-timestamp`. When request signing is also enabled, the response signature can bind to the original request signature, timestamp, and nonce.

## Feature Model

### Users

RageAuth supports two credential types:

- Username/password users: normal signup/login, password can change, membership can be extended by license activation.
- License-code users: created by credentials licenses; credentials cannot change; membership lasts until the license expires.

Memberships are either active or inactive, and either time-based or lifetime. Device restrictions control registered device count and simultaneous sessions.

RageAuth tracks user IP addresses with last-seen timestamps. IP tracking powers automatic cross-ban behavior and is shown in the user details view.

### Licenses

Licenses are single-use keys used to extend membership or create a user account.

- Time-based licenses add a configured duration to the user's membership.
- Lifetime licenses make membership permanent.
- Regular licenses are activated by existing users.
- Credentials licenses create a new user account and use the license code as the username.

Once activated, a license cannot be reused or deactivated.

### Server-Sided Variables

Server-sided variables are application-level key/value pairs retrieved by the app. Use them for remote configuration, feature flags, and values that should not be hardcoded in the binary.

Private variables require authenticated users. Public variables require anonymous access and can be read by anyone with the app API key and secret.

### User Variables

User variables are per-user key/value pairs. They sync across devices, survive reinstalls, and can be read/written by the authenticated user through the app. Admins can manage them from the dashboard, including bulk set/delete flows.

Variable names are unique per user and can be up to 64 characters. Values have no documented size limit in the page.

### Files

Files are hosted by RageAuth for updates, assets, and premium content. Private files require authenticated users. Public files are accessible with application API key/secret when anonymous access is enabled.

Encrypted files use AES-256-GCM on the server and are decrypted in memory by SDKs after download. Dashboard downloads return stored bytes as-is; encrypted files are not automatically decrypted by the dashboard download.

### Ban System

RageAuth can ban users, IP addresses, hardware IDs, and licenses. Banning a user terminates sessions and automatically bans known IP addresses and hardware IDs.

Cross-banning is automatic during signup, license-code signup, login, every authenticated API request, license activation, and anonymous requests. Banned access returns `403` with error code `BANNED`.

Admin bans and system bans behave the same operationally, but the history records who or what created each decision.

## Integration API Endpoints

### `POST /auth/login`

Creates a user session and returns a `session_token`.

Username/password request:

```json
{
  "credentials": {
    "username": "john_doe",
    "password": "user_password"
  },
  "hardware_id": "00:1B:44:11:3A:B7"
}
```

License-code request:

```json
{
  "credentials": {
    "code": "ABC123XYZ789"
  },
  "hardware_id": "00:1B:44:11:3A:B7"
}
```

Response:

```json
{
  "session_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
}
```

Common failures: `401` invalid credentials or device auth error, `403` inactive membership or banned account.

### `POST /sign_up`

Creates a new username/password user. New users start without active membership and must activate a license for access.

```json
{
  "username": "john_doe",
  "password": "secure_password123",
  "hardware_id": "device-hardware-id"
}
```

Response includes `id`, `username`, and `membership` fields.

### `POST /sign_up_with_license_code`

Creates a new user from a license code and activates the license immediately. RageAuth generates the username.

```json
{
  "code": "ABC123XYZ789",
  "hardware_id": "device-hardware-id"
}
```

Response includes an active `membership` object when activation succeeds.

### `GET /app_context`

Returns application metadata, app variables, downloadable files, current user details, membership state, and `server_time`.

Authentication is optional only when anonymous access is enabled for the app. Otherwise include a bearer token, license-code headers, or legacy username/password headers.

Use `server_time`, not the client device clock, when computing membership time remaining:

```text
remaining = active_until - server_time
```

The `user` field is `null` when unauthenticated or when anonymous access is allowed.

### `POST /activate_license`

Activates a license code for an existing username/password user.

```json
{
  "code": "ABC123XYZ789",
  "username": "john_doe",
  "password": "user_password",
  "hardware_id": "device-hardware-id"
}
```

The response is a membership adjustment object with fields such as `minutes`, `occurred_at`, `license_id`, `grants_lifetime_access`, and `revokes_lifetime_access`.

Each license code can be used once. License duration is added to the user's existing membership. Lifetime licenses grant permanent access.

### `GET /files/{file_id}/download`

Downloads an application file as `application/octet-stream`.

Use `/app_context` to discover available file IDs. Files may be encrypted; check `is_encrypted` in app context.

## Admin API Overview

Every Admin API request uses:

```http
Authorization: Bearer <admin_api_key>
```

For JSON requests, also send:

```http
Content-Type: application/json
```

The Admin API is intended for backend automation, admin dashboards, external integrations such as Discord bots, and CI/CD file publishing.

## Admin API Endpoints

### `GET /user/{username_or_license_code}`

Retrieves detailed user information by username or license code.

Response includes:

- `application_id`
- `id`
- `credential_type`
- `username`
- `allowed_number_of_devices`
- `allowed_number_of_simultaneous_sessions`
- `registered_devices`
- `membership`
- membership `adjustments`

### `GET /license/{code}`

Retrieves license details by code.

Important fields:

- `is_credentials_license`: when true, the license itself is used as login credentials.
- `limited_to_minutes`: license duration in minutes; `null` means lifetime.
- `activated_by_user_id`: user that activated the license, or `null` if unused.

### `POST /check-credentials`

Validates username/password or license-code credentials without creating a session.

Username/password request:

```json
{
  "credentials": {
    "username": "john_doe",
    "password": "user_password"
  }
}
```

License-code request:

```json
{
  "credentials": {
    "code": "ABC123-XYZ789"
  }
}
```

Valid response:

```json
{
  "valid": true,
  "user_id": "550e8400-e29b-41d4-a716-446655440000",
  "membership": {
    "active_until": "2025-12-31T23:59:59Z",
    "is_lifetime": false,
    "is_active": true
  }
}
```

Invalid credentials return `valid: false`, `user_id: null`, and `membership: null`.

### `POST /reset-devices`

Removes all registered devices for a user so new devices can be registered.

Accepts the same `credentials` object forms as `POST /check-credentials`.

Success response: `204 No Content`.

### `GET /active-users`

Lists users with active sessions.

Response items contain:

- `id`
- `username`
- `active_until`; `null` means lifetime

### `POST /adjust-membership-time`

Adds or removes time from a user's membership.

```json
{
  "user_id": "456e7890-e89b-12d3-a456-426614174000",
  "minutes": 43200,
  "action": "add"
}
```

`action` is `add` or `remove`. The response is the full user object. A `409` means time cannot be adjusted for a lifetime membership.

## Admin File Management

Admin file endpoints are scoped to the application behind the Admin API key. Do not pass an application ID.

Uploads process asynchronously. Upload and update calls can return while `processing_status` is `PENDING`; poll `GET /files/{file_id}` until `processing_status` becomes `COMPLETED`, and treat `FAILED` as a pipeline failure.

File object fields:

- `id`
- `application_id`
- `name`
- `original_filename`
- `mime_type`
- `size_bytes`
- `is_public`
- `is_encrypted`
- `processing_status`
- `processing_error`
- `created_at`
- `updated_at`

### `POST /files`

Uploads a file using `multipart/form-data`.

Form fields:

- `file`: required
- `name`: required logical name
- `is_public`: required boolean string
- `store_encrypted`: required boolean string

Success response: `202 Accepted` with a file object.

### `PUT /files/by-name/{name}`

Creates or replaces a file by logical name. Useful for deterministic CI/CD deployment.

Form fields:

- `file`: required
- `is_public`: required boolean string
- `store_encrypted`: required boolean string

Success response: `202 Accepted` with a file object.

### `PUT /files/{file_id}`

Replaces a file's contents and/or metadata by ID. The `file` form field is optional; omit it to update metadata only.

Form fields:

- `file`: optional
- `name`: required
- `is_public`: required boolean string
- `store_encrypted`: required boolean string

Success response: `200 OK` with a file object.

### `GET /files`

Lists files for the application, newest first.

### `GET /files/{file_id}`

Retrieves file metadata. Use this endpoint to poll `processing_status`.

### `GET /files/{file_id}/download`

Streams stored bytes as `application/octet-stream`. Encrypted files are returned still encrypted and must be decrypted client-side using the files encryption key, as the SDKs do.

### `DELETE /files/{file_id}`

Deletes a file and stored contents.

Success response: `204 No Content`.

## SDK Notes

RageAuth provides single-file SDK clients for C++ and Python. The SDKs avoid raw HTTP boilerplate and handle:

- username/password and license-code authentication
- token refresh
- app context retrieval
- license activation
- server-sided variables
- user variables
- file download and AES-GCM decryption
- request signing
- response signature verification

Common constructor fields:

- `base_url`: Integration API URL, typically `https://<domain>/api/integration`.
- `api_key`: application API key.
- `api_secret`: application API secret.
- `files_encryption_key`: base64 file encryption key.
- `request_signing_key`: base64 signing key.
- `request_signing_enabled`: whether to sign requests.
- `response_signing_key`: base64 response signing key.
- `response_signing_enabled`: whether to verify signed responses.
- Python SDK also exposes `verify_ssl`, defaulting to `true`.

Common SDK methods:

- `login(auth_strategy)`
- `logout()`
- `get_app_context()`
- `sign_up(username, password, hardware_id=None)`
- `sign_up_with_license_code(code, hardware_id=None)`
- `activate_license(code, username, password)`
- `download_file(file_id, decrypt=True, output_path=None)`
- `get_user_variable(name)`
- `set_user_variable(name, value)`
- `get_user_variables()`

## Error Shapes

Common Integration API errors:

- `401`: authentication failed, invalid credentials, expired token, or device auth error.
- `403`: forbidden, inactive or expired membership, or banned account/license/device/IP.
- `404`: resource not found.
- `422`: validation error.

Common Admin API errors:

- `401`: invalid or missing Admin API key.
- `404`: resource not found.
- `409`: conflict, such as duplicate file name or lifetime membership time adjustment.

Error body shape:

```json
{
  "detail": "Error message"
}
```

## Implementation Defaults For This Project

When building against RageAuth:

- Prefer token auth for desktop client sessions.
- Keep `x-api-key` and `x-api-secret` in the app only if that is acceptable for the threat model; never ship the Admin API key to clients.
- Use backend/Admin API for privileged actions: checking credentials for external systems, resetting devices, membership changes, license/user lookup, and file publishing.
- Treat `server_time` as authoritative for expiry displays.
- Normalize `active_until: null` as lifetime only when `is_lifetime` is true; otherwise it may mean no granted membership.
- Poll file uploads until `COMPLETED` before promoting a release or build artifact.
- Keep support for device auth by always passing `hardware_id` where the docs mark it conditional.
- If request signing is enabled, generate signatures through the SDK where possible and keep the client clock synchronized.
- If response signing is enabled, reject or quarantine responses that fail SDK verification instead of using partially trusted data.
- Show banned, inactive membership, and device-limit errors as distinct user-facing states; they imply different recovery paths.
