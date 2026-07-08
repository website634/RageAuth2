# RageAuth API Reference

This document is the RageAuth API reference for connecting loaders, desktop applications, dashboards, resellers, and trusted backend services.

## Base URLs

| API family | Base path | Use from |
| --- | --- | --- |
| Integration API | `/api/integration` | Your protected app, loader, or SDK |
| Admin API | `/api/admin` | Trusted backend services only |
| UI Admin API | `/api/ui/admin` | RageAuth dashboard frontend |
| Reseller API | `/api/reseller` | Reseller panel frontend |

Do not put Admin API keys in a desktop executable or loader. Desktop clients can be reverse engineered, so privileged operations must stay on trusted servers or inside the authenticated RageAuth dashboard.

## Authentication

### Integration API application auth

Every Integration API request identifies the application:

```http
x-api-key: <application_api_key>
x-api-secret: <application_api_secret>
```

When request signing is enabled, the client must also send the signature headers generated from the canonical request. Use the RageAuth SDKs where possible so request signing, nonces, response verification, and token refresh are handled consistently.

### Integration API user auth

Preferred user auth is a bearer session token:

```http
Authorization: Bearer <session_token>
```

Legacy auth is still available when enabled:

```http
x-api-username: <username>
x-api-password: <password>
x-hardware-id: <hardware_id>
x-gpu-hardware-id: <gpu_hardware_id>
```

License-code auth is available for license-only users:

```http
x-api-license-code: <license_code>
x-hardware-id: <hardware_id>
x-gpu-hardware-id: <gpu_hardware_id>
```

### Admin API auth

```http
Authorization: Bearer <application_admin_api_key>
```

### UI Admin API auth

The dashboard logs in through:

```http
POST /api/ui/admin/auth/token
```

The response contains an access token and refresh token. Dashboard requests then use:

```http
Authorization: Bearer <dashboard_access_token>
```

### Reseller API auth

Resellers log in with their reseller username/password:

```http
POST /api/reseller/auth/login
```

The panel stores the returned token and sends:

```http
Authorization: Bearer <reseller_token>
```

## Integration API

### Initialization

Use app context during loader startup to fetch enabled auth modes, public variables, and public files.

```http
GET /api/integration/app_context
```

Required headers:

```http
x-api-key: <api_key>
x-api-secret: <api_secret>
```

### Login With License

```http
POST /api/integration/auth/login
```

```json
{
  "credentials": {
    "code": "LICENSE-KEY"
  },
  "hardware_id": "stable-device-fingerprint",
  "gpu_hardware_id": "stable-gpu-fingerprint"
}
```

Returns:

```json
{
  "session_token": "token"
}
```

### Login With Username And Password

```http
POST /api/integration/auth/login
```

```json
{
  "credentials": {
    "username": "user1",
    "password": "secret"
  },
  "hardware_id": "stable-device-fingerprint",
  "gpu_hardware_id": "stable-gpu-fingerprint"
}
```

### Login With Email And Password

```http
POST /api/integration/auth/login
```

```json
{
  "credentials": {
    "email": "user@example.com",
    "password": "user_password"
  },
  "hardware_id": "stable-device-fingerprint",
  "gpu_hardware_id": "stable-gpu-fingerprint"
}
```

### Register Username And Password

```http
POST /api/integration/sign_up
```

```json
{
  "username": "user1",
  "password": "secret",
  "email": "user@example.com",
  "license_code": "OPTIONAL-LICENSE-KEY",
  "hardware_id": "stable-device-fingerprint",
  "gpu_hardware_id": "stable-gpu-fingerprint"
}
```

When `license_code` is supplied, RageAuth validates and redeems the license during registration. Invalid, banned, or already-used licenses are rejected before the user is created.

### Register With License

```http
POST /api/integration/sign_up_with_license_code
```

```json
{
  "code": "LICENSE-KEY",
  "hardware_id": "stable-device-fingerprint",
  "gpu_hardware_id": "stable-gpu-fingerprint"
}
```

### Logout

```http
POST /api/integration/auth/logout
Authorization: Bearer <session_token>
```

### Redeem Or Upgrade With License

```http
POST /api/integration/activate_license
Authorization: Bearer <session_token>
```

```json
{
  "code": "LICENSE-KEY"
}
```

### Check Session

Any authenticated Integration API call validates the session. The explicit session check endpoint is:

```http
GET /api/integration/auth/session
Authorization: Bearer <session_token>
```

### Change Username

```http
POST /api/integration/auth/change_username
Authorization: Bearer <session_token>
```

```json
{
  "new_username": "new_name",
  "password": "current_password"
}
```

Only username/password accounts can change usernames. License-code accounts keep the license code as their credential.

### Forgot And Reset Password

Start a reset:

```http
POST /api/integration/auth/forgot_password
```

```json
{
  "username_or_email": "user@example.com"
}
```

Complete a reset:

```http
POST /api/integration/auth/reset_password
```

```json
{
  "username_or_email": "user@example.com",
  "reset_token": "token-from-reset-start",
  "new_password": "new_password"
}
```

In a real deployment, deliver reset tokens through your trusted backend or mail system. Do not expose password reset flows from an untrusted loader without rate limits and abuse controls.

### Check Blacklist

```http
POST /api/integration/auth/check_blacklist
```

```json
{
  "hardware_id": "stable-device-fingerprint",
  "gpu_hardware_id": "stable-gpu-fingerprint",
  "username": "user1",
  "license_code": "LICENSE-KEY"
}
```

Returns:

```json
{
  "blocked": false,
  "matches": []
}
```

### Fetch Online Users

```http
GET /api/integration/online_users
```

Returns active users for the application. Expose this only when your client experience needs it.

### Files

```http
GET /api/integration/files/{file_id}/download
```

Public files require application auth. Private files also require user auth.

### Variables

```http
GET /api/integration/variables
GET /api/integration/users/me/variables
PUT /api/integration/users/me/variables/{name}
```

Use server variables for application configuration and user variables for per-account state.

## Admin API

The Admin API is for trusted backend services. It is not intended for the dashboard and must not be called from a loader.

| Feature | Method and path |
| --- | --- |
| Get user | `GET /api/admin/users/{username_or_license}` |
| Get license | `GET /api/admin/licenses/{code}` |
| Check credentials | `POST /api/admin/check_credentials` |
| Reset devices | `POST /api/admin/reset_devices` |
| Adjust membership time | `POST /api/admin/adjust_membership_time` |
| Active users | `GET /api/admin/active_users` |
| List files | `GET /api/admin/files` |
| Download file | `GET /api/admin/files/{file_id}/download` |

Use the Admin API when your own backend needs to validate a user or perform a privileged operation.

## UI Admin API

The UI Admin API powers the RageAuth admin dashboard. All paths below are prefixed with:

```http
/api/ui/admin/applications/{application_id}
```

### Applications

| Feature | Method and path |
| --- | --- |
| List applications | `GET /api/ui/admin/applications/` |
| Create application | `POST /api/ui/admin/applications/` |
| Get application | `GET /api/ui/admin/applications/{application_id}` |
| Update settings | `PUT /api/ui/admin/applications/{application_id}` |
| Regenerate API secret | `POST /api/ui/admin/applications/{application_id}/regenerate_api_secret` |
| Regenerate admin key | `POST /api/ui/admin/applications/{application_id}/regenerate_admin_api_key` |
| Regenerate signing keys | `POST /api/ui/admin/applications/{application_id}/regenerate_request_signing_key` and `POST /api/ui/admin/applications/{application_id}/regenerate_response_signing_key` |

### Licenses

| Feature | Method and path |
| --- | --- |
| Create license | `POST /licenses` |
| List licenses | `GET /licenses` |
| Get license | `GET /licenses/{id}` |
| Get license by code | `GET /licenses/by_code/{code}` |
| Check license exists | `GET /licenses/exists/by_code/{code}` |
| Update license | `PUT /licenses/{id}` |
| Assign license to user | `POST /licenses/{id}/activate` |
| Set note on license | `POST /licenses/{id}/note` |
| Ban license | `POST /licenses/{id}/ban` |
| Unban license | `POST /licenses/{id}/unban` |
| Delete license | `DELETE /licenses/{id}` |
| Generate licenses in bulk | `POST /licenses/tasks/generate_licenses_in_bulk` |
| Delete multiple licenses | `POST /licenses/tasks/bulk_delete_licenses` |
| Add time to all unused finite licenses | `POST /licenses/bulk/add_time_unused` |
| Delete all licenses | `POST /licenses/bulk/delete_all` |
| Delete all used licenses | `POST /licenses/bulk/delete_used` |
| Delete all unused licenses | `POST /licenses/bulk/delete_unused` |

Create license request:

```json
{
  "code": "KEY-123",
  "is_credentials_license": true,
  "limited_to_minutes": 43200,
  "license_type_id": null
}
```

### License Types

| Feature | Method and path |
| --- | --- |
| Create type | `POST /license_types` |
| List types | `GET /license_types` |
| Get type | `GET /license_types/{id}` |
| Update type | `PUT /license_types/{id}` |
| Disable type | `DELETE /license_types/{id}` |

### Users

| Feature | Method and path |
| --- | --- |
| Create user | `POST /users` |
| List users | `GET /users` |
| Get user | `GET /users/{id}` |
| Update user | `PUT /users/{id}` |
| Change password | `POST /users/{id}/change_password` |
| Ban user | `POST /users/{id}/ban` |
| Delete user | `DELETE /users/{id}` |
| Bulk adjust memberships | `POST /users/tasks/bulk_adjust_memberships` |
| Bulk set user variable | `POST /users/tasks/bulk_set_user_variable` |
| Bulk delete user variable | `POST /users/tasks/bulk_delete_user_variable` |
| Bulk delete users | `POST /users/tasks/bulk_delete_users` |

### Sessions

| Feature | Method and path |
| --- | --- |
| List active sessions | `GET /sessions` |
| Revoke session | `DELETE /sessions/{session_token}` |

The session list includes user, IP address, hardware ID when available, auth method, issue time, and expiry time.

### Tokens

Management tokens are hashed at rest. The raw token is returned only once during creation.

| Feature | Method and path |
| --- | --- |
| Create token | `POST /tokens` |
| List tokens | `GET /tokens` |
| Revoke token | `DELETE /tokens/{id}` |

Create token request:

```json
{
  "name": "build-server",
  "scopes": ["licenses:read", "users:read"],
  "expires_at": null
}
```

### Subscriptions

| Feature | Method and path |
| --- | --- |
| Create plan | `POST /subscriptions` |
| List plans | `GET /subscriptions` |
| Update plan | `PUT /subscriptions/{id}` |
| Disable plan | `DELETE /subscriptions/{id}` |

Create subscription request:

```json
{
  "name": "Monthly",
  "description": "30-day access",
  "limited_to_minutes": 43200,
  "price_cents": 1999,
  "currency": "USD",
  "is_active": true
}
```

### Resellers

| Feature | Method and path |
| --- | --- |
| Create reseller | `POST /resellers` |
| List resellers | `GET /resellers` |
| Get reseller | `GET /resellers/{id}` |
| Update reseller | `PUT /resellers/{id}` |
| Change reseller password | `POST /resellers/{id}/password` |
| Get reseller balance | `GET /resellers/{id}/balance` |
| Add reseller balance | `POST /resellers/{id}/balance` |
| Disable reseller | `DELETE /resellers/{id}` |

Create reseller request:

```json
{
  "name": "Partner One",
  "username": "partner1",
  "password": "strong-password",
  "is_active": true,
  "max_keys_total": 1000,
  "initial_balance_cents": 5000
}
```

Add reseller balance request:

```json
{
  "amount_cents": 2500
}
```

### Bans And Whitelists

| Feature | Method and path |
| --- | --- |
| Create ban | `POST /bans` |
| List bans | `GET /bans` |
| Get ban | `GET /bans/{id}` |
| Report ban | `POST /bans/{id}/report` |
| Unban | `POST /bans/{id}/unban` |
| Delete ban | `DELETE /bans/{id}` |
| Bulk delete bans | `POST /bans/tasks/bulk_delete_bans` |
| Create whitelist entry | `POST /whitelists` |
| List whitelist entries | `GET /whitelists` |
| Update whitelist entry | `PUT /whitelists/{id}` |
| Disable whitelist entry | `DELETE /whitelists/{id}` |

Whitelist types:

```text
ip_address
hardware_id
user
license
```

### Files

| Feature | Method and path |
| --- | --- |
| Upload file | `POST /files` |
| List files | `GET /files` |
| Get file | `GET /files/{id}` |
| Update file | `PUT /files/{id}` |
| Download file | `GET /files/{id}/download` |
| Delete file | `DELETE /files/{id}` |

### Global Variables

| Feature | Method and path |
| --- | --- |
| Create variable | `POST /variables` |
| List variables | `GET /variables` |
| Get variable | `GET /variables/{name}` |
| Update variable | `PUT /variables/{name}` |
| Delete variable | `DELETE /variables/{name}` |

### Chats

| Feature | Method and path |
| --- | --- |
| Create channel | `POST /chat_channels` |
| List channels | `GET /chat_channels` |
| Update channel | `PUT /chat_channels/{id}` |
| Disable channel | `DELETE /chat_channels/{id}` |
| List messages | `GET /chat_channels/{channel_id}/messages` |
| Create message | `POST /chat_channels/{channel_id}/messages` |

Create message request:

```json
{
  "author_type": "admin",
  "author_name": "Admin",
  "body": "Message text"
}
```

### Webhooks

| Feature | Method and path |
| --- | --- |
| Create webhook | `POST /webhooks` |
| List webhooks | `GET /webhooks` |
| Update webhook | `PUT /webhooks/{id}` |
| Disable webhook | `DELETE /webhooks/{id}` |

Create webhook request:

```json
{
  "name": "billing-events",
  "url": "https://example.com/rageauth/webhook",
  "secret": "webhook-signing-secret",
  "event_types": ["license.created", "user.login"],
  "is_active": true
}
```

Webhook delivery services should sign requests with the webhook secret and reject non-2xx responses for retry handling.

### Logs And Audit Logs

| Feature | Method and path |
| --- | --- |
| Create app log | `POST /logs` |
| List app logs | `GET /logs` |
| Delete app log | `DELETE /logs/{id}` |
| List audit logs | `GET /audit_logs` |
| Create audit log | `POST /audit_logs` |

Audit logs are append-oriented. The dashboard exposes them read-only.

### Analytics

```http
GET /analytics
```

Returns summary metrics, daily user/license/activation counts, reseller activity, and user security details including hardware IDs, GPU hardware IDs, IP addresses, last login, and remaining membership time.

### App Settings And Seller Settings

Application settings are updated through the application endpoint. Seller/reseller behavior is controlled through reseller accounts, reseller limits, license types, and seller settings.

| Feature | Method and path |
| --- | --- |
| Get seller settings | `GET /seller_settings` |
| Update seller settings | `PUT /seller_settings` |

Seller settings request:

```json
{
  "default_license_type_id": "optional-license-type-uuid",
  "max_keys_per_generation": 25,
  "license_generation_cost_cents": 100,
  "allow_hwid_reset": true,
  "allow_add_time": true,
  "allow_view_user_hwid": true,
  "allow_view_user_ips": true
}
```

If `license_generation_cost_cents` is greater than zero, the reseller API deducts that amount per generated key and returns `402` when the reseller balance is insufficient.

## Reseller API

The reseller API is scoped to the authenticated reseller. It cannot create admins or access other reseller accounts.

| Feature | Method and path |
| --- | --- |
| Login | `POST /api/reseller/auth/login` |
| Current reseller | `GET /api/reseller/me` |
| Seller settings | `GET /api/reseller/settings` |
| License types | `GET /api/reseller/license_types` |
| List reseller licenses | `GET /api/reseller/licenses` |
| Generate licenses | `POST /api/reseller/licenses/generate` |
| Analytics | `GET /api/reseller/analytics` |
| View users | `GET /api/reseller/users` |
| Reset user HWID | `POST /api/reseller/users/{user_id}/reset_hwid` |
| Add time | `POST /api/reseller/users/{user_id}/add_time` |

Generate licenses request:

```json
{
  "license_type_id": "license-type-uuid",
  "count": 5
}
```

`license_type_id` can be omitted only when the admin configured a default license type in seller settings.

## Loader Integration Checklist

1. Fetch app context at startup.
2. Generate a stable hardware ID from multiple machine traits, not a single spoofable value.
3. Login with license or username/password through `/api/integration/auth/login`.
4. Store the returned session token only for the current run unless your threat model allows persistent sessions.
5. Send `Authorization: Bearer <session_token>` on protected calls.
6. Enable request signing and response signing for production loaders.
7. Verify TLS certificates and pin the expected certificate/public key when you control deployment.
8. Keep admin keys, reseller credentials, and management tokens out of the loader.
9. Treat every loader-side check as bypassable; enforce access on RageAuth backend APIs.

## Production Security Settings

Set these environment variables before exposing RageAuth outside a trusted LAN:

```env
ENVIRONMENT=production
SECRET_KEY=<high-entropy-jwt-secret>
SECRET_CRYPTO_MASTER_KEY_B64=<base64-encoded-32-byte-key>
FILE_CRYPTO_MASTER_KEY_B64=<base64-encoded-32-byte-key>
REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64=<base64-encoded-32-byte-key>
RESPONSE_SIGNING_KEY_CRYPTO_MASTER_KEY_B64=<base64-encoded-32-byte-key>
CORS_ALLOWED_ORIGINS=https://your-panel.example
TRUSTED_HOSTS=your-api.example,192.168.4.81
FORCE_HTTPS=true
TRUST_PROXY_HEADERS=true
RATE_LIMITING_ENABLED=true
RATE_LIMIT_AUTH_PER_MINUTE=20
RATE_LIMIT_WRITE_PER_MINUTE=120
RATE_LIMIT_GENERAL_PER_MINUTE=600
MAX_REQUEST_BODY_BYTES=52428800
```

Production startup refuses development secrets and wildcard CORS/hosts. Webhook secrets are encrypted at rest with `SECRET_CRYPTO_MASTER_KEY_B64`. Uploaded files can be encrypted with each application's file encryption key.

## Common Errors

| HTTP status | Meaning |
| --- | --- |
| `400` | Malformed request or unsupported operation |
| `401` | Missing, expired, or invalid credentials |
| `403` | Authenticated but blocked, banned, or not allowed |
| `404` | Resource not found |
| `409` | Duplicate name/key or unique conflict |
| `422` | Request body failed validation |
| `500` | Server error; check backend logs |

## Production Notes

- Rotate `SECRET_KEY`, API secrets, admin API keys, and signing keys before real use.
- Use HTTPS only. Do not test production loaders against plain HTTP.
- Back up PostgreSQL and the file storage directory together.
- Run Redis with persistence if session continuity matters after restarts.
- Configure CORS to the dashboard domains you actually use.
- Keep dashboard access behind strong passwords, network controls, or a reverse proxy with additional auth.
