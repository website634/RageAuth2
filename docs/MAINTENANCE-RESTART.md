# User-Confirmed Maintenance Restart

## Scope

RageAuth V2 can deliver a narrowly defined Windows maintenance-restart
request to one currently authenticated device. It cannot execute a command,
run a program, force applications closed, or silently restart the PC.

The official SDK acts only when all of the following are true:

1. The application was compiled with the feature enabled.
2. The user has a current encrypted and device-bound V2 session.
3. The server delivers an Ed25519-signed `maintenance_restart` manifest.
4. Every application, user, session, device-key, HWID, GPU HWID, loader
   version, action, lifetime, and policy field matches exactly.
5. The user explicitly chooses **Yes** in the local Windows prompt.
6. Windows accepts a non-forced planned restart request.

This is the strongest defensible boundary for a remote maintenance feature.
RageAuth intentionally does not provide an arbitrary remote-command channel.

## State Model

```text
pending -> delivered -> accepted -> scheduled
                     \-> declined
                     \-> expired
pending/delivered -> cancelled
accepted -> failed
```

Only one active command can exist for an application/user pair. State changes
are atomic in Redis in production. The immutable command record is sealed, and
delivery is claimed by the first authenticated device-key identity that
receives it. Normal gateway-session rotation on that same device remains
supported.

Commands have two bounded timers:

- `countdown_seconds`: 30 to 300 seconds
- `expires_in_seconds`: 60 to 600 seconds

The command must be accepted before its expiry. A delivered command cannot be
reassigned to another device key.

## Admin API

All paths below are relative to the V2 gateway base URL.

### Create

```http
POST /admin/v2/maintenance-restarts
Content-Type: application/json
```

```json
{
  "user_id": "rageauth-core-user-id",
  "title": "Maintenance restart",
  "message": "A Windows restart is recommended to finish maintenance.",
  "countdown_seconds": 60,
  "expires_in_seconds": 300
}
```

The schema is exact. Unknown fields, including `command`, `executable`,
`arguments`, `action`, and `force_apps_closed`, are rejected.

Successful response:

```json
{
  "success": true,
  "command": {
    "command_id": "32-character-random-id",
    "application_id": "application-uuid",
    "user_id": "rageauth-core-user-id",
    "title": "Maintenance restart",
    "message": "A Windows restart is recommended to finish maintenance.",
    "countdown_seconds": 60,
    "state": "pending",
    "created_at": "2026-07-30T12:00:00.000Z",
    "expires_at": "2026-07-30T12:05:00.000Z"
  }
}
```

Creating a second active command for the same user returns:

```text
409 maintenance_restart_already_pending
```

### Inspect

```http
GET /admin/v2/maintenance-restarts/<command_id>
```

Inspection uses normal signed admin authentication and returns the current
state and available transition timestamps. Responses use `Cache-Control:
no-store`.

### Cancel

```http
DELETE /admin/v2/maintenance-restarts/<command_id>
```

Only a `pending` or `delivered` command can be cancelled. Later states are
terminal for cancellation and return:

```text
409 maintenance_restart_not_cancellable
```

### Admin Authentication

Every admin request requires:

```text
x-admin-api-key
x-admin-timestamp
x-admin-nonce
x-admin-signature
```

Create and cancel additionally require independent Ed25519 approval:

```text
x-admin-approval-timestamp
x-admin-approval-nonce
x-admin-approval-signature
```

The primary HMAC signature binds the method, exact request target, raw body
SHA-256, timestamp, and nonce. The independent approval binds that complete
primary transcript with purpose `maintenance_restart_command`. Both nonces
are consumed atomically. Canonical signing inputs are documented in
`PRODUCTION-TRUST-SERVICES.md`.

## Loader Delivery

The SDK advertises support in its authenticated heartbeat:

```json
{
  "machine_hwid": "<bound digest>",
  "gpu_hwid": "<bound digest>",
  "loader_version": "2.0.0",
  "maintenance_restart_capability": true
}
```

The heartbeat request is HMAC-authenticated, nonce protected, and encrypted
with the active session key. The response is also encrypted and contains
either:

```json
{
  "success": true,
  "online": true,
  "expires_at": "session-expiry",
  "maintenance_restart": null
}
```

or:

```json
{
  "success": true,
  "online": true,
  "expires_at": "session-expiry",
  "maintenance_restart": {
    "manifest": "rageauth-v2.<key-id>.<payload>.<ed25519-signature>"
  }
}
```

The signed manifest has an exact schema and binds:

```text
application ID
command ID
RageAuth user ID
gateway session binding
device-key ID
machine HWID
GPU HWID
loader version
action = restart
requires_user_confirmation = true
force_apps_closed = false
title and message
countdown
command expiry
signed-token issue and expiry times
```

A signed manifest with an extra field, changed binding, unsafe display text,
excessive lifetime, different action, disabled confirmation, or forced-close
flag is rejected before any prompt is shown.

## C++ Integration

The feature is off by default. Enable it only after product, support, and
privacy policies approve the user experience.

Production build:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-production.ps1 `
  -EnableUserConfirmedMaintenanceRestart
```

Custom integration:

```cpp
rageauth_loader_gateway_v2::Config config{};
// Set the normal public URL, application, Ed25519 key, and TLS pins.
config.enable_user_confirmed_maintenance_restart = true;

rageauth_loader_gateway_v2::Client client(std::move(config));
const auto hardware =
    rageauth_loader_gateway_v2::HardwareIds::collect(
        RAGEAUTH_V2_APPLICATION_ID
    );

const auto login = client.login(license, hardware);
if (!login.success) {
    throw std::runtime_error("RageAuth login failed");
}

const auto presence = client.heartbeat(hardware);
if (presence.maintenance_restart.available) {
    const auto resolution =
        client.prompt_and_resolve_maintenance_restart(
            presence.maintenance_restart,
            hardware
        );

    if (resolution.user_approved &&
        !resolution.restart_scheduled) {
        show_error("Windows could not schedule the approved restart.");
    }
}
```

Call the prompt method from the loader's UI/main-thread workflow, not from a
network callback or while holding an application lock. Continue normal
heartbeats while the loader remains open.

`prompt_and_resolve_maintenance_restart()` displays a native Yes/No warning
dialog whose default choice is No. It reports the decision through the
encrypted session before requesting the restart. When approved, the SDK calls
the Windows planned-shutdown API with:

```text
reboot = true
force applications closed = false
reason = planned application maintenance
```

The SDK requests `SeShutdownPrivilege` only for that API call and restores the
previous token privilege afterward. Open applications can still delay or
block shutdown to protect unsaved work.

The lower-level `resolve_maintenance_restart(command, true, hardware)` method
must be called only after an explicit local user action. The official example
uses the prompt wrapper.

## Decision And Result Endpoints

The SDK uses these encrypted authenticated endpoints:

```http
POST /v2/maintenance/restart/decision
```

```json
{
  "machine_hwid": "<bound digest>",
  "gpu_hwid": "<bound digest>",
  "loader_version": "2.0.0",
  "command_id": "32-character-random-id",
  "decision": "accepted"
}
```

`decision` is exactly `accepted` or `declined`.

```http
POST /v2/maintenance/restart/result
```

```json
{
  "machine_hwid": "<bound digest>",
  "gpu_hwid": "<bound digest>",
  "loader_version": "2.0.0",
  "command_id": "32-character-random-id",
  "result": "scheduled"
}
```

`result` is exactly `scheduled` or `failed`, and is accepted only after the
same session/device has recorded `accepted`. Both endpoints remain available
while loader status is `update`, so the result can still be acknowledged.

Invalid, stale, replayed, cross-user, cross-application, cross-device, or
out-of-order transitions fail with encrypted:

```text
409 maintenance_restart_unavailable
```

## Audit Events

The gateway records bounded, redacted events:

```text
maintenance_restart_created
maintenance_restart_delivered
maintenance_restart_accepted
maintenance_restart_declined
maintenance_restart_scheduled
maintenance_restart_failed
maintenance_restart_cancelled
maintenance_restart_unavailable
```

The command ID is shortened or hashed for routine events. Titles and message
bodies are not copied into security logs.

## Security Limits

- A modified loader can ignore the command, fake its own UI, or refuse to
  restart. Server cryptography cannot force honest behavior on an
  attacker-controlled PC.
- This mechanism does not prove that Windows actually restarted. `scheduled`
  means the Windows API accepted the request.
- If result reporting loses network connectivity after Windows accepts the
  request, the server can remain at `accepted`.
- A compromised gateway, independent approval signer, or Windows
  administrator remains inside its trust domain.
- This feature must never be expanded into generic command, executable,
  script, PowerShell, argument, forced-shutdown, or silent-action support.

Keep the feature disabled unless the deployment has Redis, signed admin
requests, independent approval, append-only audit shipping, and an approved
user-facing maintenance policy.
