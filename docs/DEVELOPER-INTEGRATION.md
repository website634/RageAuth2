# C++ Developer Integration

## What You Receive

Your RageAuth administrator supplies public deployment values:

```text
RAGEAUTH_V2_GATEWAY_URL
RAGEAUTH_V2_APPLICATION_ID
RAGEAUTH_V2_LOADER_VERSION
RAGEAUTH_V2_SIGNING_KEY_ID
RAGEAUTH_V2_SERVER_PUBLIC_KEY
RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID (during rotation)
RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY (during rotation)
RAGEAUTH_V2_TLS_SPKI_PIN
```

These identify the server. They do not grant admin access. You must not request
or embed API secrets, admin keys, private signing keys, backend encryption keys,
Redis credentials, webhook URLs, or a permanent license.

## Add The SDK

Copy the four public headers from the SDK package into your project and link:

```text
libcurl
libsodium
nlohmann/json
bcrypt
ncrypt
advapi32
setupapi
uuid
```

The supplied CMake project uses pinned vcpkg dependencies and a static x64
runtime.

## Initialize Once

```cpp
#include "rageauth_loader_gateway_v2.hpp"

rageauth_loader_gateway_v2::Config make_rageauth_config() {
    rageauth_loader_gateway_v2::Config config{};
    config.gateway_url = RAGEAUTH_V2_GATEWAY_URL;
    config.application_id = RAGEAUTH_V2_APPLICATION_ID;
    config.loader_version = RAGEAUTH_V2_LOADER_VERSION;
    config.server_signing_key_id = RAGEAUTH_V2_SIGNING_KEY_ID;
    config.server_signing_public_key =
        RAGEAUTH_V2_SERVER_PUBLIC_KEY;
    config.secondary_server_signing_key_id =
        RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID;
    config.secondary_server_signing_public_key =
        RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY;
    config.pinned_public_key_sha256 =
        RAGEAUTH_V2_TLS_SPKI_PIN;

    config.require_tls_public_key_pin = true;
    config.allow_insecure_http = false;
    config.require_encrypted_responses = true;
    config.auto_rotate_session = true;
    config.session_rotation_window_seconds = 60;
    config.auto_presence_heartbeat = true;
    config.presence_heartbeat_seconds = 20;
    config.enable_user_confirmed_maintenance_restart = false;

    // Enable only after presenting the matching privacy notice.
    config.hardware_inventory_provider = [] {
        return rageauth_hardware_inventory::collect(
            "privacy-notice-2026-07",
            rageauth_hardware_inventory::
                CollectionOptions::extended()
        );
    };
    return config;
}
```

Use a single `Client` instance for one signed-in loader session. Do not copy,
move, serialize, or expose it.

Leave `device_attestation_provider` unset for the supported single-host
profile. Users do not need TPM, Secure Boot, HVCI, virtualization, or BIOS
changes. The separate external-trust profile may supply a reviewed
`DeviceAttestationProvider`; its verifier and evidence contract are documented
in `PRODUCTION-TRUST-SERVICES.md`.

The hardware-inventory callback is optional and disabled when unset.
`collect(consent)` selects the bounded hardware-only profile. The explicit
`CollectionOptions::extended()` profile adds security posture,
registry-reported applications, active adapter/DNS configuration, Windows Time
configuration, and displays. Both run only during license login and send data
inside the encrypted pre-authentication envelope. The consent version must
identify the exact notice shown to the user. Collection scope, exclusions,
limits, storage protection, admin access, and deletion are documented in
`HARDWARE-INVENTORY.md`.

## License Login

```cpp
const auto hardware =
    rageauth_loader_gateway_v2::HardwareIds::collect(
        RAGEAUTH_V2_APPLICATION_ID
    );
rageauth_loader_gateway_v2::Client rageauth(
    make_rageauth_config()
);

std::string license = read_hidden_license();
try {
    const auto result = rageauth.login(license, hardware);
    SecureZeroMemory(license.data(), license.size());
    license.clear();
    if (!result.success) {
        throw std::runtime_error("Login failed");
    }
    show_duration(
        rageauth_loader_gateway_v2::format_license_time(
            result.membership
        )
    );
} catch (...) {
    SecureZeroMemory(license.data(), license.size());
    license.clear();
    throw;
}
```

The user can enter the same license on every launch. A restart reopens the same
persisted device key and recomputes stable HWID/GPU identifiers. Do not cache a
permanent "authenticated" flag.

## Check Duration

```cpp
const auto session = rageauth.check_session(hardware);
if (!session.success || !session.membership.is_active) {
    throw std::runtime_error("Membership is inactive");
}

if (session.membership.is_lifetime) {
    show_duration("Lifetime");
} else {
    show_duration(
        rageauth_loader_gateway_v2::format_license_time(
            session.membership
        )
    );
}
```

`active_until` and `remaining_seconds` are server values. Do not calculate
authorization from the local clock.

## Fetch Application Data

Application metadata, public variables, protected file metadata, the current
user identity, and current membership are available through the same encrypted,
signed, nonce-bound V2 session:

```cpp
const auto context = rageauth.fetch_context(hardware);
if (!context.success ||
    context.application_id != RAGEAUTH_V2_APPLICATION_ID) {
    throw std::runtime_error("Application context failed");
}

for (const auto& variable : context.variables) {
    consume_application_variable(variable.name, variable.value);
}
```

The SDK enforces field and collection limits before returning this data. Do not
log variable values or treat a locally cached copy as authorization.

## User Variables

User variables belong to the currently authenticated user and application. The
SDK never accepts a user ID or application ID for these calls, which prevents a
client from crossing either boundary.

```cpp
const auto variables = rageauth.list_user_variables(hardware);
for (const auto& variable : variables) {
    consume_user_setting(variable.name, variable.value);
}

const auto saved = rageauth.set_user_variable(
    "ui_theme",
    "dark",
    hardware
);

const auto current = rageauth.get_user_variable(
    "ui_theme",
    hardware
);
```

Names are limited to 64 safe display characters and 256 UTF-8 bytes; `.`, `..`,
and path separators are rejected. Values are bounded UTF-8 text up to 4096
bytes and may be empty. The list is limited to 1024 unique entries and 128 KiB
aggregate data. All three operations use encrypted, signed,
nonce-bound V2 session requests and encrypted responses. Do not store backend
secrets in a value that is intentionally returned to an end-user device.

## Protected Operation

```cpp
const auto issued = rageauth.protected_action(hardware);
const std::string ticket =
    issued.at("artifact_ticket").get<std::string>();

const auto authorization =
    rageauth.redeem_artifact_ticket(ticket, hardware);
if (!authorization.success ||
    !authorization.authorization_consumed) {
    throw std::runtime_error("Authorization failed");
}

verify_expected_artifact(
    authorization.artifact_id,
    authorization.artifact_sha256
);
invoke_server_held_operation(authorization.manifest);
```

Do not replace `invoke_server_held_operation` with a local success branch that
unlocks the only protected copy.

For a downloadable artifact, use the verified callback API:

```cpp
rageauth.download_artifact_to(
    ticket,
    hardware,
    [&](const unsigned char* data, size_t size) {
        consume_verified_artifact(data, size);
    }
);
```

The callback is invoked once, after the complete size and signed SHA-256 are
verified. Transport remains chunked, but the SDK buffers at most
`max_artifact_bytes` before exposing bytes. Keep that limit as small as the
product allows. The callback must not call any method on the same `Client`;
reentry fails with `artifact_sink_reentry`.

## Loader Update State

`login()` checks signed loader status first. You can also call:

```cpp
const auto status = rageauth.check_loader_status();
if (status.status == "update") {
    show_message(status.title, status.message);
    return;
}
```

Never display an unsigned network message.

## User-Confirmed Maintenance Restart

This optional capability is disabled by default. Enable it in the guarded
production build with:

```powershell
.\scripts\build-production.ps1 `
  -EnableUserConfirmedMaintenanceRestart
```

Then process the verified command from a normal UI/main-thread workflow:

```cpp
config.enable_user_confirmed_maintenance_restart = true;

const auto presence = rageauth.heartbeat(hardware);
if (presence.maintenance_restart.available) {
    const auto result =
        rageauth.prompt_and_resolve_maintenance_restart(
            presence.maintenance_restart,
            hardware
        );
    if (result.user_approved &&
        !result.restart_scheduled) {
        show_error(
            "Windows could not schedule the approved restart."
        );
    }
}
```

The SDK verifies the Ed25519 manifest and every session, user, device-key,
HWID, GPU, application, loader, policy, and expiry binding before showing a
native Yes/No prompt. The default is No. Windows is called only after a local
Yes response, and applications are never forced closed. Do not call
`resolve_maintenance_restart(..., true, ...)` without an explicit local user
action. The complete API and state model are in
`MAINTENANCE-RESTART.md`.

## Error Mapping

Use the SDK's stable end-user mapping instead of maintaining a second mapping:

```cpp
catch (const rageauth_loader_gateway_v2::GatewayError& error) {
    show_error(error.display_message());
    write_local_diagnostic(
        error.user_code(),
        error.code(),
        error.status_code(),
        error.support_id()
    );
}
```

The principal stable categories are:

| User code | Message |
| --- | --- |
| `RA2-001` | Signed loader update/offline state |
| `RA2-002` | Verified connection unavailable |
| `RA2-101` | License not found for this application |
| `RA2-102` | License inactive, expired, frozen, banned, or not active yet |
| `RA2-103` | Machine/HWID reset required |
| `RA2-104` | GPU ID reset required |
| `RA2-105` | V2 device possession-key reset required |
| `RA2-106` | Wrong application |
| `RA2-107` | Loader version unsupported |
| `RA2-108` | Configured device security policy rejected the device |
| `RA2-201` | Rate limited |
| `RA2-202` | Session expired or revoked; enter the license again |
| `RA2-203` | System time outside the secure request window |
| `RA2-204` | Invalid official-loader protocol request |
| `RA2-301` | Protected artifact failed availability/integrity checks |
| `RA2-401` | TLS, signature, or cryptographic verification failed |
| `RA2-402` | Authenticated response violated the V2 schema |
| `RA2-501` | RageAuth service error |
| `RA2-502` | Authentication rejected without a more specific safe reason |
| `RA2-599` | Unknown fail-closed error |

Treat all unknown security errors as denied. The bounded `support_id()` is the
server request correlation ID; it contains no token or customer secret.

## Key Rotation

During Ed25519 rotation, set:

```cpp
config.secondary_server_signing_key_id = "next-key-id";
config.secondary_server_signing_public_key =
    "NEXT_BASE64URL_ED25519_PUBLIC_KEY";
```

During TLS key rotation, compile two pins separated by `;`:

```text
sha256//CURRENT_PIN=;sha256//NEXT_PIN=
```

Deploy the overlap build before changing server keys. Remove the old key only
after the minimum supported loader version has moved to the new trust set.

## Local Development

Loopback HTTP is allowed only when both are true:

```cpp
config.gateway_url = "http://127.0.0.1:3000";
config.allow_insecure_http = true;
```

Lookalike hosts, URL credentials, redirects, query strings, fragments, and
non-loopback HTTP are rejected.
