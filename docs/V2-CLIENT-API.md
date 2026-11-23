# RageAuth V2 Client API

This is the supported application-facing contract for the RageAuth V2 Windows
C++ SDK. Applications should integrate through
`rageauth_loader_gateway_v2.hpp`; direct HTTP implementations are unsupported
because they must reproduce the complete signed, encrypted, device-bound
protocol without weakening it.

## Integration Values

The loader developer receives only public deployment identity and trust
material:

```text
Gateway HTTPS URL
Application UUID
Allowed loader version
Current Ed25519 verification key ID and public key
Optional next Ed25519 verification key ID and public key
Current and backup TLS SPKI pins
```

Never place application API secrets, admin keys, request-signing keys, response
signing keys, database credentials, Redis credentials, private signing keys, or
real customer licenses in a loader. Each V2 application receives a separate
configuration and must not reuse another application's identity or trust
profile.

## Supported Client Operations

| SDK operation | Purpose | Authorization behavior |
| --- | --- | --- |
| `check_loader_status()` | Read the signed online/update/offline state and operator message | Signed before login; an unverified message is never shown |
| `login(license, hardware)` | Authenticate a license and bind/verify machine, GPU, and device possession key | One-use challenge, encrypted pre-auth envelope, device proof, short-lived session |
| `check_session(hardware)` | Recheck current membership and retrieve remaining duration | Encrypted, signed, nonce-bound, and device-bound |
| `fetch_context(hardware)` | Fetch application identity, public variables, protected file metadata, user identity, membership, and server time | Same authenticated V2 session envelope |
| `list_user_variables(hardware)` | List current user's bounded key/value data | Same authenticated V2 session envelope |
| `get_user_variable(name, hardware)` | Find one variable from the authenticated list | Name validated locally; absence fails with `user_variable_not_found` |
| `set_user_variable(name, value, hardware)` | Create or update one current-user variable | Server session determines user and application; client cannot select either |
| `heartbeat(hardware)` | Maintain online presence and receive an optional signed maintenance command | Session/device bound; restart always requires local confirmation |
| `protected_action(hardware)` | Issue a one-use protected-artifact ticket after membership recheck | Short-lived and bound to the complete session/device context |
| `redeem_artifact_ticket(ticket, hardware)` | Consume a ticket and obtain a signed artifact manifest | Rechecks membership and rejects replay or cross-session use |
| `download_artifact_to(...)` | Download encrypted chunks and expose bytes only after whole-file verification | Verifies signed identity, size, sequence, per-chunk hashes, and final SHA-256 |
| `logout(hardware)` | Revoke the gateway session and mark the core session offline | Encrypted request; local session material is erased |

Session rotation and presence heartbeats are automatic when enabled in the
configuration. Session tokens are memory-only and are not a replacement for
the user's license. The user may enter the same license on each launch; access
continues when membership, possession key, HWID, and GPU binding remain valid.

## Minimal C++ Flow

```cpp
#include "rageauth_loader_gateway_v2.hpp"

const auto hardware =
    rageauth_loader_gateway_v2::HardwareIds::collect(
        RAGEAUTH_V2_APPLICATION_ID
    );

rageauth_loader_gateway_v2::Client client(
    make_rageauth_config()
);

std::string license = read_hidden_license();
try {
    const auto login = client.login(license, hardware);
    SecureZeroMemory(license.data(), license.size());
    license.clear();

    if (!login.success || !login.membership.is_active) {
        throw std::runtime_error("RageAuth access denied");
    }

    show_duration(
        rageauth_loader_gateway_v2::format_license_time(
            login.membership
        )
    );

    const auto context = client.fetch_context(hardware);
    if (!context.success ||
        context.application_id != RAGEAUTH_V2_APPLICATION_ID) {
        throw std::runtime_error("Application context mismatch");
    }

    for (const auto& variable : context.variables) {
        consume_public_application_value(variable.name, variable.value);
    }

    client.logout(hardware);
} catch (...) {
    SecureZeroMemory(license.data(), license.size());
    license.clear();
    throw;
}
```

`active_until`, `remaining_seconds`, and the formatted duration come from
authenticated server data. Never authorize from the local clock or a cached
success flag.

## User Variables

User variables are scoped by the authenticated core session. The caller cannot
provide a user ID or application ID. Names contain 1-64 safe display
characters, use at most 256 UTF-8 bytes, and cannot be `.`, `..`, or contain a
path separator. Values are UTF-8 safe display text up to 4096 bytes and may be
empty. Responses are limited to 1024 unique variables and 128 KiB aggregate
name/value data.

```cpp
const auto preferences = client.list_user_variables(hardware);
for (const auto& entry : preferences) {
    consume_user_value(entry.name, entry.value);
}

const auto updated = client.set_user_variable(
    "ui_theme",
    "dark",
    hardware
);

const auto current = client.get_user_variable(
    "ui_theme",
    hardware
);
```

Do not put backend secrets in application or user variables. A value returned
to a loader is observable by a user who controls that computer.

## Errors And Troubleshooting

Catch `GatewayError`, show `display_message()`, and include `support_id()` when
the user contacts support:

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

| User code | Meaning | User action |
| --- | --- | --- |
| `RA2-001` | Signed update/offline state | Read the verified operator message and wait |
| `RA2-002` | Verified connection unavailable | Check connectivity; do not disable TLS verification |
| `RA2-101` | License not found for this application | Check the exact key and product |
| `RA2-102` | Inactive, expired, frozen, banned, or not-yet-active membership | Contact the seller/admin |
| `RA2-103` | Machine HWID mismatch | Request a machine-HWID reset |
| `RA2-104` | GPU ID mismatch | Request a separate GPU reset |
| `RA2-105` | Device possession-key mismatch | Use the signed device recovery/reset process |
| `RA2-106` | Wrong application | Use the SDK build issued for this product |
| `RA2-107` | Unsupported loader version | Install the signed current loader |
| `RA2-108` | Configured device policy rejected the device | Contact support with the support ID |
| `RA2-201` | Rate limited | Wait before trying again |
| `RA2-202` | Session expired or revoked | Enter the same license again |
| `RA2-203` | Clock outside the request window | Correct Windows time synchronization |
| `RA2-204` | Invalid official-loader protocol request | Update the official loader |
| `RA2-301` | Artifact unavailable or failed verification | Stop; do not run partial/unverified bytes |
| `RA2-401` | TLS, signature, or cryptographic verification failed | Stop; do not bypass certificate or pin checks |
| `RA2-402` | Authenticated response violated the V2 schema | Stop and report the support ID |
| `RA2-501` | RageAuth service error | Retry only when the SDK marks it retryable |
| `RA2-502` | Authentication rejected without a safer detail | Contact support with the support ID |
| `RA2-599` | Unknown fail-closed error | Stop and contact support |

## Deliberately Unsupported

V2 is license-only. It does not expose username/password login, registration,
password reset, account upgrade, or client-side administrative key management.
Those old account flows are not required for a license-only loader.

There is no developer loader/file upload endpoint in V1 or V2. The V2 SDK can
retrieve only the server-selected protected artifact through the one-use
ticket flow. Trusted administrative automation uses the separately documented
signed Admin API and must run on a backend, never in browser JavaScript or a
loader executable.

## Direct HTTP Endpoint Reference

These paths document what the official SDK uses. They are not a promise that a
custom HTTP client is supported.

| Method | Path |
| --- | --- |
| `POST` | `/v2/loader/status` |
| `POST` | `/v2/auth/challenge` |
| `POST` | `/v2/auth/login` |
| `POST` | `/auth/session` |
| `POST` | `/v2/protected/context` |
| `POST` | `/v2/protected/user-variables/list` |
| `POST` | `/v2/protected/user-variables/set` |
| `POST` | `/presence/heartbeat` |
| `POST` | `/v2/auth/rotate` |
| `POST` | `/v2/protected/action` |
| `POST` | `/v2/artifact/redeem` |
| `POST` | `/v2/artifact/chunk` |
| `POST` | `/auth/logout` |

Except for the signed pre-login status/challenge flow, V2 request and response
bodies are AES-256-GCM envelopes. Requests also carry a session-derived HMAC,
timestamp, one-use nonce, and bearer session. TLS hostname verification and
SPKI pinning remain mandatory. See `PROTOCOL.md` for the normative wire
contract and `DEVELOPER-INTEGRATION.md` for the supported integration flow.
