# RageAuth Loader Gateway C++ SDK

This SDK is for loaders that authenticate with a license key through the secure
gateway. It does not contain RageAuth API keys, API secrets, admin keys, request
signing keys, response signing keys, database credentials, or encryption keys.

## Values to give the loader developer

Give the developer only these values:

```text
Gateway URL: https://api.ragebyte.xyz/loader-gateway
Loader version: 1.0.0
TLS public key pin: optional, only if you intentionally enable certificate/public-key pinning
Loader manifest signing key: optional, only if you enable SDK verification of loader status manifests
```

Do not give the developer:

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

Those secrets stay in the Docker `.env` on the server and are used only by the
gateway.

`Loader manifest signing key` is not an admin/API secret. It only lets the SDK
verify that the loader status/update manifest was signed by your gateway. Keep
real RageAuth and gateway admin secrets on the backend only.

## Dependencies

- C++17 or newer
- libcurl with TLS support
- nlohmann/json

## Example build

```bash
g++ -std=c++17 example.cpp -o rageauth-loader -lcurl
```

For MSVC, link against libcurl and make sure `nlohmann/json.hpp` is available in
your include path.

## Minimal usage

```cpp
#include "rageauth_loader_gateway.hpp"

rageauth_loader_gateway::Client client({
    "https://api.ragebyte.xyz/loader-gateway",
    "1.0.0",
    "",       // TLS public key pin, for example sha256//base64-pin
    15,
    "",       // Optional loader manifest signing key
    60,       // Rotate gateway session this many seconds before expiry
    false,    // Require TLS public key pin
    false,    // Allow non-HTTPS outside localhost
    true,     // Auto-rotate short-lived sessions
    256 * 1024, // Maximum response size
    true,     // Send managed presence heartbeats
    20,       // Heartbeat interval in seconds
});

rageauth_loader_gateway::HardwareIds hardware{
    "stable-machine-hwid",
    "stable-gpu-hwid",
};

auto login = client.login("rage-x-x-x", hardware);
auto presence = client.heartbeat(hardware); // Optional immediate check
auto session = client.check_session(hardware);
auto result = client.protected_action(hardware);
client.logout(hardware);
```

To require TLS public key pinning:

```cpp
rageauth_loader_gateway::Client client({
    "https://api.ragebyte.xyz/loader-gateway",
    "1.0.0",
    "sha256//base64-public-key-pin",
    15,
    "loader-manifest-signing-key",
    60,
    true,
    false,
    true,
});
```

`login()` checks the gateway loader status before sending the license. If the
admin panel puts the loader in update mode, the SDK throws
`loader_update_required`. Use `error.title()` and `error.server_message()` for
the message box shown to the user, then close the loader.

If `loader_manifest_signing_key` is set, the SDK verifies the loader status
manifest before accepting online/update status. If the signature is missing or
invalid, it throws `loader_manifest_signature_missing` or
`loader_manifest_signature_invalid`.

After login the gateway returns a short-lived session token and a separate
session proof key. The SDK keeps both in memory, encrypts every authenticated
request body with AES-256-GCM, and signs the encrypted envelope with:

```text
x-session-payload
x-session-timestamp
x-session-nonce
x-session-signature
```

The nonce is accepted once, the timestamp must be recent, and the signature is
bound to the encrypted request body and session token. The gateway encrypts
successful authenticated responses back to the SDK. A copied request, visible
JSON body, or session token without the proof key will be rejected.

The SDK also rotates the temporary gateway session automatically when it is near
expiry. Rotation is an encrypted and signed `/auth/rotate` request that returns
a new session token and proof key, then the gateway revokes the old token.

After a successful login, the SDK starts a managed presence heartbeat every 20
seconds by default. Heartbeats use `/presence/heartbeat` with the same encrypted
body, one-time nonce, session proof, machine HWID, GPU HWID, and loader-version
binding as other authenticated calls. The backend alone determines whether a
session is online. Explicit logout marks it offline immediately; a crash or lost
network connection becomes offline after the server presence timeout (75
seconds by default). Set `auto_presence_heartbeat` to `false` only when the host
application calls `heartbeat(hardware)` itself on a reliable schedule.

## Authentication error handling

`Client` throws `rageauth_loader_gateway::GatewayError` for rejected requests.
Use `error.code()` for application logic and `error.what()` only for display or
logs.

```cpp
try {
    auto login = client.login(license, hardware);
    auto session = client.check_session(hardware);
} catch (const rageauth_loader_gateway::GatewayError& error) {
    if (error.code() == "license_not_found") {
        // License does not exist or cannot be used for this app.
    } else if (error.code() == "hwid_mismatch") {
        // Machine HWID does not match the bound device.
    } else if (error.code() == "gpu_hwid_mismatch") {
        // GPU HWID does not match the gateway session binding.
    } else if (error.code() == "session_expired") {
        // Ask the user to sign in with the license again.
    } else if (error.code() == "loader_update_required") {
        // Show error.title() / error.server_message(), then close the loader.
    }
}
```

Common gateway codes:

```text
license_not_found
license_inactive_or_banned
hwid_mismatch
gpu_hwid_mismatch
session_missing
session_invalid
session_expired
session_revoked
session_signature_missing
session_signature_invalid
session_signature_stale
session_nonce_replayed
session_payload_missing
session_payload_invalid
loader_update_required
loader_version_not_allowed
loader_version_mismatch
loader_manifest_signature_missing
loader_manifest_signature_invalid
tls_pin_mismatch
network_error
```

## Security rules for the loader

- Keep the gateway session token in memory only.
- Keep the session proof key in memory only.
- Keep `LOADER_GATEWAY_REQUIRE_ENCRYPTED_PAYLOADS=true` in production.
- Send both the machine HWID and GPU HWID. The gateway rejects missing device identifiers.
- Do not copy `Client` instances or expose gateway session/proof material to application code.
- Use HTTPS only.
- Enable TLS public-key pinning when the deployment certificate lifecycle is
  stable enough for your release process.
- Keep automatic session rotation enabled.
- Keep automatic presence heartbeat enabled, or call `heartbeat()` every 10-60 seconds.
- Configure loader manifest verification when you can safely distribute the
  manifest verification key to the loader developer.
- Do not trust loader-side checks for paid features; call gateway protected
  endpoints before sensitive server-side actions.
- Do not log license keys, session tokens, HWIDs, or gateway responses containing
  user identifiers.
- Treat `loader_update_required` as fail-closed: show the configured message and
  stop the loader process.
