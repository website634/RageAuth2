# RageAuth Loader Gateway C++ SDK

This is the Windows C++17 client for license-only authentication through the
RageAuth loader gateway. The loader sends a license key plus stable machine and
GPU identifiers. A successful login creates a short-lived, device-bound session.

The package is production-oriented, but no desktop binary can be made
uncrackable. Keep final authorization and valuable operations on the server.
Read `SECURITY.md` before releasing a loader.

## Files

```text
rageauth_loader_gateway.hpp  Header-only SDK
example.cpp                  Complete Windows integration example
CMakeLists.txt               Hardened Release build
vcpkg.json                   Official dependency manifest
SECURITY.md                  Threat boundary and release checklist
```

## Values for the loader developer

```text
Gateway URL: https://api.ragebyte.xyz/loader-gateway
Loader protocol version: 1.0.0
TLS SPKI pin: optional; supply it only with a tested pin-rotation process
```

Do not give a loader developer or embed in the binary:

```text
RageAuth API key or API secret
Admin API key
Request or response signing key
Files encryption key
Database credentials
Backend session/encryption secrets
Gateway trusted-client credentials
```

Those values remain in the production server environment. The SDK does not need
them.

## Requirements

- Windows 10/11 x64
- Visual Studio Build Tools with Desktop development with C++
- CMake 3.24 or newer
- C++17
- official libcurl with TLS support
- official nlohmann/json
- vcpkg is recommended

The cryptographic implementation in this release uses Windows CNG. Non-Windows
builds intentionally fail at runtime and are not production-supported.

## Production build

Set `VCPKG_ROOT` to a vcpkg checkout, then run from this directory:

```powershell
cmake -S . -B build `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows-static
cmake --build build --config Release
```

To enable TLS SPKI pinning for a release:

```powershell
cmake -S . -B build `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows-static `
  -DRAGEAUTH_TLS_SPKI_PIN="sha256//BASE64_SPKI_HASH"
cmake --build build --config Release
```

An incorrect or expired pin fails closed with `tls_pin_mismatch`. Standard CA
and hostname validation remains enabled even when no pin is configured. Do not
enable pinning without a backup-pin and certificate rotation procedure.

## Integration

Prefer named configuration assignments so future SDK fields do not silently
change aggregate-initializer behavior:

```cpp
rageauth_loader_gateway::Config config{};
config.gateway_url = "https://api.ragebyte.xyz/loader-gateway";
config.loader_version = "1.0.0";
config.timeout_seconds = 15;
config.allow_insecure_http = false;
config.auto_rotate_session = true;
config.session_rotation_window_seconds = 60;
config.auto_presence_heartbeat = true;
config.presence_heartbeat_seconds = 20;
config.require_encrypted_responses = true;

rageauth_loader_gateway::Client client(std::move(config));
rageauth_loader_gateway::HardwareIds hardware{
    stable_machine_hwid,
    stable_gpu_hwid,
};

auto login = client.login(license, hardware);
auto session = client.check_session(hardware);
client.protected_action(hardware);

// Start protected functionality only after the server checks above pass.

client.logout(hardware);
```

`example.cpp` includes Windows machine/GPU fingerprint generation, hidden license
input, license-memory clearing, error mapping, encrypted-response enforcement,
protected-action authorization, and best-effort logout on failures.

Do not change the HWID algorithms after release without deliberately resetting
existing bindings. Hardware IDs are binding signals, not secrets, and must not
replace server-side authorization.

## Protocol security

`login()` checks loader status before transmitting the license. If the panel puts
the loader into update mode, it throws `loader_update_required` with the admin's
custom title and message.

After login, the gateway returns a short-lived session token and a separate
proof key. Both remain private inside `Client`. Each authenticated request:

1. Encrypts the JSON body with AES-256-GCM.
2. Binds encryption to the HTTP method, path, direction, and session.
3. Adds a recent timestamp and cryptographically random one-time nonce.
4. Signs the encrypted envelope with the session proof key.
5. Includes machine HWID, GPU HWID, and loader version in binding checks.

Successful authenticated responses must also be AES-256-GCM envelopes. The SDK
rejects a plaintext success as `session_payload_missing`, preventing response
encryption downgrade.

The gateway accepts each nonce once and rejects stale timestamps, altered
payloads, copied requests, wrong devices, revoked sessions, and invalid loader
versions. Automatic session rotation replaces and revokes temporary credentials
before expiry.

Managed presence heartbeats run every 20 seconds by default. Explicit logout
marks the session offline immediately. A crash or lost network connection ages
offline after the server timeout, currently 75 seconds.

## Error handling

Catch `rageauth_loader_gateway::GatewayError` and branch on `error.code()`:

```cpp
try {
    client.login(license, hardware);
} catch (const rageauth_loader_gateway::GatewayError& error) {
    if (error.code() == "license_not_found") {
        // Unknown key.
    } else if (error.code() == "license_inactive_or_banned") {
        // Expired, disabled, or banned key.
    } else if (error.code() == "hwid_mismatch") {
        // Machine binding mismatch.
    } else if (error.code() == "gpu_hwid_mismatch") {
        // GPU binding mismatch.
    } else if (error.code() == "loader_update_required") {
        // Display error.title()/error.server_message(), then close.
    }
}
```

Common codes:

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

## Loader-status signatures

`Config::loader_manifest_signing_key` supports the current HMAC-SHA-256 status
manifest. Never reuse an API or backend secret for this field. Because a local
HMAC key can be recovered from a desktop binary, treat this feature as defense
in depth only. Authenticode-sign releases and use HTTPS/TLS pinning for the
current production design; use asymmetric signatures for publisher-grade update
manifest verification.
