# RageAuth C++ SDK V2 Release Candidate

This Windows C++17 SDK is the isolated v2 release candidate for RageAuth
license-only loaders. This source tree contains no real application IDs,
licenses, private keys, or backend secrets. A build is production only after
its deployment-specific public trust values are injected, all release gates
pass, and the resulting binary is signed by the controlled release process.

The login experience remains simple:

1. The user enters the same license whenever they launch the loader.
2. The SDK derives stable machine and GPU subsystem identifiers.
3. A persisted, non-exportable Windows CNG device key proves that this is the
   enrolled Windows device.
4. RageAuth validates the license and returns a short-lived signed session.
5. Sensitive requests are encrypted, signed, one-use, and device-bound.
6. A bounded retry obtains a fresh challenge only after an authenticated
   transient gateway dependency failure; key, HWID, GPU, policy, and signature
   failures are never retried.

No client program running on an attacker-controlled PC is literally
uncrackable. The security objective is narrower and enforceable: a patched
local UI, forged gateway, copied license, copied HWID, or replayed network
request must not obtain the real server-held authorization or protected
operation. Read `SECURITY.md` and `docs/THREAT-MODEL.md` before integration.

## Public Values For The Loader

The loader developer receives only:

```text
Gateway HTTPS URL
Application UUID
Allowed loader version
Current Ed25519 verification key ID and public key
Optional secondary Ed25519 key ID and public key during rotation
Current and backup TLS SPKI pins
```

Never send or embed:

```text
RageAuth API key or API secret
RageAuth request-signing key
Gateway admin API key or admin signing key
Ed25519 private signing key
Backend session or encryption secrets
Redis, database, webhook, or file-encryption credentials
Real test or customer license keys
```

## Requirements

- Windows 10 or Windows 11, x64
- Visual Studio Build Tools with Desktop development with C++
- MSVC Spectre-mitigated libraries for the production x64 toolset
- CMake 3.24 or newer
- vcpkg
- C++17
- libcurl 8.21.0 or the reviewed replacement
- libsodium 1.0.22 or the reviewed replacement
- nlohmann/json 3.12.0 or the reviewed replacement

The package uses Windows CNG for P-256 device keys and AES-GCM. The supplied
implementation intentionally supports Windows only.

## Production Build

Set the public deployment trust values and immutable source identity, then run
the guarded build script:

```powershell
$env:RAGEAUTH_V2_GATEWAY_URL = "https://gateway.your-domain.example/loader-gateway"
$env:RAGEAUTH_V2_APPLICATION_ID = "YOUR_APPLICATION_UUID"
$env:RAGEAUTH_V2_LOADER_VERSION = "2.0.0"
$env:RAGEAUTH_V2_ARTIFACT_ID = "loader-win64"
$env:RAGEAUTH_V2_SIGNING_KEY_ID = "YOUR_PUBLIC_KEY_ID"
$env:RAGEAUTH_V2_SERVER_PUBLIC_KEY = "YOUR_BASE64URL_ED25519_PUBLIC_KEY"
$env:RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID = "YOUR_NEXT_PUBLIC_KEY_ID"
$env:RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY = "YOUR_NEXT_BASE64URL_ED25519_PUBLIC_KEY"
$env:RAGEAUTH_V2_TLS_SPKI_PIN = "sha256//CURRENT_PIN=;sha256//BACKUP_PIN="
$env:RAGEAUTH_SOURCE_URI = "https://github.com/your-org/your-private-repository.git"
$env:RAGEAUTH_SOURCE_REVISION = "FULL_40_CHARACTER_GIT_COMMIT"

powershell -ExecutionPolicy Bypass -File .\scripts\build-production.ps1
```

The script validates configuration, forces disconnected-review mode off, builds
Release with compiler hardening and warnings as errors, optionally runs MSVC
static analysis, enables Spectre mitigations, rejects compiler diagnostics,
runs CTest, verifies PE mitigations, and records the unsigned artifact digest.
Placeholder, loopback, `.invalid`, malformed UUID, invalid Ed25519 point, and
placeholder pin values are rejected before a production build.

The resulting executable is not a release artifact yet. The controlled release
operator must run `scripts/sign-release.ps1` with an Authenticode code-signing
certificate and a separate KMS, HSM, or hardware-token Cosign key. That script
timestamps the final executable first, generates provenance over those final
signed bytes, signs the provenance, and verifies both signatures and the final
digest before release.

Example controlled signing invocation:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\sign-release.ps1 `
  -InputPath .\build-production\Release\rageauth-v2-example.exe `
  -CertificateThumbprint "EXPECTED_40_HEX_CODE_SIGNING_THUMBPRINT" `
  -TimestampUrl "http://timestamp.digicert.com" `
  -ProvenanceKeyReference "pkcs11:YOUR_PROTECTED_COSIGN_KEY" `
  -ProvenanceVerificationKey ".\release-public-key.pem" `
  -SignToolTimeoutSeconds 120
```

The timestamp token is cryptographically verified by Authenticode. The release
script rejects credentials, fragments, non-HTTP(S) timestamp endpoints,
untrusted timestamps, unexpected signer certificates, missing provenance, and
provenance that does not describe the final signed bytes.

The local release-ordering test uses a temporary self-signed code certificate
without adding it to the trusted-root store:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\test-release-pipeline.ps1
```

These are public trust anchors, not server secrets. Obtain their real values
through the controlled RageAuth release process.

Optional device inventory remains off unless explicitly enabled. The extended
profile also requires the hardware-inventory switch and a deployment-specific
privacy notice version:

```powershell
$env:RAGEAUTH_HARDWARE_INVENTORY_CONSENT_VERSION = "privacy-notice-2026-07"

powershell -ExecutionPolicy Bypass -File .\scripts\build-production.ps1 `
  -EnableHardwareInventory `
  -EnableExtendedDeviceTelemetry
```

User-confirmed maintenance restart is also a separate, disabled-by-default
build capability:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-production.ps1 `
  -EnableUserConfirmedMaintenanceRestart
```

It accepts only a signed restart manifest bound to the current session and
device, displays a native Yes/No prompt, and never forces applications closed.
It is not a generic remote-command channel. See
`docs/MAINTENANCE-RESTART.md`.

## Disconnected Review Build

This command builds with deliberately unusable values for local review only:

```powershell
cmake -S . -B build -A x64 `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-ra `
  -DVCPKG_OVERLAY_TRIPLETS="triplets" `
  -DRAGEAUTH_ALLOW_DISCONNECTED_REVIEW_CONFIG=ON `
  -DRAGEAUTH_V2_GATEWAY_URL="https://gateway.example.invalid/loader-gateway" `
  -DRAGEAUTH_V2_APPLICATION_ID="00000000-0000-4000-8000-000000000000" `
  -DRAGEAUTH_V2_LOADER_VERSION="2.0.0" `
  -DRAGEAUTH_V2_ARTIFACT_ID="loader-win64" `
  -DRAGEAUTH_V2_SIGNING_KEY_ID="deployment-key-id" `
  -DRAGEAUTH_V2_SERVER_PUBLIC_KEY="BASE64URL_ED25519_PUBLIC_KEY" `
  -DRAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID="next-deployment-key-id" `
  -DRAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY="NEXT_BASE64URL_ED25519_PUBLIC_KEY" `
  -DRAGEAUTH_V2_TLS_SPKI_PIN="sha256//CURRENT_PIN=;sha256//BACKUP_PIN="

cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The disconnected example refuses to make a request. Never distribute a binary
built with `RAGEAUTH_ALLOW_DISCONNECTED_REVIEW_CONFIG=ON`. HTTPS, hostname
validation, TLS public-key pinning, signed server messages, encrypted responses,
rotation, and heartbeats fail closed by default.

## Minimal Integration

```cpp
#include "rageauth_loader_gateway_v2.hpp"

rageauth_loader_gateway_v2::Config config{};
config.gateway_url = "https://gateway.example.invalid/loader-gateway";
config.application_id = "00000000-0000-4000-8000-000000000000";
config.loader_version = "2.0.0";
config.server_signing_key_id = "deployment-key-id";
config.server_signing_public_key = "BASE64URL_ED25519_PUBLIC_KEY";
config.secondary_server_signing_key_id = "next-deployment-key-id";
config.secondary_server_signing_public_key =
    "NEXT_BASE64URL_ED25519_PUBLIC_KEY";
config.pinned_public_key_sha256 =
    "sha256//CURRENT_PIN=;sha256//BACKUP_PIN=";

const auto hardware =
    rageauth_loader_gateway_v2::HardwareIds::collect(config.application_id);
const std::string expected_application_id = config.application_id;
rageauth_loader_gateway_v2::Client client(std::move(config));
const auto login = client.login(license, hardware);
show_duration(
    rageauth_loader_gateway_v2::format_license_time(login.membership)
);
const auto session = client.check_session(hardware);

if (!login.success ||
    !session.success ||
    !session.membership.is_active) {
    throw std::runtime_error("RageAuth authorization failed");
}

const auto context = client.fetch_context(hardware);
if (!context.success || context.application_id != expected_application_id) {
    throw std::runtime_error("RageAuth application context failed");
}

const std::string file_id =
    "01234567-89ab-4cde-8f01-23456789abcd";
const auto listed = std::find_if(
    context.files.begin(),
    context.files.end(),
    [&file_id](const auto& file) { return file.id == file_id; }
);
if (listed == context.files.end()) {
    throw std::runtime_error("File ID is unavailable");
}
client.download_file_to(
    file_id,
    hardware,
    [](const auto& metadata, const unsigned char* data, size_t size) {
        consume_verified_file(metadata, data, size);
    }
);

const auto issued = client.request_artifact(hardware);
if (issued.artifact_id != RAGEAUTH_V2_ARTIFACT_ID) {
    throw std::runtime_error("Unexpected protected artifact variant");
}
const auto artifact = client.download_artifact(issued, hardware);
if (artifact.empty()) {
    throw std::runtime_error("Protected artifact download failed");
}

// Invoke the real server-held operation only after authorization succeeds.
client.logout(hardware);
```

The single-host hardened profile leaves `device_attestation_provider` unset.
It does not require TPM, Secure Boot, HVCI, virtualization, or a BIOS change.
An operator using the separate external-trust profile may configure a reviewed
TPM 2.0 or VBS attestation provider; that optional provider receives a borrowed
key handle which remains owned by the SDK. Its verifier contract is defined in
`docs/PRODUCTION-TRUST-SERVICES.md`.

Use named configuration fields. Do not expose `Client` session internals, save
sessions to disk, or cache successful login as a permanent local boolean.

Per-user settings use the same encrypted session and are scoped by the server:

```cpp
const auto all_settings = client.list_user_variables(hardware);
const auto saved = client.set_user_variable(
    "ui_theme",
    "dark",
    hardware
);
const auto current = client.get_user_variable("ui_theme", hardware);
```

Do not store a backend secret in a value that is returned to an end-user
device. Limits and the complete supported client operation matrix are in
`docs/V2-CLIENT-API.md`.

When the optional maintenance restart feature is enabled, inspect
`heartbeat(hardware).maintenance_restart` from the loader's UI/main-thread
workflow and pass it to `prompt_and_resolve_maintenance_restart()`. Never call
the lower-level approval method with `true` unless the user has just approved
the exact verified request locally.

To hand verified bytes to a callback, use:

```cpp
const auto issued = client.request_artifact(hardware);
client.download_artifact_to(
    issued,
    hardware,
    [&](const unsigned char* data, size_t size) {
        consume_verified_artifact(data, size);
    }
);
```

`ContextFile::id` is the dashboard upload UUID accepted by `download_file` and
`download_file_to`. The SDK verifies an application/session-bound Ed25519
manifest and the complete SHA-256 before returning those bytes. The default
File ID limit is 16 MiB. See `FILE-ID-DOWNLOAD.md`.

`ArtifactTicket::artifact_id` is a different identifier: the signed gateway
artifact/variant selected server-side for the chunked protected-artifact flow.
Neither flow requires an Admin API key or file-encryption key in the client.

The encrypted transport is chunked internally, but the callback is invoked
exactly once and only after the complete size and signed whole-artifact SHA-256
have been verified. The SDK temporarily buffers up to `max_artifact_bytes`
(256 MiB by default); set that limit to the smallest valid product artifact.
The callback must not call any method on the same `Client`; such reentry is
rejected with `artifact_sink_reentry`.

## Stable Device Identity

The strict machine ID prefers the SMBIOS system UUID, then baseboard/system
serials, then the persisted device-key anchor, MachineGuid, or processor
fallback. The strict GPU ID prefers a vendor-reported physical UUID when one is
available (currently NVIDIA NVML), then the Windows device container ID, PCI
hardware tuple, PCI instance ID, and finally a bounded fallback. Driver
revision text, display labels, monitor count, and adapter enumeration order do
not participate in the primary GPU ID.

In the default configuration, raw serials never leave the SDK. Only
domain-separated SHA-256 digests are sent. Component order, display labels, OS
reinstall evidence, and GPU driver revision changes do not alter the primary
IDs when stronger anchors remain available.

An optional, separately consented support inventory can collect serials and
hardware details Windows/firmware actually expose. Its explicit extended
profile can also collect self-reported security posture, registry-reported
application display metadata, active adapter/DNS configuration, Windows Time
configuration, and display details. Both profiles are disabled by default,
travel only inside the encrypted login envelope, and require dedicated
encrypted server storage plus independently approved admin access. The data is
diagnostic and never replaces the possession key or verifier attestation. See
`docs/HARDWARE-INVENTORY.md` before enabling either profile.

The persisted device possession key is more important than the HWID strings. It
uses a versioned ECDSA P-256 key in the Microsoft Software Key Storage Provider,
configured as signing-only and non-exportable. This avoids requiring TPM or
virtualization. A normal restart or GPU driver update does not create a new key.
A different Windows user, deleted Windows key storage, an OS wipe, motherboard
replacement, or GPU replacement can require the signed admin recovery process.

No cross-vendor Windows API provides an unspoofable immutable serial for every
GPU. NVIDIA's vendor UUID is the strongest supported GPU anchor and normally
survives restarts and driver updates; AMD/Intel and unsupported NVIDIA systems
use the documented Windows fallbacks. A process with administrator or kernel
control can interfere with any client-side hardware reading, so the backend
also requires possession-key proof, signed protocol state, and current license
membership.

## Error Handling

Catch `rageauth_loader_gateway_v2::GatewayError` and display its bounded,
stable troubleshooting message. Keep `code()` and `status_code()` for local
diagnostics; never display tokens, signatures, encrypted envelopes, raw device
components, or backend responses.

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

Stable end-user categories are:

| User code | Meaning |
| --- | --- |
| `RA2-001` | Signed loader update/offline state |
| `RA2-002` | Verified connection unavailable |
| `RA2-101` | License does not exist for this application |
| `RA2-102` | License inactive, expired, frozen, banned, or not active yet |
| `RA2-103` | Device/HWID reset required |
| `RA2-104` | GPU ID reset required |
| `RA2-105` | V2 device possession-key reset required |
| `RA2-106` | Loader/application mismatch |
| `RA2-107` | Unsupported loader version |
| `RA2-108` | Configured device security policy rejected the device |
| `RA2-201` | Rate limit; wait before retrying |
| `RA2-202` | Session expired/revoked; enter the license again |
| `RA2-203` | Device clock outside the secure request window |
| `RA2-204` | Official loader sent an invalid protocol request |
| `RA2-301` | Protected artifact unavailable or failed integrity checks |
| `RA2-401` | TLS/signature/cryptographic verification failed |
| `RA2-402` | Authenticated server response violated the V2 schema |
| `RA2-501` | RageAuth service-side failure |
| `RA2-502` | Authentication rejected without a more specific safe reason |
| `RA2-599` | Unknown fail-closed error |

`support_id()` contains only the server correlation ID and is safe to show to
support. `retryable()` is advisory; retry budgets remain bounded inside the SDK.

## Next Documents

- `docs/DEVELOPER-INTEGRATION.md`
- `docs/V2-CLIENT-API.md`
- `docs/PROTOCOL.md`
- `docs/THREAT-MODEL.md`
- `docs/SERVER-HELD-AUTHORIZATION.md`
- `docs/DEVICE-RESET-RECOVERY.md`
- `docs/DEPLOYMENT-CHECKLIST.md`
- `docs/SECURITY-TEST-REPORT.md`
- `docs/CORE-ROTATION-IDEMPOTENCY-CONTRACT.md`
- `docs/DEPENDENCY-INVENTORY.md`
- `docs/PRODUCTION-TRUST-SERVICES.md`
- `docs/HARDWARE-INVENTORY.md`
- `docs/MAINTENANCE-RESTART.md`
- `docs/SECURITY-RESEARCH-2026-07.md`
