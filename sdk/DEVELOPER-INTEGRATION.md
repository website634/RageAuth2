# RageAuth V2 C++ Integration

This package connects one Windows loader to the RageAuth V2 application already
configured in `production-trust/rageauth_build_config.hpp`. The application ID,
gateway URL, response-verification keys, CA certificate, and TLS pins in that
header are public trust values. They are not administrator credentials.

The developer does not need and must not receive an Admin API key, API secret,
request-signing key, response-signing private key, database credential, Redis
credential, or gateway administration key.

## Requirements

- Windows 10 or Windows 11, x64.
- Visual Studio 2022 or newer with Desktop development with C++.
- CMake 3.24 or newer.
- vcpkg with the included `vcpkg.json` and `triplets/x64-ra.cmake`.
- C++17 or newer.

The SDK uses libcurl, libsodium, and nlohmann-json. Do not replace its transport,
signature, session, device-key, or hardware-fingerprint implementation.

## Files to integrate

- `include/rageauth_loader_gateway_v2.hpp`
- `include/rageauth_device_key.hpp`
- `include/rageauth_device_fingerprint.hpp`
- `include/rageauth_hardware_inventory.hpp`
- `production-trust/rageauth_build_config.hpp`
- `production-trust/v2-public-edge-ca.pem`

`examples/example_v2.cpp` is a complete console example. It is intentionally a
sample integration, not the developer's final product UI.

## Build the example

From a Visual Studio x64 developer command prompt with `VCPKG_ROOT` set:

```powershell
cmake -S . -B build -A x64 `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-ra `
  -DVCPKG_OVERLAY_TRIPLETS="$PWD/triplets"
cmake --build build --config Release --parallel
```

The output is `build/Release/rageauth-v2-example.exe`.

## Basic client setup

Include the generated trust header before the SDK header:

```cpp
#include "rageauth_build_config.hpp"
#include "rageauth_loader_gateway_v2.hpp"

rageauth_loader_gateway_v2::Config make_rageauth_config() {
    rageauth_loader_gateway_v2::Config config{};
    config.gateway_url = RAGEAUTH_V2_GATEWAY_URL;
    config.application_id = RAGEAUTH_V2_APPLICATION_ID;
    config.loader_version = RAGEAUTH_V2_LOADER_VERSION;
    config.server_signing_key_id = RAGEAUTH_V2_SIGNING_KEY_ID;
    config.server_signing_public_key = RAGEAUTH_V2_SERVER_PUBLIC_KEY;
    config.secondary_server_signing_key_id =
        RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID;
    config.secondary_server_signing_public_key =
        RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY;
    config.pinned_public_key_sha256 = RAGEAUTH_V2_TLS_SPKI_PIN;
    config.trusted_ca_pem = RAGEAUTH_V2_TLS_CA_PEM;
    config.require_tls_public_key_pin = true;
    config.allow_insecure_http = false;
    config.auto_rotate_session = true;
    config.require_encrypted_responses = true;
    return config;
}
```

Keep one `Client` object alive for the complete authenticated loader session.
Do not create a new client for every request.

## License login

```cpp
auto config = make_rageauth_config();
auto hardware = rageauth_loader_gateway_v2::HardwareIds::collect(
    config.application_id
);
rageauth_loader_gateway_v2::Client client(std::move(config));

auto login = client.login(license_from_user, hardware);
if (!login.success || !login.membership.is_active) {
    throw std::runtime_error("RageAuth rejected the license");
}

const std::string time_left =
    rageauth_loader_gateway_v2::format_license_time(login.membership);
```

`format_license_time` returns a readable remaining duration and expiry time, or
`Lifetime`. A finite unused key starts consuming time on its first successful
activation.

The SDK securely clears its internal copy of the license. The loader should also
clear the UI buffer after calling `login` and must never write a license to logs.

## Application context

After login, request the context and verify the expected application:

```cpp
const auto context = client.fetch_context(hardware);
if (!context.success ||
    context.application_id != RAGEAUTH_V2_APPLICATION_ID) {
    throw std::runtime_error("RageAuth application context mismatch");
}
```

The context contains the application name, user identity, membership state,
variables, and file metadata authorized for this session.

## Dashboard File ID download

Every dashboard upload has an application-scoped UUID exposed as
`ContextFile::id`. Confirm the UUID is present in the authenticated context,
then pass it directly to `download_file_to`:

```cpp
const std::string file_id =
    "01234567-89ab-4cde-8f01-23456789abcd";
const auto listed = std::find_if(
    context.files.begin(),
    context.files.end(),
    [&file_id](const auto& file) { return file.id == file_id; }
);
if (listed == context.files.end()) {
    throw std::runtime_error("File ID is not available to this application");
}

client.download_file_to(
    file_id,
    hardware,
    [](const rageauth_loader_gateway_v2::DownloadedFileMetadata& metadata,
       const unsigned char* bytes,
       size_t size) {
        consume_verified_file(metadata, bytes, size);
    }
);
```

The callback runs exactly once and only after the encrypted response, signed
file manifest, application/session binding, size, and complete SHA-256 have
passed. Use `download_file(file_id, hardware)` for a move-only, self-wiping byte
buffer. The default limit is 16 MiB and the hard limit is 64 MiB. See
`FILE-ID-DOWNLOAD.md` for the complete setup and error guide.

## Protected artifact download

For a larger operator-selected product payload, request a one-use artifact
descriptor, verify the expected public variant ID, then pass the descriptor to
the chunked hash-verifying download method:

```cpp
const auto artifact = client.request_artifact(hardware);
if (!artifact.success ||
    artifact.artifact_id != RAGEAUTH_V2_ARTIFACT_ID) {
    throw std::runtime_error("Unexpected RageAuth artifact variant");
}

client.download_artifact_to(
    artifact,
    hardware,
    [&](const unsigned char* bytes, size_t size) {
        consume_verified_bytes(bytes, size);
    }
);
```

The callback runs exactly once and only after every encrypted chunk, the signed
manifest, the application/session/device bindings, the expected size, and the
whole-file SHA-256 have passed. The callback must not call the same `Client`.
Use `download_artifact(artifact, hardware)` when a byte vector is more useful.

Identifier meanings:

| Value | Meaning |
| --- | --- |
| `RAGEAUTH_V2_APPLICATION_ID` | Application namespace for the license and session |
| `ContextFile::id` | Dashboard file UUID accepted by `download_file` and `download_file_to` |
| `ArtifactTicket::artifact_id` | Signed protected artifact/variant ID used by this loader |
| `ArtifactTicket::artifact_sha256` | Signed expected digest for the protected bytes |

Do not send a dashboard File ID to an Admin API from the loader. Use only the
V2 SDK's device-bound download method. The loader needs no file-encryption key,
API secret, request-signing key, or Admin API key. Those credentials stay on
trusted server infrastructure.

## Loader status and custom messages

`login` checks the signed loader status before sending the license. The gateway
also blocks login, session checks, and rotation while the panel is in Update
mode.

For a loader that remains open, choose one of these approaches:

1. Leave `auto_presence_heartbeat` enabled and treat loss of `has_session()` as
   a fail-closed state.
2. Recommended for a GUI: set `auto_presence_heartbeat = false`, call
   `heartbeat` from the loader's own worker every 10 to 60 seconds, and deliver
   errors to the UI thread.

```cpp
try {
    const auto presence = client.heartbeat(hardware);
    next_check_seconds = std::clamp(
        presence.next_heartbeat_seconds,
        10L,
        60L
    );
} catch (const rageauth_loader_gateway_v2::GatewayError& error) {
    if (error.code() == "loader_update_required") {
        show_message(error.user_title(), error.user_explanation());
        close_loader_cleanly();
        return;
    }
    show_message(error.user_title(), error.display_message());
    close_loader_cleanly();
}
```

The update title and message are accepted only after the SDK verifies the
server signature, application binding, expiry window, schema, and encrypted
session response where applicable. Do not parse or display an unverified HTTP
body yourself.

## Signed maintenance command

Build with `RAGEAUTH_ENABLE_USER_CONFIRMED_MAINTENANCE_RESTART=1` only when the
product supports the V2 Maintenance page. The command arrives on the encrypted
heartbeat, is signed and bound to the current application, session, device key,
HWID, GPU ID, loader version, and expiry, and always requires a local Yes/No
decision. Use `prompt_and_resolve_maintenance_restart` from the UI thread. The
SDK never accepts a generic remote command and never forces applications closed.

## Session lifecycle

- Keep the same collected `HardwareIds` for the session.
- Let `auto_rotate_session` remain enabled.
- Call `heartbeat` at the server-provided interval if using a manual loop.
- Call `check_session` before sensitive application actions.
- Call `logout` during a normal shutdown.
- If a network failure prevents logout, stop using the client and let the
  short-lived server session expire.
- Never persist the session token or proof key. The SDK owns them in memory.

## Error handling

Catch `GatewayError` before `std::exception`:

```cpp
try {
    // RageAuth operation
} catch (const rageauth_loader_gateway_v2::GatewayError& error) {
    show_message(error.user_title(), error.user_explanation());
    write_support_code_only(error.user_code(), error.support_id());
} catch (const std::exception& error) {
    show_local_error(error.what());
}
```

Use `user_code`, `user_title`, `user_explanation`, `recommended_action`, and
`support_id` in the UI. Do not show session tokens, proof keys, signatures,
hardware identifiers, or raw server responses.

Important user-facing codes include:

| Code | Meaning |
| --- | --- |
| `RA2-001` | Loader is paused in Update mode |
| `RA2-101` | License does not exist for this application |
| `RA2-102` | License is inactive, expired, frozen, or banned |
| `RA2-103` | Machine HWID reset is required |
| `RA2-104` | GPU identity reset is required |
| `RA2-105` | Device-key reset is required |
| `RA2-106` | Loader and license belong to different applications |
| `RA2-107` | Loader version is no longer allowed |
| `RA2-202` | Session expired or was revoked |
| `RA2-401` | A cryptographic verification failed |
| `RA2-402` | Server response was invalid |
| `RA2-501` | Temporary network or service failure |

## Hardware inventory

The supplied production trust configuration enables the approved hardware
inventory provider. Keep the included collector and consent-version macros.
Collection reports observed device posture; it does not enable or change TPM,
Secure Boot, virtualization, HVCI, DNS, time synchronization, applications, or
other Windows settings.

Installed-application collection is optional and must match a disclosed,
user-facing privacy notice. To collect only the normal hardware inventory plus
registered application names, versions, publishers, and install scope, use:

```cpp
config.hardware_inventory_provider = [] {
    rageauth_hardware_inventory::CollectionOptions options;
    options.include_installed_applications = true;
    return rageauth_hardware_inventory::collect(
        "privacy-notice-2026-10",
        options
    );
};
```

The collector reads Windows uninstall registration from machine x64, machine
x86, and the current user. It ignores hidden system components, removes
duplicates, sorts deterministically, and reports at most 512 registered
applications. Portable applications and software that does not register an
uninstaller may not appear. Do not describe this as a complete forensic list.

The inventory is submitted only inside the encrypted, authenticated V2 login
request. The server stores it encrypted, applies its configured retention
period, and audits administrator reads. Never send software inventory to a
separate unauthenticated endpoint and never collect it without updating the
privacy notice represented by `consent_version`.

The included example can enable the same profile at build time:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-production.ps1 `
  -EnableHardwareInventory `
  -EnableExtendedDeviceTelemetry
```

`EnableExtendedDeviceTelemetry` also includes security posture, network, time,
and display observations. Use the explicit `CollectionOptions` example above
when installed applications are the only additional category required.

## Production build rules

- Build x64 Release with `/GS`, CFG, CET compatibility, ASLR, high-entropy ASLR,
  DEP, and the static MSVC runtime as configured in the included CMake project.
- Keep TLS verification and public-key pinning enabled.
- Never add `CURLOPT_SSL_VERIFYPEER=0` or `CURLOPT_SSL_VERIFYHOST=0`.
- Do not add an alternate gateway URL, offline success path, cached-license
  success path, or remote SDK replacement feature.
- Sign the final loader with the developer's trusted Authenticode certificate
  and a trusted timestamp. The source package does not include a signed loader.
- Run the included example before integrating the SDK into the product, then
  run the product's own tests after integration.

No client-side library can stop a fully privileged owner of a computer from
patching their own executable. The server still rejects invalid licenses,
bindings, sessions, signatures, replays, and official-client requests while the
loader is paused; the application must also fail closed on every SDK error.
