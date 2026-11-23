# Rob Run C++ SDK 2.0.6

This handoff is only for the Rob Run application. It uses the existing V2
protocol and application-scoped public configuration. Do not use COD, R6 or
Arc credentials or File IDs. Rebuild with the packaged public trust settings.
Do not disable TLS pinning to work around older verification keys.

## Build and verify

Use MSVC x64, CMake, and the pinned vcpkg manifest. In PowerShell with
`VCPKG_ROOT` set to your vcpkg checkout:

```powershell
cmake -S . -B build -A x64 `
  "-DCMAKE_TOOLCHAIN_FILE=$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-ra "-DVCPKG_OVERLAY_TRIPLETS=$PWD/triplets"
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The SDK is source-only. `examples/product_example.cpp` is a console example
that stops its own work. It does not launch, inject into, or terminate a game or
any other process, and does not call Windows restart or shutdown APIs.
Verify the package with `SHA256SUMS.txt` before building. Sign your own
Windows release executable with your publisher certificate before distribution.

## Integrate

For a module hosted in your application, see [Loader and module heartbeat](HEARTBEAT-HANDOFF.md).

Include `rageauth_rubrun_client.hpp` and initialize the client with
`rageauth_rubrun::make_config()`. The configuration uses the packaged trust
keys, verifies the TLS public-key pin, requires encrypted V2 responses, and
turns off the SDK's original automatic heartbeat so you don't send two loops.
Keep secrets and admin credentials out of the application.

1. Use `HardwareIds::collect(RAGEAUTH_V2_APPLICATION_ID)` and `client.login()`.
2. Create a fresh `rageauth_rubrun::ProductHeartbeat` after each login. Call
   `poll_product(lease, client, hardware)` on one worker while your product is
   in use. It schedules the authenticated requests and validates server time
   remaining; it does not authorize usage before the first verified response.
3. On the product's owner thread, gate its own features on `lease.allowed()`
   and call `lease.dispatch_stop_once(callback)` on each event-loop tick.
   The callback is for local application cleanup only. Stop the worker and
   join it before calling `client.logout(hardware)`.
4. To use a verified dashboard file, follow `FILE-ID-DOWNLOAD.md`. File IDs
   are not authentication material.

Definitive expiry, revocation, or verification failure ends the lease. A
transient outage never grants new access. A previously verified lease can
survive a short outage only until license expiry, the signed gateway session
expiry, or the 75-second heartbeat deadline, whichever comes first. Plain proxy HTTP
502/503/504 replies to session checks and heartbeats count as outages, not
successful checks. TLS and protocol verification failures are not retryable.
An earlier expiry from a verified session check still applies if the presence
request fails. A single probe is allowed in flight at a time.
An ended lease cannot be reopened by a late reply. The product can display `presence()` as waiting,
online, reconnecting or ended. On the server, online means a recent verified
session heartbeat, not proof that a user is in a game or physically present.

## Laptop compatibility

Standard device binding is unchanged. Optional basic hardware inventory is off
by default and must only be enabled after informing the user and obtaining
consent. The collector fits 96 items and 24 KiB of values, prioritizes selected
machine and GPU identifiers over descriptive inventory, and omits the optional
payload if Windows has no inventory. It does not collect installed software.
The SDK rejects over-limit or unsupported provider payloads rather than silently
resubmitting them. Do not work around a device-binding rejection by dropping
mandatory credentials or disabling verification.

Leave the hardware inventory provider unset: the live Rob Run gateway has
optional inventory uploads disabled. The gateway has a plain-text test artifact,
not a production release file. An authorized administrator must add approved
production files to the Rob Run application before distributing a build that
expects them.

Use the existing app-level signed loader status to disable this application
remotely if needed. This SDK does not accept machine-control commands or
remotely configurable third-party app rules.
