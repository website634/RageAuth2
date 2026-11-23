# RageAuth V2 SDK Package Contents

```text
rageauth_loader_gateway_v2.hpp
rageauth_device_fingerprint.hpp
rageauth_device_key.hpp
rageauth_hardware_inventory.hpp
rageauth_build_config.hpp.in
example_v2.cpp
v2_interop_client.cpp
device_fingerprint_tests.cpp
device_fingerprint_probe.cpp
device_key_tests.cpp
hardware_inventory_tests.cpp
sdk_config_tests.cpp
docs/
  CORE-ROTATION-IDEMPOTENCY-CONTRACT.md
  DEPENDENCY-INVENTORY.md
  DEVELOPER-INTEGRATION.md
  PROTOCOL.md
  THREAT-MODEL.md
  SERVER-HELD-AUTHORIZATION.md
  DEVICE-RESET-RECOVERY.md
  DEPLOYMENT-CHECKLIST.md
  SECURITY-TEST-REPORT.md
  HARDWARE-INVENTORY.md
  MAINTENANCE-RESTART.md
  ARTIFACT-DOWNLOAD.md
  FILE-ID-DOWNLOAD.md
  SECURITY-RESEARCH-2026-07.md
  PRODUCTION-TRUST-SERVICES.md
CMakeLists.txt
vcpkg.json
triplets/
scripts/
README.md
SECURITY.md
DEPENDENCIES.md
VERSION.txt
SHA256SUMS.txt
licenses/
```

The developer package can include deployment-specific public trust values such
as the gateway URL, application UUID, Ed25519 verification keys, CA certificate,
and TLS SPKI pins. It intentionally excludes server private keys, API/admin
secrets, request-signing secrets, file-encryption credentials, database/Redis
credentials, real licenses, and the legacy SDK source.
