# Package Contents

## Developer integration

- `rageauth_loader_gateway.hpp`: header-only RageAuth gateway SDK.
- `example.cpp`: complete Windows loader integration example.
- `CMakeLists.txt` and `vcpkg.json`: Release build using official dependencies.
- `README.md`: build, configuration, API flow, and error handling.
- `SECURITY.md`: threat boundary and release checklist.

## Executables

- `bin/RageAuth-CPP-Loader-Example.exe`: Release build of `example.cpp` using
  official libcurl and nlohmann/json dependencies with the static x64 triplet.
- `diagnostic-loader/rageauth-loader-v1.1.exe`: self-contained QA loader for
  gateway, rotation, heartbeat, presence, duration, and logout testing. It is a
  diagnostic program, not a finished commercial loader UI.

## Verification

- `SHA256SUMS.txt`: SHA-256 digest for every distributed file except the digest
  file itself.
- `licenses/`: third-party notices from the exact vcpkg dependency build.

Do not send server `.env` files, API/admin keys, database credentials, signing
secrets, or real license keys with this package.
