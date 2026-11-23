# Reviewed Dependency Baseline

Evidence date: 2026-07-29

The RC build uses the pinned vcpkg baseline in `vcpkg.json`:

```text
curl 8.21.0#1
libsodium 1.0.22
nlohmann-json 3.12.0#2
zlib 1.3.2#1
MSVC 19.51.36248
C++17, x64-ra (static CRT and libraries), Release
```

The Node gateway production dependency audit reported no known vulnerabilities
at package time. See `docs/DEPENDENCY-INVENTORY.md` for the locked gateway
versions, container base digest, licensing result, and remaining SBOM gate.

Official references:

- curl vulnerability table: https://curl.se/docs/vulnerabilities.html
- libsodium installation/releases: https://doc.libsodium.org/installation
- vcpkg manifest mode: https://learn.microsoft.com/vcpkg/consume/manifest-mode

Pin versions deliberately, review advisories before updating, rebuild from a
clean dependency cache, and regenerate `SHA256SUMS.txt` for every release.
