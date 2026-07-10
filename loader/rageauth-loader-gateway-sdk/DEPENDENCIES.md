# Dependency Baseline

The Release executable in this package was built from the pinned vcpkg baseline
in `vcpkg.json` with:

```text
curl 8.21.0#1 (Schannel/SSPI TLS on Windows)
nlohmann-json 3.12.0#2
zlib 1.3.2#1
MSVC 19.51.36248
C++17, x64-windows-static, Release
```

The vcpkg manifest is the source of truth for fresh builds. Review dependency
advisories and advance the baseline deliberately for each release rather than
silently using unpinned packages.
