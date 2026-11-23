# RageAuth v2 Dependency Inventory

Evidence date: 2026-07-31

This is a human-readable inventory from the locked Node workspace, pinned
container base, and vcpkg manifest/build status. It is not a replacement for a
scanner-generated CycloneDX or SPDX SBOM of the final container image.

## Gateway Toolchain

| Component | Locked value |
| --- | --- |
| Node container | `node:22.23.1-alpine3.24` |
| Container digest | `sha256:16e22a550f3863206a3f701448c45f7912c6896a62de43add43bb9c86130c3e2` |
| pnpm | `11.9.0` |
| TypeScript | Locked by `gateway/pnpm-lock.yaml` |

## Gateway Direct Runtime Dependencies

| Package | Resolved version | License |
| --- | --- | --- |
| `express` | `4.22.2` | MIT |
| `helmet` | `7.2.0` | MIT |
| `redis` | `4.7.1` | MIT |
| `undici` | `8.9.0` | MIT |
| `zod` | `3.25.76` | MIT |

The complete transitive graph and integrity hashes are in
`gateway/pnpm-lock.yaml`. On 2026-07-31, `pnpm audit --prod --audit-level high`
reported no known vulnerability and the production license inventory contained
only MIT, Apache-2.0, ISC, and BSD-3-Clause.

Major upgrades were available for some direct packages. They were not mixed
into this release candidate because major migrations require a separate
compatibility and security cycle.

## Native SDK Dependencies

The vcpkg manifest pins baseline:

```text
97b19caab97ab0c8d36c93230046c8c45fcd41d0
```

| Package | Built version | Purpose |
| --- | --- | --- |
| `curl` | `8.21.0#1` | HTTPS transport through Windows Schannel |
| `libsodium` | `1.0.22` | Ed25519, X25519, HKDF-related primitives, secure wiping |
| `nlohmann-json` | `3.12.0#2` | Strict structured JSON handling |
| `zlib` | `1.3.2#1` | libcurl transitive compression dependency |

Windows CNG, BCrypt, SetupAPI, and Schannel are operating-system dependencies.
Dependency notices are included in the SDK release package.

## Required Release Actions

1. Re-run `pnpm audit --prod` from the locked workspace.
2. Build the final container from the pinned digest.
3. Generate CycloneDX or SPDX SBOMs for both container and SDK.
4. Scan the final image and SBOM with the approved production scanner.
5. Review any vcpkg baseline or package update as a separate source change.
