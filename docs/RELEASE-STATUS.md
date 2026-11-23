# RageAuth v2 RC5.1 Release Status

Evidence date: 2026-07-31

## State

- Candidate: RageAuth v2 RC5.1
- Source state: production-deployable, fail-closed release candidate
- Deployment state: restricted V2 staging exists; RC5.1 production is not
  deployed
- Live V1 backend and V1 SDKs: unchanged
- V1 source, containers, database schema, routes, and customer sessions: not
  modified by RC5.1
- Production credentials, endpoints, licenses, and application IDs: excluded

RC5.1 closes the prior V1 rotation and unsigned-response boundary with a
V2-only core adapter. The adapter wraps the unchanged V1 integration API with
mutual TLS, request/response signatures, replay protection, exact allowlists,
dual TLS pins, bounded parsing, and encrypted Redis-backed session aliases.
V2 rotation is now loss-safe without calling the V1 rotation endpoint.

## Local Release Evidence

- Gateway TypeScript build: pass.
- Complete gateway suite: 199 tests, 180 passed, 0 failed, 19 skipped.
  The skipped cases are the opt-in real-Redis process test and native
  interoperability cases not enabled in that Node invocation.
- Core-adapter adversarial and gateway integration coverage: pass, including
  40 concurrent rotations producing one recoverable replacement and zero V1
  rotation calls.
- Native C++ security suite: 5/5 pass.
- PE mitigations: x64, high-entropy ASLR, DEP, CFG, CET, and EH continuation
  guard.
- Production dependency audit: no known vulnerabilities.
- Production deployment simulation: A/B adapter and gateway rollout, exact
  Nginx failure restoration, V2-only rollback, and unchanged V1 container
  identities all pass.
- Staging-to-production promotion removes the restricted staging route before
  inserting the production route; duplicate locations and malformed route
  markers fail closed with exact Nginx configuration restoration.
- Restricted staging install/update/rollback and provisioning simulations:
  pass.
- Production startup/preflight rejects inline or reused secrets, plaintext or
  default-user Redis, one-pin trust, invalid certificate roles, wrong
  certificate fingerprints, missing mTLS, missing remote audit, identity
  mismatch, unsafe TTLs, and mutable/unverified images.

The maintenance restart capability remains disabled by default. When compiled
in, it accepts only a short-lived, independently approved, signed,
device/session-bound planned-restart request and still requires local user
confirmation. RC5.1 has no generic command execution or forced restart channel.

## Mandatory Production Infrastructure

RC5.1 source is complete, but production approval requires evidence from the
real infrastructure. The release intentionally fails closed until these exist:

1. Provision and test the HSM/KMS-backed Ed25519 signer.
2. Provision and test a real TPM 2.0/VBS attestation verifier and policy.
3. Connect passkey-authenticated independent administrator approval.
4. Provision production gateway, adapter, signer, verifier, audit, and V1 TLS
   identities; exercise current/backup SPKI rollover.
5. Provision TLS Redis with separate least-privilege gateway/adapter ACL
   identities; test failover, persistence, restore, latency, and eviction.
6. Validate the adapter end to end against the deployed unchanged V1 API,
   including Redis restart and lost-acknowledgement recovery.
7. Provision and validate the off-host append-only audit collector.
8. Install MSVC Spectre-mitigated libraries and produce the final
   Authenticode-signed, timestamped, provenance-signed loader.
9. Build, sign, scan, and attest the immutable container image and SPDX SBOM.
10. Run physical Windows/GPU/TPM compatibility, sustained load, burst,
    disk-full, dependency-timeout, and infrastructure fault tests.
11. Complete an independent security review and penetration test.

No claim of zero bugs or an uncrackable client is made. The complete release
and rollout gates are in `DEPLOYMENT-CHECKLIST.md` and
`SECURITY-TEST-REPORT.md`.
