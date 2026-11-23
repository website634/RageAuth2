# RageAuth V2 Security Remediation

**Date:** 22 November 2026  
**Scope:** Local V2 core, gateway, admin API and bulk license form. Rob Run C++ SDK v2.0.6, its wire contracts and its release package are unchanged.  
**Deployment:** None. Do not treat these local checks as approval to deploy. PostgreSQL and real Redis integration tests, the shipped loader and live endpoints were not exercised.

## Changes in priority order

### C1: Enforce license bans throughout the auth lifecycle

- Added a shared, application-scoped check for the linked license's durable ban flag in the core login, existing-session authentication, and renewal handlers. The flag is independent of a cross-ban or whitelist record. First activation already rejected a banned license. Both token and legacy integration entry points map the new domain exception to the existing ban response. Expired or invalid core renewal still returns an existing 401 shape.
- Admin API, admin UI and reseller license bans serialize with the core auth transaction at the application gate row. They invalidate the linked user's prior sessions in SQL and remove session records from Redis. The invalidation cutoff survives a Redis cleanup failure and a subsequent unban. An unban does not change membership duration or restore the old session; a new login is required.
- Heartbeat and session checks require an authenticated core session. File ID delivery already rechecks it before release. Ticketed downloads now recheck authoritative eligibility for **every chunk**, irrespective of a recent heartbeat, before reading or committing the chunk. Gateway snapshot checks remain. Bytes already delivered cannot be recalled, and a response authorized before a ban commit can be in flight.
- Files: `authgate/service_layer/handlers.py`; `authgate/domain/protection/exceptions.py`; `authgate/entrypoints/fastapi/api/integration/endpoints.py` and `dependencies/_04_authenticate_user.py`; `authgate/entrypoints/fastapi/api/{admin/license_management_endpoints.py,ui_admin/endpoints/license.py,reseller/endpoints.py}`; `gateway/src/routes/v2Artifact.routes.ts`.
- Evidence: core tests exercise flag-only rejection for login, active-session validation and renewal, the durable cutoff, plus legitimate sessions. Artifact and binding unit checks passed. Live or staged ban-during-download behavior and per-chunk latency were not measured. Extra core requests are a real cost: validate throughput, deadline margin, and DB lock wait before rollout. Ban policy continues to scope to the linked user credential; no new policy was introduced for unrelated membership adjustments.

### H1: Separate user identities from reusable license codes

- License-authenticated users now have a stable, non-secret `license-user-<user UUID>` display value instead of their credential in integration session/context, online-user and administrative user detail/list responses, reseller users, and the admin active-session list. Ordinary usernames are unchanged; the existing field name and type are preserved.
- Deliberate compatibility exception: authorized license creation, issue, import, export and license-detail contracts that intentionally handle a license as a credential were not redesigned. Some privileged API responses still return reusable codes. Previously disclosed values and any downstream copies are not undone by this change. Update integrations that use `username` as a license lookup key to use the user ID or the intended privileged license endpoint.
- Files: `authgate/views/{integration,admin,ui_admin}.py`; `authgate/entrypoints/fastapi/api/{reseller/endpoints.py,ui_admin/endpoints/platform.py}`. The core client-view regression checks that a fixture license is absent and ordinary usernames are unchanged.

### H2: Protect reusable credentials at rest (partial)

- The gateway already protects stored session secrets and indexes. The core Redis repository now supports a protected session format via a dedicated master key: HMAC-SHA256 for lookup/index IDs, AES-256-GCM for the recoverable session credential, separate derived keys, and lookup identity bound as authenticated data. New protected records and their indexes do not store the bearer in plaintext. Presence updates use the stored lookup, and the admin public session ID retains its existing value. Legacy reads have a controlled compatibility window; legacy records are not silently rewritten or extended.
- This format is **opt-in**, not enabled on a running service. Files: `authgate/adapters/{session_storage,repositories}.py`, `authgate/config.py`, `authgate/entrypoints/fastapi/session_presence.py`, and `authgate/entrypoints/fastapi/api/ui_admin/endpoints/platform.py`. Tests cover a protected round trip, protection against record mix-up, compatibility reads, and turning legacy lookup off. They use a fixture and do not prove production Redis behavior.
- **Still open: SQL license codes and any other plaintext credential columns.** Existing exact/unique folded lookups, case-variant compatibility, reseller attribution/import/export, and privileged re-display depend on the existing schema. An in-place hash rewrite would break them. Plan an additive, versioned Alembic migration: app-scoped keyed exact and folded lookup columns, separately keyed AEAD ciphertext only for fields that must remain recoverable, dual writes, batched resumable backfill, parity verification including case variants, then a controlled read switch and plaintext retirement. Do not lift existing secrets from historical Redis snapshots, logs, or SQL backups into the new format. Review retention, access and key custody independently. No SQL migration or backfill was written or run.

### H3: Retain signed-request nonces for the complete validity window

- Core expiry now comes from the signed timestamp plus the accepted skew window and a boundary second, not the first receipt time. Stores round TTL up and fail closed if no time remains. Redis uses atomic `SET NX`; the process-local cache reserve operation is serialized. The V2 gateway already retained nonces for the full symmetric window and was not changed here.
- Files: `authgate/domain/protection/model.py`, `authgate/adapters/nonce_manager.py`. Executed tests verify the deadline calculation and atomic reservation contract, and the existing gateway freshness test passed. Redis durability, restored state, replicas and clock synchronization remain deployment responsibilities.

### H4: Cap continuous sessions across token rotations

- Core sessions carry a 24-hour absolute expiry. The gateway defaults to 24 hours, configurable by `SESSION_ABSOLUTE_TTL_SECONDS`. Rotation inherits the original deadline and does not extend it. Current per-token TTLs and shorter membership expiries remain in force. At the deadline the SDK's existing session-expired behavior applies; the user signs in again with the same valid license. Membership duration is unchanged.
- Existing Redis records without the new fields remain readable. Their current token's issue time is the oldest available starting point, so their pre-upgrade rotation history cannot be reconstructed. Core stores the deadline in Redis, not SQL. A gateway value above 24 hours does not extend the independent core cap. Old gateway builds with strict Redis parsing may reject newly written gateway records; coordinate upgrades and rollback rather than mixing versions on the same session store.
- Files: `authgate/domain/protection/model.py`, `authgate/adapters/repositories.py`, `gateway/src/{config/env.ts,types/session.ts,services/session.service.ts,routes/auth.routes.ts,routes/v2Auth.routes.ts}`. Executed tests cover legitimate rotation, short expiry, the gateway's exact deadline after 359 simulated rotations, and rejection once expired.

### H5: Set a randomness floor for generated licenses

- Require at least **80 bits of min-entropy** for newly generated codes, accounting for case-insensitive lookups and unequal character probabilities after folding. Prefixes and literals add no entropy. Uses the existing CSPRNG and case-insensitive collision checks. The admin bulk form validates the same floor. Examples: at least 16 lower-alphanumeric placeholders, 17 mixed-alphanumeric, or 25 digits.
- No stored keys, memberships, or manual import records were rewritten. Short masks configured in Lovable, saved admin settings, and reseller automation will fail generation validation; update them first (the long existing six-group UI default passes). Existing short imported keys are still short and accepted. Manual imports and explicitly supplied codes are not upgraded by the generator.
- Files: `authgate/domain/protection/license_codes.py`, `control-plane/frontend/src/app/app/admin/licenses/bulk/form.tsx`. Executed tests include the default and each alphabet, short-mask rejection, casefold collisions, lookup compatibility and normal generation. PostgreSQL test fixtures were updated for the new contract but not run.

### H6: Require an authorized reset when replacing a device key

- The V2 login route no longer automatically replaces an enrolled device key based on matching CPU, GPU, board or other client-reported hardware. Same-key continuity is preserved, as is the first binding. A newly generated key after a Windows reinstall now needs the existing authorized device-key reset; the SDK keeps returning its existing mismatch error. Existing recovery helpers are not used by this login route.
- Files: `gateway/src/routes/v2Auth.routes.ts`. Executed policy tests cover enrolled/new devices and denied replacements. Updated the existing reinstall acceptance expectation in `gateway/tests/v2-security-backtest.test.mjs`; the full gateway integration suite was not run. Before rollout, verify that the operator reset works on a test license and that failed re-enrollment does not end the legitimate device's session. Support must independently confirm ownership before approving a reset. This does not add a TPM or BIOS requirement.

## Release integrity, updates and tamper detection

- Rechecked the v2.0.6 SDK packaging and sample. Its existing test executable passed. `Get-AuthenticodeSignature` reports `NotSigned` for the local **example**; the actual shipping loader is unverified. The SDK CMake mitigations improve memory safety but are not executable provenance or tamper detection. Signed server status and signed protected-file manifests are not a signed update system.
- Next priority: require a reproducible release record and Authenticode verification of the expected publisher and executable digest in the real build pipeline. Any updater should separately verify authenticated update metadata (publisher, target app/architecture, version, expiration and full digest), refuse rollback, and install atomically only after verification. Use a separate update-signing role and staged rollout; do not treat a maintenance message or arbitrary file download as an executable update. Local tamper checks remain defense in depth; keep the entitlement boundary on the server.
- No updater, executable attestation, or tamper-detection feature was implemented. Evidence: `releases/RageAuth-V2-RobRun-CPP-SDK-2.0.6-20261121-Developer/{CMakeLists.txt,START-HERE.md}`, `ops/rubrun-product-sdk/package.py`, `gateway/src/routes/v2Loader.routes.ts`.

## Executed verification

Paths under `authgate/`, `gateway/`, and `control-plane/` refer to the `v2-production-work` checkout, with `authgate/` under `control-plane/backend/`.

- **Backend:** 62 tests passed, using the local virtual environment, no bytecode or pytest cache writes. Files: `test_auth_remediation_controls.py`, `test_session_rotation.py`, `test_session_presence.py`, `test_admin_license_management_security.py`, `test_v2_admin_api_signing.py`, `test_license_generation_options.py`, `test_license_code_lookup.py`, `test_reseller_space_security.py`, `test_application_license_gate.py`, and `test_license_freeze.py`. One Starlette test-client dependency deprecation warning.
- **Gateway:** TypeScript build and 45 checks passed across `request-freshness.test.mjs`, `session-endurance.test.mjs`, `presence-session-lifecycle.test.mjs`, `core-session-binding.test.mjs`, `artifact-file-hardening.test.mjs` and `config-hardening.test.mjs`. The real Redis test fixture was updated for the rotation deadline, not executed.
- **Frontend:** scoped ESLint on `src/app/app/admin/licenses/bulk/form.tsx` passed. No full frontend build or browser verification.
- **SDK:** existing `build/robrun-sdk-2.0.6/Release/rageauth-robrun-tests.exe` returned success. This is the SDK policy/inventory test, not an end-to-end sign-in using the changed gateway. No live probe or production requests.
- **Diff:** scoped whitespace check passed. The checkout includes existing unrelated changes and was not committed or deployed.

## Staging and rollout gates

1. Use an isolated core, PostgreSQL and Redis instance. Exercise the unchanged C++ SDK against it: initial enrollment, login with an existing key, rotation, heartbeat, both download paths, ban during delivery, unban and fresh login, device reset and re-enrollment. Also check legitimate users unaffected by a different license's ban. Verify no tokens or license values enter request tracing or alerts.
2. Verify the new artifact authorization's load and latency, license-ban lock contention, and gateway/core clocks. Test failed and delayed Redis writes and expiry at the absolute deadline.
3. No new Alembic revision is needed for this patch on schemas that already have `license.is_banned` and `membership.session_invalid_before`. Verify their presence on the target. The separately proposed SQL credential change will require migrations and explicit approval.
4. Upgrade all Redis session readers/admin consumers together before enabling the new store. Supply a unique canonical 32-byte dedicated `CORE_REDIS_SESSION_KEY_B64_FILE` to every core process that uses the store. Keep legacy reads during the bounded transition; disable with `CORE_REDIS_ALLOW_LEGACY_SESSION_READ=false` only after legacy sessions have drained. Restrict and age out old backups/index material separately. No key-ring or transparent key rotation is implemented: preserve the key through rollback or accept a coordinated session drain. Do not put secrets in the repository or change live settings without approval.
5. Review short masks and user-field consumers before switching; stage the authorized device-reset support procedure. Verify the shipping loader's publisher signature and release provenance. Production deployment remains a separate decision.
