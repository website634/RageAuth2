# RageAuth v2 Protocol

This document describes the v2 protocol implemented by the isolated
gateway and C++ SDK. The protocol contains no shared loader secret.

## Trust Material

Compiled into the loader:

- Gateway HTTPS URL
- Application UUID
- Loader version
- Ed25519 key ID and public verification key
- Optional secondary Ed25519 key during rotation
- One or two TLS SPKI pins

Server only:

- HSM-held Ed25519 private signing key in the remote signer
- Core API credentials and request-signing key
- Backend HMAC and encryption keys
- Gateway admin keys
- Redis credentials
- Attestation verifier policy and trust roots
- Independent admin approval private key

## Signed Token Format

Signed server values have four dot-separated fields:

```text
rageauth-v2.<key_id>.<base64url_json_payload>.<base64url_ed25519_signature>
```

The Ed25519 signing input is:

```text
rageauth-v2
<key_id>
<base64url_json_payload>
```

The SDK validates token type, version, key ID, issue time, expiration, maximum
lifetime, and every request-specific binding before using the payload.

## Login Flow

1. `POST /v2/loader/status`

   The SDK verifies the signed `loader_status` manifest. Status `update` stops
   login and exposes only the signed admin title/message.

2. Client preparation

   The SDK collects stable machine/GPU digests, opens the persisted ECDSA P-256
   device key, generates an ephemeral X25519 keypair, and creates a 32-byte
   nonce.

3. `POST /v2/auth/challenge`

   Request fields include application, loader version, X25519 public key,
   nonce, and device public identity.

   The server returns a short-lived signed `login_challenge` and stores its HMAC
   authenticated record as one-use state.

4. Device proof

   The SDK verifies all challenge bindings, then signs:

   ```text
   rageauth-v2-device-proof/v1
   <complete_signed_challenge_token>
   ```

   The signature is ECDSA P-256 with SHA-256 and IEEE P1363 encoding.

5. `POST /v2/auth/login`

   The SDK sends the license, machine/GPU context, signed challenge, device
   proof, optional external-attestation evidence, and optional consented device
   inventory inside a challenge-bound AES-256-GCM pre-authentication envelope.
   The route alone has a strict 1.2 MiB JSON budget for the bounded encrypted
   snapshot; other routes retain the smaller standard budget. The server
   atomically consumes the challenge, decrypts and schema-validates the
   payload, validates the possession proof, validates attestation only when the
   configured deployment profile enables it, checks the license with RageAuth
   core, and binds or verifies the device key. The single-host profile keeps
   attestation off and imposes no TPM or virtualization requirement.

6. Session grant

   The server generates an ephemeral X25519 keypair, derives 48 bytes of session
   proof material with HKDF-SHA-256, stores it encrypted at rest, and returns a
   signed `login_grant`.

   The grant is bound to application, client/server ephemeral keys, client
   nonce, machine, GPU, snapshot, device key, challenge, loader version,
   session, and expiration.

## Authenticated Requests

Protected requests include:

```text
Authorization: Bearer <gateway_session>
x-session-payload: encrypted-v2
x-session-timestamp: <unix_seconds>
x-session-nonce: <random_base64url>
x-session-signature: v1,hmac-sha256,<base64url_hmac>
```

The HMAC input is:

```text
POST
<path_without_query>
<sha256_of_encrypted_json_body>
<timestamp>
<nonce>
<gateway_session>
```

The body uses AES-256-GCM. Request and response keys are independently derived
from the session proof material and bearer token. Associated data binds
direction, method, path, HTTP status for responses, and bearer token.

The server validates the HMAC before consuming the nonce. A valid nonce is
accepted once across all gateway replicas through Redis.

## Session Operations

| Endpoint | Purpose |
| --- | --- |
| `POST /auth/session` | Recheck current membership and return duration |
| `POST /v2/protected/context` | Fetch bounded application variables, file metadata, user identity, and current membership |
| `POST /v2/protected/user-variables/list` | List bounded variables for the authenticated user/application |
| `POST /v2/protected/user-variables/set` | Create or update one bounded variable for the authenticated user/application |
| `POST /presence/heartbeat` | Record presence and optionally receive a signed, user-confirmed maintenance restart |
| `POST /v2/auth/rotate` | Rotate core session, gateway token, X25519 key, and proof key |
| `POST /auth/logout` | Revoke gateway session and mark core session offline |
| `POST /v2/maintenance/restart/decision` | Record the local user's accepted or declined decision |
| `POST /v2/maintenance/restart/result` | Record whether Windows accepted the non-forced restart schedule |

Authenticated request and response bodies use the envelope described above.
`/v2/protected/context` never exposes application API/admin/signing/file keys,
gateway secrets, raw device evidence, or session internals. The SDK rejects
oversized collections and any response whose application identity or schema is
not exact.

User-variable routes derive user and application scope exclusively from the
validated core session. The encrypted body cannot select another user or
application. Names, values, item counts, aggregate response size, duplicate
names, and response fields are bounded and validated independently by the
gateway and SDK.

## User-Confirmed Maintenance Restart

The client must explicitly advertise
`maintenance_restart_capability: true` in an authenticated presence heartbeat.
The server may then return one short-lived Ed25519-signed
`maintenance_restart` manifest inside the encrypted response.

The SDK verifies the exact application, user, session, device key, machine,
GPU, loader version, command, policy flags, and expiry before displaying the
message. The only permitted action is `restart`;
`requires_user_confirmation` must be true and `force_apps_closed` must be
false. A local Yes response is required before the SDK sends an encrypted
`accepted` decision and calls the planned Windows restart API. See
`MAINTENANCE-RESTART.md` for the state machine and integration contract.

## Protected Authorization

1. `POST /v2/protected/action`

   Rechecks the upstream RageAuth membership and issues a 256-bit one-use ticket
   bound to session, user, application, machine, GPU, device key, loader
   version, artifact, and client IP. Default lifetime is 20 seconds.

2. `POST /v2/artifact/redeem`

   Requires the same encrypted authenticated session. The ticket is consumed
   atomically only when its full context matches. The upstream membership is
   rechecked and a signed `artifact_manifest` plus a short-lived download token
   are returned.

3. `POST /v2/artifact/chunk`

   Delivers ordered encrypted chunks from the configured server-held artifact.
   Download progress is atomic in Redis and bound to download token, session,
   user, application, machine, GPU, device key, loader version, client IP,
   artifact digest, size, and chunk size. An identical retry of the current
   chunk is safe; skipping, reordering, fabrication, cross-session use, or
   post-completion replay fails closed.

The SDK verifies each chunk binding and SHA-256, then verifies the complete
artifact against the signed manifest digest. The gateway rechecks membership at
least every 8 MiB and refreshes online presence through a Redis lease during a
long download. See `SERVER-HELD-AUTHORIZATION.md` for the unavoidable limits of
downloadable client-side payloads.

## Session Rotation

Rotation is protected by the current session proof and one-use nonce. The
gateway uses an atomic rotation lock, asks the V2 core adapter to rotate its
opaque adapter alias, creates fresh X25519-derived proof material, issues a
signed replacement grant, and revokes the old gateway session.

If rotation fails before the core commits, the old session remains usable and
the rotation lock is released for retry. If the gateway commits but its HTTP
response is lost, a short-lived recovery alias lets the SDK repeat the same
nonce and retrieve the identical signed replacement grant. A different nonce
cannot use that alias. Concurrent rotation permits one replacement only.

The adapter renews the V1 core session through the existing private rotation
route, then atomically changes the encrypted Redis alias from `active` to
`superseded` and stores the replacement alias for retry recovery. V1 rotation
leaves the old core session valid until its original bounded expiry, so an
ambiguous lost response can be retried safely without a V1 source or SDK
change. Exact behavior and acceptance tests are defined in
`CORE-ROTATION-IDEMPOTENCY-CONTRACT.md`.

## Admin Device Reset

`DELETE /admin/v2/device-bindings/:userId` requires:

```text
x-admin-api-key
x-admin-timestamp
x-admin-nonce
x-admin-signature
x-admin-approval-timestamp
x-admin-approval-nonce
x-admin-approval-signature
```

The API key and HMAC signing key are distinct. The signature covers method,
complete request target, body hash, timestamp, and nonce. A separate Ed25519
approval private key signs the exact primary request transcript. Approval and
primary nonces are consumed independently. Reset revokes indexed gateway
sessions, marks core sessions offline, removes the device binding, and records
an admin audit event.

The same independent approval is required to change loader status or create
and cancel a maintenance restart. See `PRODUCTION-TRUST-SERVICES.md` for
canonical signing inputs.
