# V2 Core-Adapter Session Rotation Contract

## Status

This contract is implemented by the V2-only core adapter. The existing V1
RageAuth source, containers, database schema, routes, and SDK behavior do not
change.

The adapter is the only V2 component that receives a raw V1 core session
token. It returns a random `ca2_` adapter token to the gateway and stores the
V1 token in Redis as an encrypted, integrity-protected record. V2 session
rotation renews the private core session through the existing V1
`/auth/session/rotate` endpoint and atomically replaces the public adapter
alias. V1 source, routes, SDK behavior, and database schema remain unchanged.

## Problem

A direct upstream rotation can commit while its HTTP response is lost.
RageAuth V1 rotation creates a replacement but intentionally leaves the old
session valid until its original bounded expiry. The adapter can therefore
retry safely after an ambiguous response without accepting an unverified
replacement. Process-local locks alone still do not solve response recovery
across replicas or restarts.

The adapter combines that bounded V1 retry property with an atomic,
recoverable alias swap in shared Redis. This keeps long-running V2 presence
checks alive beyond the five-minute core-session lifetime.

## Session Records

An adapter token is 32 random bytes encoded as canonical base64url and prefixed
with `ca2_`. Redis keys are derived with a dedicated HMAC-SHA-256 index key;
raw adapter tokens are not Redis keys.

Records have one of three exact states:

```text
active      -> encrypted V1 core token
superseded  -> encrypted replacement adapter token
closing     -> encrypted V1 core token while final close is in progress
```

Sensitive values use AES-256-GCM with record key, field purpose, and creation
time as additional authenticated data. Each complete record also has a
separate HMAC-SHA-256 seal. The index, encryption, and record-signing keys must
be distinct 32-byte production secrets.

## Atomic Rotation

For an active adapter token, the adapter first requests a fresh core session.
After a validated `200` response, one Redis script atomically:

1. compares the exact current serialized record;
2. creates one random replacement token and active record;
3. changes the old record to `superseded` with the encrypted replacement;
4. applies the full session TTL to the replacement; and
5. applies the bounded recovery TTL to the old alias.

The renewed V1 core token is encrypted into the replacement record and is
never returned to the gateway. If another rotation wins the compare-and-swap,
the unused replacement core session is closed on a best-effort basis and is
otherwise bounded by the five-minute core TTL.

## Retry Semantics

- The first valid request returns the new adapter token.
- An identical or concurrent request using the old token reads the
  `superseded` record and returns the same replacement token.
- A lost upstream response can be retried with the still-valid old core token;
  no unverified replacement is accepted.
- A colliding replacement key is discarded and generation is retried.
- A changed or malformed record fails closed; it is never repaired by
  accepting unverified state.
- Expired recovery aliases cannot create a second replacement.
- Shared Redis makes these rules consistent across adapter replicas and
  process restarts.

The gateway independently binds its signed replacement grant to the loader's
original one-use rotation nonce. A different nonce cannot recover that grant.

## Offline Semantics

Logging out through a superseded alias removes only that alias. It does not
close the V1 session still referenced by the active replacement.

Logging out through the active alias atomically changes its record to
`closing`, calls V1 presence-offline once, and deletes the record only after a
valid upstream result. A lost acknowledgement can be retried from the sealed
`closing` record. Conflicting record changes fail closed.

## Security Boundary

Gateway-to-adapter traffic requires all of the following:

- mutual TLS with an allowlisted gateway certificate fingerprint;
- normal CA and hostname validation plus current/backup SPKI pins;
- distinct API credentials;
- an HMAC over method, path, sorted query, signed headers, exact body,
  timestamp, and nonce;
- a Redis-backed globally one-use nonce; and
- an adapter signature over the exact response bytes and request transcript.

Adapter-to-V1 traffic retains CA/hostname validation, current/backup SPKI
pinning, request HMAC, exact route and schema allowlists, bounded bodies, and
redirect/compression rejection. V1 credentials are mounted only into the
adapter, never the public gateway or SDK.

## Acceptance Evidence

The automated suite verifies:

- 40 concurrent rotations produce exactly one replacement token;
- retry through the old alias returns that exact token;
- rotation renews the V1 core session before the original five-minute token
  expires;
- the replacement continues to authorize after the original core token is
  explicitly invalidated in the test fixture;
- closing an old alias does not close V1;
- closing the final active alias closes V1 exactly once;
- ciphertext, record-MAC, request-signature, response-signature, nonce,
  certificate, TLS-pin, schema, encoding, compression, redirect, and size
  tampering fail closed; and
- the real gateway service authenticates through the adapter while the V1
  implementation remains unchanged.

Production still requires real TLS Redis failover/restore evidence and a
staging run against the deployed unchanged V1 endpoints. Those are
infrastructure validation gates, not V1 source changes.
