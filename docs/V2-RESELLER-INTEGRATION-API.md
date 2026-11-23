# RageAuth V2 Per-Reseller Integration API

This API gives one V2 reseller space its own HTTPS endpoint and cryptographic
identity for a website backend, Discord bot, or other trusted server. It does
not expose the V2 Admin API key and it does not replace the reseller's existing
panel token.

## Security model

Each provisioned integration receives:

```text
Endpoint URL                         Unique opaque UUID path
Integration ID                       UUID repeated in every request header
Request private key                  Ed25519 PKCS#8 DER, base64url, shown once
Response public key                  Ed25519 SPKI DER, base64url
Request key fingerprint              SHA-256 for operator verification
Response key fingerprint             SHA-256 and response key ID
```

RageAuth stores only the reseller's request **public** key. RageAuth's separate
response private key is encrypted at rest with the V2 control-plane secret
master key. Requests have a signed timestamp, one-use nonce, exact path, exact
query hash, and exact body hash. Successful requests receive a separately
signed response bound to the original timestamp and nonce.

The endpoint still enforces the reseller ID, application ID, scopes, token-only
space status, expiry, revocation, optional IP allowlist, seller settings, key
ownership, per-endpoint rate limit, global edge limits, and audit logging.

## Production routes

```text
Admin provisioning base
https://api.ragebyte.xyz/v2-control-api/admin

Generated reseller endpoint shape
https://api.ragebyte.xyz/v2-control-api/reseller/instances/{endpoint_id}

Documentation
https://api.ragebyte.xyz/v2-admin/documentation/v2-reseller-integration
```

Provisioning routes use the normal V2 signed Admin API contract: application
Admin API key, HMAC request-signing key, and HMAC response-signing key. Only a
trusted Lovable/Supabase Edge Function or another protected backend may call
them.

## Provision from Lovable

The prepared helper is `integrations/lovable-v2/rageauth-v2.ts`.

```ts
const provisioned = await codAdmin.createResellerIntegration(resellerId, {
  name: "Discord and website integration",
  scopes: [
    "profile:read",
    "licenses:read",
    "licenses:generate",
    "licenses:manage",
    "analytics:read",
    "users:read",
    "users:reset_hwid",
    "users:reset_gpu_hwid",
    "users:add_time",
  ],
  allowed_ip_cidrs: [],
  rate_limit_per_minute: 120,
});

// Display these only to the authenticated owner of this resellerId.
const handoff = {
  endpointUrl: provisioned.endpoint_url,
  integrationId: provisioned.endpoint_id,
  requestPrivateKeyPkcs8B64url:
    provisioned.request_private_key_pkcs8_b64url,
  responsePublicKeySpkiB64url:
    provisioned.response_public_key_spki_b64url,
  requestKeyFingerprint: provisioned.request_key_fingerprint,
  responseKeyFingerprint: provisioned.response_key_fingerprint,
  documentationUrl: provisioned.documentation_url,
};
```

The request private key is returned only by create or rotate. Before returning
the handoff, Lovable must verify its logged-in account owns `resellerId`.
Prefer a one-time reveal. If recovery is required, encrypt the private key with
a server-side KMS/secret key; never store it in plaintext, browser storage,
analytics, logs, or a public Supabase table.

Admin lifecycle methods:

```ts
await codAdmin.getResellerIntegration(resellerId);       // no private key
await codAdmin.rotateResellerIntegration(resellerId);    // endpoint stays stable
await codAdmin.rotateResellerIntegration(resellerId, {
  rotate_endpoint_id: true,                              // explicit URL rotation
});
await codAdmin.revokeResellerIntegration(resellerId);    // immediate 401 afterward
```

Create returns `409` if an active integration already exists. Rotation changes
both cryptographic key pairs. By default it preserves the endpoint UUID,
scopes, expiry, IP allowlist, and rate limit. The old private key stops working
as soon as rotation commits.

## Use in a Node website or Discord bot

Use Node.js 20 or newer and the prepared dependency-free client:

```js
import { RageAuthResellerIntegrationClient } from
  "./rageauth-reseller-integration.mjs";

const rageauth = new RageAuthResellerIntegrationClient({
  endpointUrl: process.env.RAGEAUTH_RESELLER_ENDPOINT_URL,
  integrationId: process.env.RAGEAUTH_RESELLER_INTEGRATION_ID,
  requestPrivateKeyPkcs8B64url:
    process.env.RAGEAUTH_RESELLER_REQUEST_PRIVATE_KEY,
  responsePublicKeySpkiB64url:
    process.env.RAGEAUTH_RESELLER_RESPONSE_PUBLIC_KEY,
});

const generated = await rageauth.generateLicenses({
  count: 25,
  duration_minutes: 10_080,
  code_pattern: "xxxxxx-xxxxxx-xxxxxx-xxxxxx",
  code_character_set: "lower_alnum",
  note: "Website order 1042",
});

const licenses = await rageauth.listLicenses();
await rageauth.licenseAction(licenses[0].id, "reset-hwid");
await rageauth.addLicenseTime(licenses[0].id, 1_440);
```

The complete client is
`integrations/reseller-v2/rageauth-reseller-integration.mjs`. A Discord slash
command example is `integrations/reseller-v2/example-discord-bot.mjs`.

Keep all four `RAGEAUTH_RESELLER_*` values in the bot host or website backend
secret store. Do not put them in `VITE_*`, `NEXT_PUBLIC_*`, HTML, browser
JavaScript, a desktop loader, a mobile app, or a Discord interaction response.

## Available reseller operations

Append these paths to the generated endpoint URL:

| Method | Path | Required scope | Purpose |
| --- | --- | --- | --- |
| `GET` | `/` | `profile:read` | Reseller profile |
| `GET` | `/settings` | `profile:read` | Seller policy affecting this space |
| `GET` | `/license_types` | `licenses:read` | Available duration plans |
| `GET` | `/licenses` | `licenses:read` | This reseller's keys and live details |
| `GET` | `/licenses/{license_id}` | `licenses:read` | One owned key |
| `POST` | `/licenses/generate` | `licenses:generate` | Generate 1-1000 keys per request |
| `POST` | `/licenses/{id}/freeze` | `licenses:manage` | Pause license time |
| `POST` | `/licenses/{id}/unfreeze` | `licenses:manage` | Resume license time |
| `POST` | `/licenses/{id}/ban` | `licenses:manage` | Ban an owned key |
| `POST` | `/licenses/{id}/unban` | `licenses:manage` | Unban an owned key |
| `POST` | `/licenses/{id}/add-time` | `users:add_time` | Add membership minutes |
| `POST` | `/licenses/{id}/reset-hwid` | `users:reset_hwid` | Reset device HWID only |
| `POST` | `/licenses/{id}/reset-gpu-hwid` | `users:reset_gpu_hwid` | Reset GPU ID only |
| `DELETE` | `/licenses/{id}` | `licenses:manage` | Delete an owned key |
| `GET` | `/analytics` | `analytics:read` | Reseller-scoped analytics |
| `GET` | `/users` | `users:read` | Users belonging to reseller keys |
| `GET` | `/users/{user_id}` | `users:read` | One owned user |
| `POST` | `/users/{id}/reset_hwid` | `users:reset_hwid` | Reset user HWID |
| `POST` | `/users/{id}/reset_gpu_hwid` | `users:reset_gpu_hwid` | Reset user GPU ID |
| `POST` | `/users/{id}/add_time` | `users:add_time` | Add user membership minutes |

An integration cannot read or mutate another reseller's license or user even
if it guesses a valid UUID. Ownership is included in every database predicate.

## Exact request signature

Required headers:

```text
X-RageAuth-Integration-ID: <endpoint UUID>
X-RageAuth-Timestamp: <current Unix seconds>
X-RageAuth-Nonce: <base64url 16-32 random bytes, never reused>
X-RageAuth-Signature: <base64url Ed25519 signature>
Content-Type: application/json   # only when there is a body
```

The timestamp window is 90 seconds. Build this UTF-8 canonical value with line
feeds and no trailing newline:

```text
rageauth-reseller-integration-v1
UPPERCASE_METHOD
LOWERCASE_AUTHORITY
EXACT_PUBLIC_PATH
LOWERCASE_SHA256_HEX_OF_RAW_QUERY_BYTES
LOWERCASE_SHA256_HEX_OF_EXACT_BODY_BYTES
TIMESTAMP
NONCE
```

`LOWERCASE_AUTHORITY` is `api.ragebyte.xyz`, which prevents a request signed
for another host from being relayed to production. `EXACT_PUBLIC_PATH` includes
`/v2-control-api/reseller/instances/{endpoint_id}`. Hash the raw query after
`?` exactly as transmitted; do not sort or decode it. Serialize JSON once,
sign those exact bytes, and send the same bytes. Sign the canonical value with
the Ed25519 PKCS#8 private key. TLS hostname and certificate verification remain
mandatory and redirects must be rejected.

## Exact response verification

Authenticated responses include:

```text
X-RageAuth-Response-Timestamp
X-RageAuth-Response-Nonce
X-RageAuth-Response-Signature
X-RageAuth-Response-Key-ID
Cache-Control: no-store
```

Verify the key ID equals the provisioned response fingerprint, then verify the
Ed25519 signature over:

```text
rageauth-reseller-integration-response-v1
HTTP_STATUS
LOWERCASE_AUTHORITY
EXACT_PUBLIC_PATH
LOWERCASE_SHA256_HEX_OF_EXACT_RESPONSE_BODY
ORIGINAL_REQUEST_TIMESTAMP
ORIGINAL_REQUEST_NONCE
RESPONSE_TIMESTAMP
RESPONSE_NONCE
```

Reject a successful response if any signature header is missing, the body or
request binding differs, the response timestamp is stale, the key ID changed,
or signature verification fails. A revoked, expired, malformed, or incorrectly
signed request can return an unsigned `401` because RageAuth has not accepted a
request identity; keep it as a failure and do not trust its body as data.

## Operational rules

1. Provision only after the Lovable account-to-reseller ownership check.
2. Prefer an IP allowlist when the bot or website has stable outbound IPs.
3. Keep the endpoint rate limit finite; split bulk generation into batches.
4. Never retry a timed-out generation blindly. Fetch current keys first to
   avoid an accidental duplicate batch.
5. Rotate immediately after suspected key disclosure. Revoke when the reseller
   is disabled or no longer needs API access.
6. Log fingerprints, endpoint ID, status, and request correlation data, but
   never private keys, signatures, nonces, license values, or response bodies.
7. Never give a reseller the V2 Admin API key or either V2 Admin HMAC key.
