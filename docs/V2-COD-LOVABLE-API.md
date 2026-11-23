# RageAuth V2 COD API for Lovable

This is the prepared server-side integration contract for moving the COD
website from V1 application `53dade4b-57de-412c-9cb7-4538d90085c5` to V2 Call
of Duty application `233c615d-3697-46d2-aef4-3d4a90c8483e`.

The API is live, but the website must not switch to it until the migration is
explicitly authorized and its signed migration report passes verification.

## Production URLs

```text
Admin API       https://api.ragebyte.xyz/v2-control-api/admin
Reseller API    https://api.ragebyte.xyz/v2-control-api/reseller
Admin OpenAPI   https://api.ragebyte.xyz/v2-control-api/admin/openapi.json
Reseller OpenAPI https://api.ragebyte.xyz/v2-control-api/reseller/openapi.json
COD gateway     https://api.ragebyte.xyz/v2-cod-loader-gateway
```

The application is selected by the Admin API key. Do not put the application
ID in a request body unless a documented endpoint explicitly asks for it.

## Lovable/Supabase secrets

Set these only in Supabase Edge Function secrets or an equivalent server-side
secret store:

```text
RAGEAUTH_V2_ADMIN_BASE_URL=https://api.ragebyte.xyz/v2-control-api/admin
RAGEAUTH_V2_RESELLER_BASE_URL=https://api.ragebyte.xyz/v2-control-api/reseller
RAGEAUTH_V2_COD_ADMIN_API_KEY=<V2 COD Admin API key>
RAGEAUTH_V2_COD_REQUEST_SIGNING_KEY=<V2 COD request-signing key>
RAGEAUTH_V2_COD_RESPONSE_SIGNING_KEY=<V2 COD response-signing key>
```

Never expose those values through `VITE_*`, `NEXT_PUBLIC_*`, browser JavaScript,
HTML, local storage, analytics, logs, or a loader. Do not provide the core API
secret, file-encryption key, gateway admin key, database credentials, or any
private signing key to Lovable.

Use the prepared module:

```ts
import { RageAuthV2AdminClient } from "./_shared/rageauth-v2.ts";

export const codAdmin = new RageAuthV2AdminClient({
  baseUrl: Deno.env.get("RAGEAUTH_V2_ADMIN_BASE_URL")!,
  adminApiKey: Deno.env.get("RAGEAUTH_V2_COD_ADMIN_API_KEY")!,
  requestSigningKeyBase64: Deno.env.get(
    "RAGEAUTH_V2_COD_REQUEST_SIGNING_KEY",
  )!,
  responseSigningKeyBase64: Deno.env.get(
    "RAGEAUTH_V2_COD_RESPONSE_SIGNING_KEY",
  )!,
});
```

The module is at `integrations/lovable-v2/rageauth-v2.ts`. It uses Web Crypto,
so it works in Supabase Edge Functions and current server-side Node runtimes.
It signs the exact request, uses a single-use nonce and timestamp, rejects
redirects, authenticates signed responses, and refuses to initialize in a
browser.

## V1 to V2 route map

| V1 operation | V2 operation |
| --- | --- |
| `POST /api/admin/licenses/generate` | `POST /v2-control-api/admin/licenses/generate` |
| V1 admin license list/info | `GET /v2-control-api/admin/licenses` or `/licenses/by-code/{code}` |
| Local reseller ownership mirror | Native `reseller_id` on generation plus `/licenses/assign-reseller` for backfill |
| V1 freeze/ban/reset/add-time/delete | Same action below `/v2-control-api/admin/licenses/{license_id}` |
| V1 reseller-space create/list | `POST/GET /v2-control-api/admin/reseller-spaces` |
| V1 reseller token API | `/v2-control-api/reseller/*` |

Do not keep `RAGEAUTH_COD_ADMIN_API_KEY` as a fallback after cutover. Rename the
secret to the V2-specific name so an accidental rollback cannot send a V2 body
to V1 or use a V1 credential against the wrong surface.

## Generate keys

```ts
const result = await codAdmin.generateLicenses({
  count: 50,
  duration_minutes: 43_200,
  code_prefix: "cod-",
  code_pattern: "xxxxxx-xxxxxx-xxxxxx-xxxxxx",
  code_character_set: "lower_alnum",
  note: "Website order 1042",
});

const codes = result.codes;
```

For a portal reseller, always send the V2 reseller-space ID. The generated
licenses are then committed with native `license.reseller_id` ownership in the
same transaction; a local ownership mirror is no longer authoritative:

```ts
const result = await codAdmin.generateLicenses({
  reseller_id: resellerId,
  count: 50,
  duration_minutes: 43_200,
  code_prefix: "cod-",
  code_pattern: "xxxxxx-xxxxxx-xxxxxx-xxxxxx",
  code_character_set: "lower_alnum",
  note: "Portal reseller order 1042",
});

if (result.reseller_id !== resellerId) {
  throw new Error("RageAuth did not confirm reseller ownership");
}
```

An unknown, disabled, cross-application, or non-instance `reseller_id` returns
`404`. Omitting `reseller_id` remains backward compatible and creates an
admin-owned license with `reseller_id: null`.

Exactly one duration source is allowed:

```json
{ "duration_minutes": 43200 }
{ "lifetime": true }
{ "license_type_id": "00000000-0000-4000-8000-000000000000" }
```

Supported character sets are `upper_alnum`, `lower_alnum`, `mixed_alnum`,
`letters`, `lower_letters`, `mixed_letters`, `numbers`, and `hex`. `x` and `X`
in the pattern are random placeholders; other allowed characters are literal.
One request can create 1-1000 keys. There is no lifetime account quota, so a
larger order should be split into sequential batches. Do not blindly retry a
timed-out generation request; first query the order note or current keys to
avoid creating an extra batch.

## Fetch and manage keys

```ts
const page = await codAdmin.listLicenses({
  limit: 100,
  offset: 0,
  status: "all",
  search: "cod-",
  resellerId: undefined,
});

const license = await codAdmin.getLicenseByCode("cod-abc123");
const id = String(license.id);

await codAdmin.licenseAction(id, "freeze");
await codAdmin.licenseAction(id, "unfreeze");
await codAdmin.addLicenseTime(id, 1_440);
await codAdmin.licenseAction(id, "ban", { reason: "Chargeback" });
await codAdmin.licenseAction(id, "unban");
await codAdmin.licenseAction(id, "reset-hwid");
await codAdmin.licenseAction(id, "reset-gpu-hwid");
await codAdmin.deleteLicense(id);
```

COD and Arc also expose an administrator-only full activation reset. This is a
separate call because it destroys the current user binding rather than changing
one hardware field:

```ts
const hardResetApplication = app === "arc" ? "arc" : "cod";
await codAdmin.request(
  "POST",
  `/licenses/${hardResetApplication}/${encodeURIComponent(id)}/hard-reset`,
  { confirmation: "HARD_RESET", reason: "Approved ownership reset" },
);
```

Use the Arc Admin API key and Arc request/response signing keys when the selected
application is Arc; use the COD credential set for COD. Never expose either set
to browser JavaScript. The operation keeps the code, configured duration and
reseller instance assignment, returns the key as `unused`, and revokes the old
user, sessions, device binding, hardware inventory, HWID and GPU ID. Reseller
tokens cannot call it.

Each admin license record includes code, creation/activation/expiry times,
remaining seconds, status, lifetime/used/active/expired/frozen/banned flags,
reseller ownership, user identity, HWID, GPU ID, known IPs, last seen,
online/offline presence, and session count.

To fetch one reseller's complete key feed with admin authority, pass its ID and
paginate until `has_more` is false:

```ts
const resellerKeys = await codAdmin.listLicenses({
  resellerId,
  limit: 500,
  offset: 0,
  status: "all",
});
```

## Create a reseller instance

```ts
const created = await codAdmin.createResellerSpace({
  name: "Example reseller",
  unlimited_access: true,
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
});

// Store once in the reseller's server-side secret record.
const resellerId = created.id;
const resellerToken = created.access_token;
```

The full token is returned only on create or rotate. RageAuth stores only its
SHA-256 hash. Listing a reseller later returns its ID, name, token prefix,
scopes, expiry, last use, creation time, generated key count, and activated key
count, but never the full token.

```ts
const spaces = await codAdmin.listResellerSpaces();
const space = await codAdmin.getResellerSpace(resellerId);
const replacement = await codAdmin.rotateResellerToken(resellerId);
await codAdmin.revokeResellerToken(resellerId);
await codAdmin.disableResellerSpace(resellerId);
```

`GET /reseller-spaces` is the authoritative instance feed. Join website users
to `space.id`, not to a name or token prefix. To fetch every native key owned by
an instance, paginate `GET /licenses?reseller_id={space.id}` until `has_more`
is false.

## Backfill existing mirrored ownership

For the existing rows in `reseller_generated_licenses`, group exact license
codes by their V2 `reseller_id` and submit batches of at most 1000:

```ts
const result = await codAdmin.assignLicensesToReseller(resellerId, exactCodes);

if (result.matched_count !== exactCodes.length) {
  throw new Error("RageAuth reseller ownership backfill was incomplete");
}
```

`POST /licenses/assign-reseller` is atomic and idempotent. It returns `404` if
any code does not exist in the COD application and `409` if any code already
belongs to a different reseller. It never silently steals ownership. Keep the
local mirror during reconciliation, compare it with the native filtered feed,
then stop using the mirror for authorization after every row matches.

## Give one reseller a dedicated API endpoint

Provision this only from a Lovable/Supabase Edge Function after verifying that
the signed-in portal account owns `resellerId`:

```ts
const integration = await codAdmin.createResellerIntegration(resellerId, {
  name: "Website and Discord bot",
  allowed_ip_cidrs: [],
  rate_limit_per_minute: 120,
});
```

It returns a unique URL under
`/v2-control-api/reseller/instances/{endpoint_id}`, a one-time Ed25519 request
private key, and an Ed25519 response public key. It does not expose or rotate
the reseller panel token. The full create/inspect/rotate/revoke contract,
server-side Node client, Discord example, and signature format are documented
in `docs/V2-RESELLER-INTEGRATION-API.md`.

```ts
await codAdmin.getResellerIntegration(resellerId);       // public data only
await codAdmin.rotateResellerIntegration(resellerId);    // URL stays the same
await codAdmin.revokeResellerIntegration(resellerId);    // immediate revoke
```

Never put the private key in browser code or return it to a different reseller.
The normal Lovable Admin API credentials stay only in the platform backend and
are never included in the reseller handoff.

## Reseller-owned website session

Keep each reseller token in the website backend and instantiate the scoped
client per reseller request. Never return the token to browser code.

```ts
import { RageAuthV2ResellerClient } from "./_shared/rageauth-v2.ts";

const reseller = new RageAuthV2ResellerClient({
  baseUrl: Deno.env.get("RAGEAUTH_V2_RESELLER_BASE_URL")!,
  accessToken: resellerTokenFromServerStorage,
});

const profile = await reseller.me();
const analytics = await reseller.analytics();
const keys = await reseller.listLicenses();
const users = await reseller.listUsers();

const generated = await reseller.generateLicenses({
  count: 100,
  duration_minutes: 10_080,
  code_pattern: "xxxxxx-xxxxxx-xxxxxx",
  code_character_set: "lower_alnum",
});

await reseller.licenseAction(String(keys[0].id), "reset-hwid");
await reseller.licenseAction(String(keys[0].id), "reset-gpu-hwid");
await reseller.addLicenseTime(String(keys[0].id), 1_440);
await reseller.licenseAction(String(keys[0].id), "freeze");
await reseller.licenseAction(String(keys[0].id), "ban", {
  reason: "Reseller action",
});
await reseller.deleteLicense(String(keys[0].id));
```

The backend validates token hash, revocation, expiry, active reseller, owning
application, owning reseller, required scope, seller settings, and rate limit
on every call. A reseller cannot read or mutate another reseller's keys/users.

## Application-wide freeze and six-day credit

```ts
const gate = await codAdmin.getLicenseGate();
await codAdmin.freezeLicenseGate();
await codAdmin.addFrozenLicenseTime({
  operation_id: crypto.randomUUID(),
  minutes: 8_640,
  reason: "V1 to V2 migration credit",
});
await codAdmin.unfreezeLicenseGate();
```

`operation_id` makes the gate time adjustment idempotent. At the prepared COD
migration, the six-day credit is written by the migration transaction itself;
the website must not call `addFrozenLicenseTime` for that same credit.

## Migration behavior visible to the website

- V1 license codes and IDs are preserved.
- Reseller IDs, names, usernames, password hashes, ownership, settings, and
  access-token hashes/scopes/expiry are preserved.
- Every migrated HWID and GPU binding is reset by deliberately omitting V1
  device rows. Users bind to the V2 identity on their next successful login.
- Existing V2 COD rows and its file remain untouched.
- Non-deleted finite keys receive six days. Lifetime keys remain lifetime.
- Deleted keys remain deleted and are not revived.
- Individual key freeze state is preserved and the V2 COD application gate is
  left frozen after import.
- Redis sessions, nonces, challenges, and gateway/core sessions are not copied.
- The old V1 COD application is removed only after V2 data, API, loader, and
  website checks pass. V1 Ragebyte remains untouched.

## Cutover acceptance checks

1. Verify the fresh V1 and V2 backup hashes locally and on the VPS.
2. Verify the signed migration plan and execute report.
3. Confirm every source license code and reseller username exists in V2.
4. Confirm imported device count is zero while pre-existing V2 devices remain.
5. Confirm the V2 COD gate is frozen and the six-day adjustment appears once.
6. Run signed read-only API calls from the website backend.
7. Generate one temporary key and one temporary reseller space, then remove
   both after verification.
8. Test a migrated key through the V2 SDK while the controlled gate state is
   handled as expected.
9. Switch website secrets and URLs atomically.
10. Only then authorize the separate V1 COD removal finalizer.

The full request canonicalization and response verification contract is in
`docs/V2-ADMIN-API.md`. The implementation must reject unsigned/tampered
success responses and must keep authentication failures as failures.
