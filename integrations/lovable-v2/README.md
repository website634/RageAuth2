# RageAuth V2 server integration for Lovable

Use `rageauth-v2.ts` only from a Supabase Edge Function or another trusted
server runtime. It signs every V2 application-admin request and authenticates
every signed response. It also exposes a separate reseller-token client whose
calls remain restricted to the reseller and scopes represented by that token.
Both clients stream into a strict response-size ceiling instead of allocating an
unbounded response body.

The complete endpoint and cutover guide is
[`docs/V2-COD-LOVABLE-API.md`](../../docs/V2-COD-LOVABLE-API.md).

Run the self-contained protocol tests with Node 22 or newer:

```text
node --test integrations/lovable-v2/rageauth-v2.test.mjs
```

No live credentials are included in this directory.
