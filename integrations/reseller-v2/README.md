# RageAuth V2 Reseller Integration

Files:

- `rageauth-reseller-integration.mjs`: dependency-free Node.js 20+ client that
  signs every request and verifies every authenticated response.
- `example-discord-bot.mjs`: minimal `discord.js` slash-command example.
- `rageauth-reseller-integration.test.mjs`: deterministic protocol tests.

Required server-side environment values are returned once by the V2 Admin API:

```text
RAGEAUTH_RESELLER_ENDPOINT_URL
RAGEAUTH_RESELLER_INTEGRATION_ID
RAGEAUTH_RESELLER_REQUEST_PRIVATE_KEY
RAGEAUTH_RESELLER_RESPONSE_PUBLIC_KEY
```

See `docs/V2-RESELLER-INTEGRATION-API.md` for provisioning, endpoint actions,
the exact wire protocol, rotation, revocation, and operational guidance.

Run the client tests:

```bash
node --test rageauth-reseller-integration.test.mjs
```
