# RageAuth V2 Restricted Staging Deployment

This bundle deploys RC5.1 beside the existing V1 services. It does not replace
the V1 Ragebyte or COD gateways, alter their Redis databases, or change their
SDK routes.

The separate fail-closed production procedure is documented in
`PRODUCTION-DEPLOYMENT.md`. Restricted staging does not satisfy those
production prerequisites.

## Isolation

- Compose project: `rageauth-v2-staging`
- Gateway container: `rageauth-v2-staging-gateway`
- Redis container: `rageauth-v2-staging-redis`
- Private Redis network: `rageauth-v2-staging-internal`
- Public route: `/v2-loader-gateway/`
- V1 routes preserved: `/loader-gateway/` and `/cod-loader-gateway/`
- Route access: one explicit IPv4 CIDR
- V2 protocol enabled; legacy protocol disabled
- Dedicated state, audit log, signing key, session keys, and admin keys

## Server Layout

The deployment root is `/opt/rageauth-v2-staging`:

```text
docker-compose.v2-staging.yml
.env.compose                       root-only, generated on the VPS
secrets/                           root-only, generated on the VPS
state/
  redis/
  audit/
  artifacts/
source/
  gateway/
  sdk/
  docs/
```

## Deployment Order

1. Verify the RC5.1 source archive SHA-256.
2. Run `prepare-v2-staging-root.sh` with the expected bundle SHA-256.
3. Run `provision-v2-staging.sh`.
4. Verify the internal `/health/live` and `/health/ready` endpoints.
5. Run `install-v2-staging-route.sh <tester-ip>/32`.
6. Run `validate-v2-staging.sh`.
7. Run `check-v2-final.sh <tester-ip>/32` and require
   `FINAL_AUDIT=PASS`.

The route installer backs up the two Nginx files before editing, validates with
`nginx -t`, and restores the exact backup if validation fails.

## Rollback

Run `rollback-v2-staging.sh`. It removes only the marked V2 Nginx blocks and
stops only the V2 Compose project. V1 remains running, and V2 state and secrets
are retained for diagnosis.

## Security Scope

This is restricted staging, not production approval. It intentionally runs
with a local Ed25519 signing key and without the external TPM/VBS attestation
verifier or remote HSM signer. Those production gates remain mandatory before
customer traffic or a V2 production SDK release.
