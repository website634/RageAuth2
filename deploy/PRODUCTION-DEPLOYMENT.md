# RageAuth V2 Production Deployment

The production topology deploys V2 beside V1. The production scripts never run
`up`, `restart`,
`stop`, `down`, or `recreate` against the V1 Compose project. The only V1
runtime operation is a validated Nginx configuration reload. The installer
records every V1 container ID before the change and requires the same IDs
afterward.

## Required external services

The gateway intentionally refuses production startup until all of these are
real and reachable:

- TLS Redis with a dedicated non-default ACL user, persistence, tested
  failover, backup, and restore
- HSM or managed-key Ed25519 signing service
- TPM 2.0 or VBS attestation verifier
- off-host append-only audit collector
- mutual-TLS client identity and private CA for those trust services
- pinned HTTPS access to the unchanged V1 integration endpoints
- V2 core-adapter server and gateway-client certificates from private CAs
- reviewed loader artifact

Staging software keys, local Redis, disabled attestation, missing adapter
response signing, or one-pin trust configurations cannot pass production
validation.

The V2 core adapter is the cryptographic boundary around the existing V1 API.
It accepts only allowlisted gateway client certificates, validates a fresh
HMAC request and Redis-backed nonce, forwards an allowlisted request to V1 over
pinned TLS, validates the endpoint schema, and signs the exact response bytes
for the V2 gateway. V1 code, containers, database schema, and API behavior stay
unchanged.

## Image release

Run `build-sign-production-image.sh` only from a clean committed source tree.
It builds and pushes an amd64 image by digest, creates an SPDX SBOM and SLSA
provenance, rejects high or critical Trivy findings, and signs the image plus
both attestations with a KMS, HSM, or hardware-token Cosign key.

The deployment preflight independently verifies the image signature,
provenance, SBOM attestation, and vulnerability gate.

## Files on the server

Install the deployment package under:

```text
/opt/rageauth-v2-production
```

Create:

```text
config/gateway.env                 root:root 0600
config/core-adapter.env            root:root 0600
.env.compose                       root:root 0600
secrets/                           10001:10001 0500
secrets/*                          10001:10001 0400
core-adapter-secrets/              10001:10001 0500
core-adapter-secrets/*             10001:10001 0400
artifacts/                         10001:10001
audit/gateway-a/                   10001:10001 0750
audit/gateway-b/                   10001:10001 0750
release/cosign.pub                 root:root 0644
```

Use `production-compose.env.example`,
`gateway.production.env.example`, `core-adapter.production.env.example`, and
`production-secrets.README` as the schemas. Never place a real secret in an
environment file; only `_FILE` paths belong there.

## Deploy

```sh
chmod 0700 \
  preflight-v2-production.sh \
  verify-production-image.sh \
  deploy-v2-production.sh \
  rollback-v2-production.sh

./deploy-v2-production.sh
```

The installer:

1. verifies image and configuration gates;
2. confirms all three V1 public health endpoints;
3. snapshots V1 container identities;
4. creates isolated V2 edge, core, and egress networks;
5. replaces adapter A and gateway A, waits for readiness, then repeats for B;
6. connects only V1 Nginx to the internal V2 edge network;
7. backs up, validates, and reloads Nginx;
8. checks V2 readiness and every V1 endpoint again; and
9. verifies that no V1 container changed identity.

Any failure restores the prior Nginx files and prior immutable V2 image. On a
first deployment it removes only the failed V2 Compose project.

## Rollback

```sh
./rollback-v2-production.sh
```

Rollback removes only the V2 route and V2 containers, reloads Nginx after
`nginx -t`, and verifies V1 before disconnecting the dedicated edge network.
