import assert from "node:assert/strict";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

const APP_ID = "00000000-0000-4000-8000-000000000011";
const OTHER_APP_ID = "00000000-0000-4000-8000-000000000012";
const signingKeys = crypto.generateKeyPairSync("ed25519");
const signingPrivateDer = signingKeys.privateKey
  .export({ format: "der", type: "pkcs8" })
  .toString("base64");
const signingPublicKey = signingKeys.publicKey
  .export({ format: "jwk" }).x;
const approvalKeys = crypto.generateKeyPairSync("ed25519");
const approvalPublicKey = approvalKeys.publicKey
  .export({ format: "jwk" }).x;
const redisPassword = crypto.randomBytes(32).toString("base64url");
const secretRoot = fs.mkdtempSync(
  path.join(os.tmpdir(), "rageauth-config-hardening-")
);
const fileBackedSecretNames = [
  "RAGEAUTH_API_KEY",
  "RAGEAUTH_API_SECRET",
  "RAGEAUTH_REQUEST_SIGNING_KEY",
  "RAGEAUTH_RESPONSE_SIGNING_KEY",
  "BACKEND_SESSION_SECRET",
  "SESSION_ENCRYPTION_KEY",
  "LOADER_GATEWAY_ADMIN_KEY",
  "LOADER_GATEWAY_ADMIN_SIGNING_KEY",
  "REDIS_URL",
  "LOADER_STATUS_REDIS_URL",
  "SECURITY_EVENTS_REDIS_URL",
  "REDIS_CA_B64",
  "LOG_MONITOR_CONFIG_REDIS_URL",
  "LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64",
  "LOADER_MANIFEST_SIGNING_KEY",
  "LOG_MONITOR_DISCORD_WEBHOOK_URL",
  "LOG_MONITOR_HASH_KEY",
  "TRUSTED_CLIENT_PROXY_SECRET",
  "INTERNAL_SERVICE_CLIENT_CERT_B64",
  "INTERNAL_SERVICE_CLIENT_KEY_B64",
  "INTERNAL_SERVICE_CA_B64",
  "V2_SIGNING_PRIVATE_KEY_B64",
  "V2_SIGNING_SERVICE_SHARED_KEY_B64",
  "V2_ATTESTATION_SHARED_KEY_B64",
  "REMOTE_AUDIT_SHARED_KEY_B64",
  "V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64"
];

after(() => {
  fs.rmSync(secretRoot, { recursive: true, force: true });
});

test("production startup rejects a missing core request-signing key", () => {
  const result = runGateway({
    RAGEAUTH_REQUEST_SIGNING_KEY: ""
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /RAGEAUTH_REQUEST_SIGNING_KEY is required in production/
  );
});

test("production startup requires file-backed secrets", () => {
  const result = runGateway({}, { materializeSecrets: false });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /REQUIRE_FILE_BACKED_SECRETS must remain enabled in production/
  );
});

test("file-backed mode rejects inline production secrets", () => {
  const result = runGateway(
    { REQUIRE_FILE_BACKED_SECRETS: "true" },
    { materializeSecrets: false }
  );
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /RAGEAUTH_API_KEY must be supplied through RAGEAUTH_API_KEY_FILE/
  );
});

test("production startup rejects a missing core response-signing key", () => {
  const result = runGateway({
    RAGEAUTH_RESPONSE_SIGNING_KEY: ""
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /RAGEAUTH_RESPONSE_SIGNING_KEY is required in production/
  );
});

test("production startup rejects reused security secrets", () => {
  const shared = crypto.randomBytes(32).toString("base64");
  const result = runGateway({
    RAGEAUTH_REQUEST_SIGNING_KEY: shared,
    RAGEAUTH_RESPONSE_SIGNING_KEY: shared
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /RAGEAUTH_RESPONSE_SIGNING_KEY must be distinct from RAGEAUTH_REQUEST_SIGNING_KEY/
  );
});

test("production startup separates the core API key from every signing secret", () => {
  const shared = crypto.randomBytes(32).toString("base64url");
  const result = runGateway({
    RAGEAUTH_API_KEY: shared,
    RAGEAUTH_API_SECRET: shared
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /RAGEAUTH_API_SECRET must be distinct from RAGEAUTH_API_KEY/
  );
});

test("production startup rejects unsigned admin requests", () => {
  const result = runGateway({
    REQUIRE_SIGNED_ADMIN_REQUESTS: "false"
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /REQUIRE_SIGNED_ADMIN_REQUESTS must remain enabled in production/
  );
});

test("production startup requires independent approval for destructive admin actions", () => {
  const result = runGateway({
    REQUIRE_DUAL_CONTROL_ADMIN_ACTIONS: "false"
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /REQUIRE_DUAL_CONTROL_ADMIN_ACTIONS must remain enabled in production/
  );
});

test("production startup rejects process-local v2 signing keys", () => {
  const result = runGateway({
    V2_SIGNING_PROVIDER: "local",
    V2_SIGNING_PRIVATE_KEY_B64: signingPrivateDer
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /Production v2 signing must use the isolated remote signing provider/
  );
});

test("production startup requires device attestation and software-key rejection", () => {
  for (const overrides of [
    {
      V2_DEVICE_ATTESTATION_MODE: "off",
      V2_REJECT_SOFTWARE_DEVICE_KEYS: "true"
    },
    {
      V2_DEVICE_ATTESTATION_MODE: "required",
      V2_REJECT_SOFTWARE_DEVICE_KEYS: "false"
    },
    {
      V2_DEVICE_ATTESTATION_MODE: "required",
      V2_REJECT_SOFTWARE_DEVICE_KEYS: "true",
      V2_ATTESTATION_VERDICT_VERSION: "1"
    }
  ]) {
    const result = runGateway(overrides);
    assert.notEqual(result.status, 0);
    assert.match(
      result.stderr,
      /External-trust production requires verified version 2 device attestation/
    );
  }
});

test("single-host production rejects unverifiable attestation claims", () => {
  for (const overrides of [
    {
      DEPLOYMENT_SECURITY_PROFILE: "single-host-hardened",
      V2_DEVICE_ATTESTATION_MODE: "required",
      V2_REJECT_SOFTWARE_DEVICE_KEYS: "true"
    },
    {
      DEPLOYMENT_SECURITY_PROFILE: "single-host-hardened",
      V2_DEVICE_ATTESTATION_MODE: "off",
      V2_REJECT_SOFTWARE_DEVICE_KEYS: "true"
    }
  ]) {
    const result = runGateway(overrides);
    assert.notEqual(result.status, 0);
    assert.match(
      result.stderr,
      /Single-host hardened production must disable unverifiable hardware-attestation claims/
    );
  }
});

test("startup rejects incomplete internal mutual-TLS identity", () => {
  const result = runGateway({
    INTERNAL_SERVICE_CLIENT_CERT_B64:
      Buffer.alloc(64, 1).toString("base64"),
    INTERNAL_SERVICE_CLIENT_KEY_B64: ""
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /INTERNAL_SERVICE_CLIENT_CERT_B64 and INTERNAL_SERVICE_CLIENT_KEY_B64/
  );
});

test("hardware inventory requires a dedicated canonical encryption key", () => {
  for (const overrides of [
    {
      V2_HARDWARE_INVENTORY_MODE: "optional",
      V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64: ""
    },
    {
      V2_HARDWARE_INVENTORY_MODE: "off",
      V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64:
        crypto.randomBytes(32).toString("base64")
    }
  ]) {
    const result = runGateway(overrides);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /V2 hardware inventory|V2_HARDWARE_INVENTORY/);
  }
});

test("startup rejects typoed boolean security controls", () => {
  const result = runGateway({
    REQUIRE_ENCRYPTED_SESSION_PAYLOADS: "ture"
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /REQUIRE_ENCRYPTED_SESSION_PAYLOADS/
  );
});

test("startup rejects a cross-origin core health probe", () => {
  const result = runGateway({
    RAGEAUTH_HEALTH_URL: "https://attacker.example/api/health"
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /RAGEAUTH_HEALTH_URL must be a same-origin HTTPS URL/
  );
});

test("startup rejects incomplete or aliased core failover endpoints", () => {
  for (const overrides of [
    {
      RAGEAUTH_BACKUP_BASE_URL:
        "https://backup-auth.example.invalid/api/integration"
    },
    {
      RAGEAUTH_BACKUP_BASE_URL:
        "https://auth.example.invalid/api/integration",
      RAGEAUTH_BACKUP_HEALTH_URL:
        "https://auth.example.invalid/api/health"
    },
    {
      RAGEAUTH_BACKUP_BASE_URL:
        "https://backup-auth.example.invalid/wrong/path",
      RAGEAUTH_BACKUP_HEALTH_URL:
        "https://backup-auth.example.invalid/api/health"
    }
  ]) {
    const result = runGateway(overrides);
    assert.notEqual(result.status, 0);
    assert.match(
      result.stderr,
      /RAGEAUTH_BACKUP_BASE_URL and RAGEAUTH_BACKUP_HEALTH_URL|distinct origin and the same integration path/
    );
  }
});

test("startup rejects ambiguous trusted-proxy security headers", () => {
  const result = runGateway({
    TRUSTED_CLIENT_FINGERPRINT_HEADER: "x-rageauth-shared",
    TRUSTED_CLIENT_PROXY_SECRET_HEADER: "x-rageauth-shared"
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /Trusted-client header names must be valid, distinct, and non-sensitive/
  );
});

test("startup separates trusted-client proof headers from routing and audit headers", () => {
  for (const name of ["x-forwarded-for", "x-real-ip", "x-request-id", "x-rageauth-client-ip"]) {
    const result = runGateway({ TRUSTED_CLIENT_PROXY_SECRET_HEADER: name });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Trusted-client header names must be valid, distinct, and non-sensitive/);
  }
});

test("startup rejects a malformed session-encryption key", () => {
  const result = runGateway({
    SESSION_ENCRYPTION_KEY: "A".repeat(44)
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /SESSION_ENCRYPTION_KEY must be a base64-encoded 32-byte key/
  );
});

test("v2 startup rejects an application/core identity mismatch", () => {
  const result = runGateway({
    V2_ENABLED: "true",
    V2_APPLICATION_ID: OTHER_APP_ID,
    V2_SIGNING_KEY_ID: "test-ed25519",
    V2_ARTIFACT_ID: "test-artifact",
    V2_ARTIFACT_SHA256: "1".repeat(64),
    V2_ARTIFACT_PATH: fileURLToPath(import.meta.url)
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /V2_APPLICATION_ID must match RAGEAUTH_APPLICATION_ID/
  );
});

test("production startup rejects the legacy-only protocol profile", () => {
  const result = runGateway({
    V2_ENABLED: "false",
    LEGACY_PROTOCOL_ENABLED: "true"
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /Production must enable V2_ENABLED and keep LEGACY_PROTOCOL_ENABLED disabled/
  );
});

test("production startup rejects literal placeholder secrets", () => {
  const result = runGateway({
    BACKEND_SESSION_SECRET:
      "replace_with_at_least_32_random_characters"
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /BACKEND_SESSION_SECRET must not use a placeholder/
  );
});

test("production startup requires durable operational auditing", () => {
  const result = runGateway({
    SECURITY_AUDIT_LOG_REQUIRED: "false"
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /Production requires durable local and remote security auditing/
  );
});

test("production startup requires off-host audit collection", () => {
  const result = runGateway({
    REMOTE_AUDIT_REQUIRED: "false",
    REMOTE_AUDIT_URL: "",
    REMOTE_AUDIT_SHARED_KEY_B64: "",
    REMOTE_AUDIT_SPKI_SHA256_B64: "",
    REMOTE_AUDIT_BACKUP_SPKI_SHA256_B64: ""
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /Production requires durable local and remote security auditing/
  );
});

test("production startup requires internal mTLS", () => {
  const result = runGateway({
    INTERNAL_SERVICE_REQUIRE_MTLS: "false"
  });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Production trust services require mTLS/);
});

test("production startup requires backup trust-service pins", () => {
  for (const overrides of [
    { RAGEAUTH_TLS_BACKUP_SPKI_SHA256_B64: "" },
    { V2_SIGNING_SERVICE_BACKUP_SPKI_SHA256_B64: "" },
    { V2_ATTESTATION_BACKUP_SPKI_SHA256_B64: "" },
    { REMOTE_AUDIT_BACKUP_SPKI_SHA256_B64: "" }
  ]) {
    const result = runGateway(overrides);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /requires a backup SPKI pin/);
  }
});

test("production startup rejects plaintext Redis", () => {
  const result = runGateway({
    REDIS_URL: "redis://127.0.0.1:6379/0"
  });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /REDIS_URL must use rediss:\/\//);
});

test("production startup rejects unauthenticated or ambiguous Redis URLs", () => {
  for (const redisUrl of [
    "rediss://127.0.0.1:6379/0",
    `rediss://default:${redisPassword}@127.0.0.1:6379/0`,
    `rediss://rageauth:${redisPassword}@127.0.0.1:6379/0?tls=false`,
    `rediss://rageauth:${redisPassword}@127.0.0.1:6379/256`,
    `rediss://rageauth:${redisPassword}@127.0.0.1:6379/0/extra`
  ]) {
    const result = runGateway({ REDIS_URL: redisUrl });
    assert.notEqual(result.status, 0);
    assert.match(
      result.stderr,
      /REDIS_URL must use rediss:\/\//
    );
  }
});

test("startup rejects non-canonical webhook configuration encryption", () => {
  const canonical = Buffer.alloc(32).toString("base64");
  const nonCanonical =
    canonical.slice(0, 42) +
    (canonical[42] === "A" ? "B" : "A") +
    canonical.slice(43);
  const result = runGateway({
    LOG_MONITOR_CONFIG_REDIS_URL:
      `rediss://rageauth:${redisPassword}@127.0.0.1:6380/0`,
    LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64: nonCanonical
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64 must be a canonical base64-encoded 32-byte key/
  );
});

test("startup rejects malformed trusted-proxy networks", () => {
  for (const cidr of [
    "10.0.0.0/99",
    "10.0.0.1/0",
    "2001:db8::1/0",
    "fe80::1%eth0/64"
  ]) {
    const result = runGateway({
      TRUSTED_PROXY_CIDRS: cidr
    });
    assert.notEqual(result.status, 0);
    assert.match(
      result.stderr,
      /TRUSTED_PROXY_CIDRS must contain valid/
    );
  }
});

test("required trusted-client mode rejects missing or malformed fingerprints", () => {
  for (const fingerprints of [
    "",
    "not-a-certificate-fingerprint",
    `${"a".repeat(64)},${"A".repeat(64)}`
  ]) {
    const result = runGateway({
      TRUSTED_CLIENT_MODE: "required",
      TRUSTED_CLIENT_PROXY_SECRET:
        crypto.randomBytes(32).toString("base64url"),
      TRUSTED_CLIENT_FINGERPRINTS: fingerprints
    });
    assert.notEqual(result.status, 0);
    assert.match(
      result.stderr,
      /TRUSTED_CLIENT_FINGERPRINTS/
    );
  }
});

test("startup rejects an unsafe core Host override", () => {
  const result = runGateway({
    RAGEAUTH_HOST_HEADER: "auth.example.invalid/path"
  });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /RAGEAUTH_HOST_HEADER must be a valid/);
});

test("startup rejects ambiguous loader-version configuration", () => {
  const result = runGateway({
    ALLOWED_LOADER_VERSIONS: "2.0.0,2.0.0"
  });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /ALLOWED_LOADER_VERSIONS must contain 1-32/);
});

test("v2 startup rejects non-canonical private-key encoding", () => {
  const result = runGateway({
    V2_SIGNING_PROVIDER: "local",
    V2_SIGNING_PRIVATE_KEY_B64: `${signingPrivateDer}=`
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /V2_SIGNING_PRIVATE_KEY_B64 must be canonical base64/
  );
});

function runGateway(overrides, options = { materializeSecrets: true }) {
  const childEnvironment = {
      ...process.env,
      NODE_ENV: "production",
      REQUIRE_FILE_BACKED_SECRETS: "true",
      PORT: "65534",
      RAGEAUTH_BASE_URL: "https://auth.example.invalid/api/integration",
      RAGEAUTH_API_KEY: crypto.randomBytes(24).toString("hex"),
      RAGEAUTH_API_SECRET: crypto.randomBytes(32).toString("base64url"),
      RAGEAUTH_APPLICATION_ID: APP_ID,
      RAGEAUTH_REQUEST_SIGNING_KEY: crypto.randomBytes(32).toString("base64"),
      RAGEAUTH_RESPONSE_SIGNING_KEY: crypto.randomBytes(32).toString("base64"),
      RAGEAUTH_TLS_SPKI_SHA256_B64:
        crypto.randomBytes(32).toString("base64"),
      RAGEAUTH_TLS_BACKUP_SPKI_SHA256_B64:
        crypto.randomBytes(32).toString("base64"),
      BACKEND_SESSION_SECRET: crypto.randomBytes(48).toString("base64url"),
      SESSION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("base64"),
      LOADER_GATEWAY_ADMIN_KEY: crypto.randomBytes(48).toString("base64url"),
      LOADER_GATEWAY_ADMIN_SIGNING_KEY:
        crypto.randomBytes(48).toString("base64url"),
      LOADER_GATEWAY_ADMIN_APPROVAL_PUBLIC_KEY_B64URL:
        approvalPublicKey,
      REQUIRE_DUAL_CONTROL_ADMIN_ACTIONS: "true",
      LOADER_MANIFEST_SIGNING_KEY:
        crypto.randomBytes(48).toString("base64url"),
      LOG_MONITOR_HASH_KEY: crypto.randomBytes(32).toString("base64"),
      REDIS_URL: `rediss://rageauth:${redisPassword}@127.0.0.1:1/0`,
      SECURITY_AUDIT_LOG_PATH: path.join(
        os.tmpdir(),
        "rageauth-config-hardening-audit.log"
      ),
      SECURITY_AUDIT_LOG_REQUIRED: "true",
      OPERATIONAL_AUDIT_ENABLED: "true",
      OPERATIONAL_AUDIT_REQUESTS: "true",
      REMOTE_AUDIT_REQUIRED: "true",
      REMOTE_AUDIT_URL: "https://audit.example.invalid/v1/append",
      REMOTE_AUDIT_SHARED_KEY_B64:
        crypto.randomBytes(32).toString("base64"),
      REMOTE_AUDIT_SPKI_SHA256_B64:
        crypto.randomBytes(32).toString("base64"),
      REMOTE_AUDIT_BACKUP_SPKI_SHA256_B64:
        crypto.randomBytes(32).toString("base64"),
      TRUSTED_CLIENT_MODE: "off",
      INTERNAL_SERVICE_REQUIRE_MTLS: "true",
      INTERNAL_SERVICE_CLIENT_CERT_B64:
        crypto.randomBytes(96).toString("base64"),
      INTERNAL_SERVICE_CLIENT_KEY_B64:
        crypto.randomBytes(96).toString("base64"),
      INTERNAL_SERVICE_CA_B64:
        crypto.randomBytes(96).toString("base64"),
      V2_ENABLED: "true",
      LEGACY_PROTOCOL_ENABLED: "false",
      V2_APPLICATION_ID: APP_ID,
      V2_SIGNING_KEY_ID: "test-ed25519",
      V2_SIGNING_PROVIDER: "remote",
      V2_SIGNING_PRIVATE_KEY_B64: "",
      V2_SIGNING_PUBLIC_KEY_B64URL: signingPublicKey,
      V2_SIGNING_SERVICE_URL:
        "https://signer.example.invalid/v1/sign",
      V2_SIGNING_SERVICE_SHARED_KEY_B64:
        crypto.randomBytes(32).toString("base64"),
      V2_SIGNING_SERVICE_SPKI_SHA256_B64:
        crypto.randomBytes(32).toString("base64"),
      V2_SIGNING_SERVICE_BACKUP_SPKI_SHA256_B64:
        crypto.randomBytes(32).toString("base64"),
      V2_DEVICE_ATTESTATION_MODE: "required",
      V2_ATTESTATION_VERIFIER_URL:
        "https://attestation.example.invalid/v1/verify",
      V2_ATTESTATION_SHARED_KEY_B64:
        crypto.randomBytes(32).toString("base64"),
      V2_ATTESTATION_SPKI_SHA256_B64:
        crypto.randomBytes(32).toString("base64"),
      V2_ATTESTATION_BACKUP_SPKI_SHA256_B64:
        crypto.randomBytes(32).toString("base64"),
      V2_ATTESTATION_VERDICT_VERSION: "2",
      V2_REJECT_SOFTWARE_DEVICE_KEYS: "true",
      V2_ARTIFACT_ID: "test-artifact",
      V2_ARTIFACT_SHA256: "1".repeat(64),
      V2_ARTIFACT_PATH: fileURLToPath(import.meta.url),
      ...overrides
  };
  if (options.materializeSecrets !== false) {
    for (const name of fileBackedSecretNames) {
      const value = childEnvironment[name];
      delete childEnvironment[name];
      delete childEnvironment[`${name}_FILE`];
      if (typeof value !== "string" || value.length === 0) {
        continue;
      }
      const filePath = path.join(secretRoot, `${name}.secret`);
      fs.writeFileSync(filePath, value, {
        encoding: "utf8",
        mode: 0o600
      });
      childEnvironment[`${name}_FILE`] = filePath;
    }
  } else if (!Object.hasOwn(overrides, "REQUIRE_FILE_BACKED_SECRETS")) {
    childEnvironment.REQUIRE_FILE_BACKED_SECRETS = "false";
  }
  return spawnSync(process.execPath, ["dist/index.js"], {
    cwd: process.cwd(),
    env: childEnvironment,
    encoding: "utf8",
    timeout: 5_000,
    windowsHide: true
  });
}
