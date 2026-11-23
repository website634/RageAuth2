import assert from "node:assert/strict";
import crypto, { X509Certificate } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, test } from "node:test";
import { fileURLToPath } from "node:url";

const fixture = (name) => fs.readFileSync(
  fileURLToPath(new URL(`./fixtures/core-adapter-pki/${name}`, import.meta.url))
);
const certificate = fixture("server.pem");
const privateKey = fixture("server-key.pem");
const ca = fixture("ca.pem");
const client = new X509Certificate(fixture("client.pem"));
const fingerprint = client.fingerprint256.replaceAll(":", "").toLowerCase();
const server = new X509Certificate(certificate);
const spki = server.publicKey.export({ format: "der", type: "spki" });
const primaryPin = crypto.createHash("sha256").update(spki).digest("base64");
spki.fill(0);
const temporaryDirectories = [];

const { loadCoreAdapterConfig } = await import(
  "../dist/coreAdapter/config.js"
);

afterEach(() => {
  for (const directory of temporaryDirectories.splice(0)) {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("production adapter config accepts only file-backed secret material", () => {
  const { env, secretRoot } = productionEnvironment();
  const config = loadCoreAdapterConfig(env);
  try {
    assert.equal(config.production, true);
    assert.equal(config.redisUrl.startsWith("rediss://adapter-acl:"), true);
    assert.equal(config.allowedClientFingerprints.has(fingerprint), true);
    assert.equal(config.upstreamTlsPins.length, 2);
    assert.equal(config.upstreamBaseUrl.pathname, "/api/integration/");
    assert.equal(config.maxFileBytes, 16 * 1024 * 1024);
    assert.equal(config.maxFileResponseBytes, 24 * 1024 * 1024);
  } finally {
    wipeConfig(config);
  }
  assert.equal(fs.existsSync(secretRoot), true);
});

test("adapter config accepts the isolated V2 path and rejects lookalike paths", () => {
  const { env } = productionEnvironment();
  env.CORE_ADAPTER_UPSTREAM_BASE_URL =
    "https://legacy-core.internal.example/v2-control-api/integration/";
  const config = loadCoreAdapterConfig(env);
  try {
    assert.equal(
      config.upstreamBaseUrl.pathname,
      "/v2-control-api/integration/"
    );
  } finally {
    wipeConfig(config);
  }

  for (const pathname of [
    "/tenant/api/integration/",
    "/v2-control-api/integration//"
  ]) {
    env.CORE_ADAPTER_UPSTREAM_BASE_URL =
      `https://legacy-core.internal.example${pathname}`;
    assert.throws(
      () => loadCoreAdapterConfig(env),
      /must use an approved integration path/
    );
  }
});

test("production adapter config rejects an inline secret", () => {
  const { env } = productionEnvironment();
  env.CORE_ADAPTER_INBOUND_API_KEY = "inline-secret-that-must-not-be-accepted";
  assert.throws(
    () => loadCoreAdapterConfig(env),
    /cannot both be configured|must be supplied through/
  );
});

test("production adapter config rejects non-TLS or default-user Redis", () => {
  const { env, secretRoot } = productionEnvironment();
  fs.writeFileSync(
    path.join(secretRoot, "CORE_ADAPTER_REDIS_URL"),
    "redis://default:weak@127.0.0.1:6379/0",
    { mode: 0o600 }
  );
  assert.throws(
    () => loadCoreAdapterConfig(env),
    /CORE_ADAPTER_REDIS_URL is invalid|Production core-adapter Redis requires TLS/
  );
});

test("adapter config rejects a fake TLS rotation pair and secret reuse", () => {
  const source = testEnvironment();
  source.CORE_ADAPTER_UPSTREAM_TLS_BACKUP_SPKI_SHA256_B64 = primaryPin;
  assert.throws(
    () => loadCoreAdapterConfig(source),
    /rotation pins must be distinct/
  );

  const reused = testEnvironment();
  reused.CORE_ADAPTER_RESPONSE_SIGNING_KEY_B64 =
    reused.CORE_ADAPTER_INBOUND_REQUEST_SIGNING_KEY_B64;
  assert.throws(
    () => loadCoreAdapterConfig(reused),
    /secrets must be distinct/
  );
});

test("adapter config requires enough bounded JSON space for encoded files", () => {
  const source = testEnvironment();
  source.CORE_ADAPTER_MAX_FILE_BYTES = String(8 * 1024 * 1024);
  source.CORE_ADAPTER_MAX_FILE_RESPONSE_BYTES = String(4 * 1024 * 1024);
  assert.throws(
    () => loadCoreAdapterConfig(source),
    /too small for CORE_ADAPTER_MAX_FILE_BYTES/
  );
});

function productionEnvironment() {
  const secretRoot = fs.mkdtempSync(
    path.join(os.tmpdir(), "rageauth-core-adapter-config-")
  );
  temporaryDirectories.push(secretRoot);
  const values = secretValues();
  const env = {
    NODE_ENV: "production",
    CORE_ADAPTER_REQUIRE_FILE_BACKED_SECRETS: "true",
    CORE_ADAPTER_BIND_HOST: "0.0.0.0",
    CORE_ADAPTER_PORT: "3100",
    CORE_ADAPTER_HEALTH_PORT: "3101",
    CORE_ADAPTER_ALLOWED_CLIENT_CERT_SHA256: fingerprint,
    CORE_ADAPTER_UPSTREAM_BASE_URL:
      "https://legacy-core.internal.example/api/integration/",
    CORE_ADAPTER_UPSTREAM_HEALTH_URL:
      "https://legacy-core.internal.example/api/health",
    CORE_ADAPTER_UPSTREAM_TLS_SPKI_SHA256_B64: primaryPin,
    CORE_ADAPTER_UPSTREAM_TLS_BACKUP_SPKI_SHA256_B64:
      crypto.randomBytes(32).toString("base64")
  };
  for (const [name, value] of Object.entries(values)) {
    const file = path.join(secretRoot, name);
    fs.writeFileSync(file, value, { mode: 0o600 });
    env[`${name}_FILE`] = file;
  }
  return { env, secretRoot };
}

function testEnvironment() {
  return {
    NODE_ENV: "test",
    CORE_ADAPTER_BIND_HOST: "127.0.0.1",
    CORE_ADAPTER_PORT: "3100",
    CORE_ADAPTER_HEALTH_PORT: "3101",
    CORE_ADAPTER_ALLOWED_CLIENT_CERT_SHA256: fingerprint,
    CORE_ADAPTER_UPSTREAM_BASE_URL:
      "https://localhost:8443/api/integration/",
    CORE_ADAPTER_UPSTREAM_HEALTH_URL: "https://localhost:8443/api/health",
    CORE_ADAPTER_UPSTREAM_TLS_SPKI_SHA256_B64: primaryPin,
    CORE_ADAPTER_UPSTREAM_TLS_BACKUP_SPKI_SHA256_B64:
      crypto.randomBytes(32).toString("base64"),
    ...secretValues({
      redisUrl: "redis://adapter:strong-password@127.0.0.1:6379/7"
    })
  };
}

function secretValues(overrides = {}) {
  return {
    CORE_ADAPTER_INBOUND_API_KEY: "inbound-api-key-unique-2026",
    CORE_ADAPTER_INBOUND_API_SECRET:
      "inbound-api-secret-unique-production-2026",
    CORE_ADAPTER_INBOUND_REQUEST_SIGNING_KEY_B64:
      crypto.randomBytes(32).toString("base64"),
    CORE_ADAPTER_RESPONSE_SIGNING_KEY_B64:
      crypto.randomBytes(32).toString("base64"),
    CORE_ADAPTER_SERVER_CERT_B64: certificate.toString("base64"),
    CORE_ADAPTER_SERVER_KEY_B64: privateKey.toString("base64"),
    CORE_ADAPTER_CLIENT_CA_B64: ca.toString("base64"),
    CORE_ADAPTER_REDIS_URL:
      overrides.redisUrl ??
      "rediss://adapter-acl:0123456789abcdefghijklmnopqrstuvwxyz@redis.internal.example:6380/7",
    CORE_ADAPTER_REDIS_CA_B64: ca.toString("base64"),
    CORE_ADAPTER_SESSION_INDEX_KEY_B64:
      crypto.randomBytes(32).toString("base64"),
    CORE_ADAPTER_SESSION_ENCRYPTION_KEY_B64:
      crypto.randomBytes(32).toString("base64"),
    CORE_ADAPTER_SESSION_RECORD_SIGNING_KEY_B64:
      crypto.randomBytes(32).toString("base64"),
    CORE_ADAPTER_UPSTREAM_API_KEY: "upstream-api-key-unique-2026",
    CORE_ADAPTER_UPSTREAM_API_SECRET:
      "upstream-api-secret-unique-production-2026",
    CORE_ADAPTER_UPSTREAM_REQUEST_SIGNING_KEY_B64:
      crypto.randomBytes(32).toString("base64")
  };
}

function wipeConfig(config) {
  for (const value of [
    config.inboundApiKey,
    config.inboundApiSecret,
    config.inboundRequestSigningKey,
    config.responseSigningKey,
    config.serverPrivateKey,
    config.upstreamApiKey,
    config.upstreamApiSecret,
    config.upstreamRequestSigningKey,
    config.upstreamResponseSigningKey,
    config.sessionIndexKey,
    config.sessionEncryptionKey,
    config.sessionRecordSigningKey,
    ...config.upstreamTlsPins
  ]) {
    value?.fill(0);
  }
}
