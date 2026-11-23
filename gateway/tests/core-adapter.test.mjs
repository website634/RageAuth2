import assert from "node:assert/strict";
import crypto, { X509Certificate } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

const fixture = (name) => fs.readFileSync(
  fileURLToPath(new URL(`./fixtures/core-adapter-pki/${name}`, import.meta.url))
);
const ca = fixture("ca.pem");
const serverCertificate = fixture("server.pem");
const serverPrivateKey = fixture("server-key.pem");
const approvedClientCertificate = fixture("client.pem");
const approvedClientPrivateKey = fixture("client-key.pem");
const unapprovedClientCertificate = fixture("unapproved-client.pem");
const unapprovedClientPrivateKey = fixture("unapproved-client-key.pem");
const inboundApiKey = Buffer.from("adapter-inbound-api-key-2026", "utf8");
const inboundApiSecret = Buffer.from(
  "adapter-inbound-api-secret-2026-distinct",
  "utf8"
);
const inboundSigningKey = crypto.randomBytes(32);
const responseSigningKey = crypto.randomBytes(32);
const upstreamApiKey = Buffer.from("legacy-upstream-api-key-2026", "utf8");
const upstreamApiSecret = Buffer.from(
  "legacy-upstream-api-secret-2026-distinct",
  "utf8"
);
const upstreamSigningKey = crypto.randomBytes(32);
const sessionIndexKey = crypto.randomBytes(32);
const sessionEncryptionKey = crypto.randomBytes(32);
const sessionRecordSigningKey = crypto.randomBytes(32);
const contextFileId = "a0000000-0000-4000-8000-000000000099";
const contextApplicationId = "a0000000-0000-4000-8000-000000000001";
const contextFileBytes = Buffer.from(
  "RageAuth V2 application-scoped file fixture\n",
  "utf8"
);
const contextFileSha256 = crypto
  .createHash("sha256")
  .update(contextFileBytes)
  .digest("hex");
const approvedFingerprint = new X509Certificate(approvedClientCertificate)
  .fingerprint256.replaceAll(":", "").toLowerCase();
const serverX509 = new X509Certificate(serverCertificate);
const serverSpki = serverX509.publicKey.export({ format: "der", type: "spki" });
const serverPin = crypto.createHash("sha256").update(serverSpki).digest();
serverSpki.fill(0);

let CoreAdapter;
let MemoryCoreNonceStore;
let createCoreRequestSignature;
let verifyCoreRequestSignature;
let verifyCoreResponseSignature;
let sha256Hex;
let upstreamServer;
let adapter;
let upstreamPort;
let mode = "valid";
let upstreamAuthenticatedRequests = 0;
let upstreamOfflineCalls = 0;
let upstreamRotationCalls = 0;
let upstreamSessionSequence = 0;
let lastLoginCoreToken = null;
let lastUpstreamClientIp = null;
const activeUpstreamSessions = new Set();
const upstreamUserVariables = new Map();
const logRecords = [];

before(async () => {
  ({ CoreAdapter } = await import("../dist/coreAdapter/coreAdapter.js"));
  ({ MemoryCoreNonceStore } = await import("../dist/coreAdapter/nonceStore.js"));
  ({
    createCoreRequestSignature,
    verifyCoreRequestSignature,
    verifyCoreResponseSignature,
    sha256Hex
  } = await import("../dist/utils/coreSigning.js"));

  upstreamServer = https.createServer(
    { cert: serverCertificate, key: serverPrivateKey, minVersion: "TLSv1.2" },
    handleUpstream
  );
  await listen(upstreamServer, 0, "127.0.0.1");
  upstreamPort = upstreamServer.address().port;
  adapter = createAdapter({
    upstreamTlsPins: [Buffer.from(serverPin), Buffer.alloc(32, 7)]
  });
  await adapter.start();
});

after(async () => {
  await adapter?.close();
  await close(upstreamServer);
  for (const value of [
    ca,
    serverCertificate,
    serverPrivateKey,
    approvedClientCertificate,
    approvedClientPrivateKey,
    unapprovedClientCertificate,
    unapprovedClientPrivateKey,
    inboundApiKey,
    inboundApiSecret,
    inboundSigningKey,
    responseSigningKey,
    upstreamApiKey,
    upstreamApiSecret,
    upstreamSigningKey,
    sessionIndexKey,
    sessionEncryptionKey,
    sessionRecordSigningKey,
    serverPin
  ]) {
    value.fill(0);
  }
});

test("adapter accepts only mTLS plus a fresh signed request and signs the exact response", async () => {
  mode = "valid";
  const beforeCount = upstreamAuthenticatedRequests;
  const result = await signedRequest({
    clientIp: "203.0.113.24",
    body: {
      credentials: { code: "test-license-that-must-not-be-logged" },
      hardware_id: `hw2_${"1".repeat(64)}`,
      gpu_hardware_id: `gpu2_${"2".repeat(64)}`
    }
  });
  assert.equal(result.status, 200);
  const login = JSON.parse(result.body.toString("utf8"));
  assert.match(login.session_token, /^ca2_[A-Za-z0-9_-]{43}$/);
  assert.notEqual(login.session_token, "adapter-issued-core-session");
  assert.equal(
    verifyCoreResponseSignature({
      status: result.status,
      bodyHash: sha256Hex(result.body),
      requestSignature: result.requestSignature,
      responseTimestamp: result.headers["x-timestamp"],
      signature: result.headers["x-signature"],
      key: responseSigningKey
    }),
    true
  );
  assert.equal(upstreamAuthenticatedRequests, beforeCount + 1);
  assert.equal(lastUpstreamClientIp, "203.0.113.24");
  assert.doesNotMatch(
    JSON.stringify(logRecords),
    /test-license-that-must-not-be-logged|adapter-inbound-api-secret|adapter-issued-core-session/
  );
});

test("adapter permits only a session-bound canonical V2 identity migration", async () => {
  mode = "valid";
  const loginResult = await signedRequest({
    body: validLogin("canonical-migration")
  });
  const login = JSON.parse(loginResult.body.toString("utf8"));
  const beforeCount = upstreamAuthenticatedRequests;
  const migration = await signedRequest({
    path: "/api/integration/auth/upgrade_v2_device_identity",
    body: {
      previous_hardware_id: `hw2_${"1".repeat(64)}`,
      hardware_id: `hw2_${"2".repeat(64)}`,
      gpu_hardware_id: `gpu2_${"3".repeat(64)}`
    },
    authorization: `Bearer ${login.session_token}`
  });

  assert.equal(migration.status, 200);
  assert.deepEqual(JSON.parse(migration.body.toString("utf8")), {
    success: true,
    migrated: true,
    device_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
  });
  assert.equal(upstreamAuthenticatedRequests, beforeCount + 1);

  const rejected = await signedRequest({
    path: "/api/integration/auth/upgrade_v2_device_identity",
    body: {
      previous_hardware_id: `hw2_${"1".repeat(64)}`,
      hardware_id: `hw2_${"2".repeat(64)}`,
      gpu_hardware_id: `gpu2_${"3".repeat(64)}`,
      untrusted: true
    },
    authorization: `Bearer ${login.session_token}`
  });
  assert.equal(rejected.status, 400);
  assert.equal(upstreamAuthenticatedRequests, beforeCount + 1);
});

test("adapter rejects an exact replay before it reaches the core", async () => {
  mode = "valid";
  const nonce = crypto.randomBytes(16).toString("base64url");
  const timestamp = String(Math.floor(Date.now() / 1_000));
  const input = {
    body: {
      credentials: { code: "replay-test-license" },
      hardware_id: `hw2_${"3".repeat(64)}`,
      gpu_hardware_id: `gpu2_${"4".repeat(64)}`
    },
    nonce,
    timestamp
  };
  const beforeCount = upstreamAuthenticatedRequests;
  assert.equal((await signedRequest(input)).status, 200);
  const replay = await signedRequest(input);
  assert.equal(replay.status, 409);
  assert.equal(replay.headers["x-signature"], undefined);
  assert.equal(upstreamAuthenticatedRequests, beforeCount + 1);
});

test("adapter rejects stale and forged request signatures", async () => {
  const stale = await signedRequest({
    body: validLogin("stale"),
    timestamp: String(Math.floor(Date.now() / 1_000) - 300)
  });
  assert.equal(stale.status, 401);
  assert.equal(stale.headers["x-signature"], undefined);

  const forged = await signedRequest({
    body: validLogin("forged"),
    tamperSignature: true
  });
  assert.equal(forged.status, 401);
  assert.equal(forged.headers["x-signature"], undefined);
});

test("TLS rejects clients without a certificate and the allowlist rejects an unapproved certificate", async () => {
  await assert.rejects(
    () => rawRequest({ cert: undefined, key: undefined }),
    /certificate|alert|socket|ECONNRESET|EPROTO/i
  );
  await assert.rejects(
    () => rawRequest({
      cert: unapprovedClientCertificate,
      key: unapprovedClientPrivateKey
    }),
    /socket|ECONNRESET|closed|hang up/i
  );
});

test("authenticated malformed payloads are contained and never forwarded", async () => {
  const beforeCount = upstreamAuthenticatedRequests;
  const result = await signedRequest({
    body: {
      credentials: { code: "malformed" },
      hardware_id: "unstable-device-id",
      gpu_hardware_id: `gpu2_${"5".repeat(64)}`
    }
  });
  assert.equal(result.status, 400);
  assert.equal(upstreamAuthenticatedRequests, beforeCount);
  assert.equal(
    verifyCoreResponseSignature({
      status: result.status,
      bodyHash: sha256Hex(result.body),
      requestSignature: result.requestSignature,
      responseTimestamp: result.headers["x-timestamp"],
      signature: result.headers["x-signature"],
      key: responseSigningKey
    }),
    true
  );
});

test("adapter rejects a signed but malformed client IP before forwarding", async () => {
  const beforeCount = upstreamAuthenticatedRequests;
  const result = await signedRequest({
    body: validLogin("invalid-client-ip"),
    clientIp: "not-an-ip"
  });
  assert.equal(result.status, 400);
  assert.equal(upstreamAuthenticatedRequests, beforeCount);
});

for (const attackMode of [
  "compressed",
  "oversized",
  "invalid_utf8",
  "redirect",
  "unexpected_status"
]) {
  test(`adapter fails closed on ${attackMode} upstream responses`, async () => {
    mode = attackMode;
    const result = await signedRequest({ body: validLogin(attackMode) });
    assert.equal(result.status, 502);
    assert.equal(
      verifyCoreResponseSignature({
        status: result.status,
        bodyHash: sha256Hex(result.body),
        requestSignature: result.requestSignature,
        responseTimestamp: result.headers["x-timestamp"],
        signature: result.headers["x-signature"],
        key: responseSigningKey
      }),
      true
    );
  });
}

test("adapter fails closed when the upstream TLS pin is wrong", async () => {
  const isolated = createAdapter({
    upstreamTlsPins: [Buffer.alloc(32, 8), Buffer.alloc(32, 9)]
  });
  await isolated.start();
  try {
    mode = "valid";
    const result = await signedRequest({
      adapterInstance: isolated,
      body: validLogin("wrong-pin")
    });
    assert.equal(result.status, 502);
  } finally {
    await isolated.close();
  }
});

test("readiness is mTLS protected and checks both nonce storage and the pinned core", async () => {
  mode = "valid";
  const ready = await rawRequest({
    path: "/health/ready",
    method: "GET",
    cert: approvedClientCertificate,
    key: approvedClientPrivateKey
  });
  assert.equal(ready.status, 200);

  const liveAddress = adapter.healthAddress();
  const live = await fetch(`http://127.0.0.1:${liveAddress.port}/health/live`);
  assert.equal(live.status, 200);
  assert.deepEqual(await live.json(), { status: "live" });
});

test("the real gateway service authenticates through the adapter without any V1 change", async () => {
  mode = "valid";
  const address = adapter.apiAddress();
  Object.assign(process.env, {
    NODE_ENV: "test",
    RAGEAUTH_BASE_URL:
      `https://localhost:${address.port}/api/integration/`,
    RAGEAUTH_HEALTH_URL:
      `https://localhost:${address.port}/health/ready`,
    RAGEAUTH_API_KEY: inboundApiKey.toString("utf8"),
    RAGEAUTH_API_SECRET: inboundApiSecret.toString("utf8"),
    RAGEAUTH_REQUEST_SIGNING_KEY: inboundSigningKey.toString("base64"),
    RAGEAUTH_RESPONSE_SIGNING_KEY: responseSigningKey.toString("base64"),
    RAGEAUTH_TLS_SPKI_SHA256_B64: serverPin.toString("base64"),
    RAGEAUTH_TLS_BACKUP_SPKI_SHA256_B64:
      Buffer.alloc(32, 7).toString("base64"),
    INTERNAL_SERVICE_REQUIRE_MTLS: "true",
    INTERNAL_SERVICE_CLIENT_CERT_B64:
      approvedClientCertificate.toString("base64"),
    INTERNAL_SERVICE_CLIENT_KEY_B64:
      approvedClientPrivateKey.toString("base64"),
    INTERNAL_SERVICE_CA_B64: ca.toString("base64"),
    BACKEND_SESSION_SECRET: "g".repeat(64),
    SESSION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("base64")
  });
  const { RageAuthService } = await import(
    "../dist/services/rageauth.service.js"
  );
  const { requestContext } = await import(
    "../dist/middleware/requestContext.js"
  );
  const service = new RageAuthService();
  try {
    assert.equal(await service.healthCheck(), true);
    const login = await withRequestContext(
      requestContext,
      "::FFFF:C633:644D",
      () => service.loginWithLicense({
          license: "gateway-through-adapter-license",
          hardwareId: `hw2_${"c".repeat(64)}`,
          gpuHardwareId: `gpu2_${"d".repeat(64)}`
        })
    );
    assert.match(login.sessionToken, /^ca2_[A-Za-z0-9_-]{43}$/);
    assert.equal(login.userId, "adapter-integration-user");
    assert.deepEqual(login.membership, {
      isActive: true,
      isLifetime: true,
      activeUntil: null,
      remainingSeconds: null
    });
    assert.equal(lastUpstreamClientIp, "198.51.100.77");
    const originalCoreToken = lastLoginCoreToken;
    const binding = { applicationId: contextApplicationId, userId: login.userId };
    const rotatedToken = await service.rotateSession(login.sessionToken, binding);
    assert.match(rotatedToken, /^ca2_[A-Za-z0-9_-]{43}$/);
    assert.notEqual(rotatedToken, login.sessionToken);
    activeUpstreamSessions.delete(originalCoreToken);
    assert.match((await service.heartbeat(rotatedToken)).serverTime, /Z$/);
    assert.equal((await service.getMembershipInfo(rotatedToken, binding)).isActive, true);
    assert.equal((await service.getClientContext(rotatedToken, binding)).user.id, login.userId);
    assert.match((await service.heartbeat(rotatedToken, login.userId)).serverTime, /Z$/);
  } finally {
    await service.close();
  }
});

test("adapter session rotation is loss-safe, concurrent, and renews the core session", async () => {
  mode = "valid";
  const loginResponse = await signedRequest({ body: validLogin("rotation") });
  const originalToken = JSON.parse(loginResponse.body.toString("utf8")).session_token;
  const originalCoreToken = lastLoginCoreToken;
  const beforeRotationCalls = upstreamRotationCalls;
  const rotations = await Promise.all(
    Array.from({ length: 40 }, () => signedRequest({
      path: "/api/integration/auth/session/rotate",
      body: {},
      authorization: `Bearer ${originalToken}`
    }))
  );
  assert.ok(rotations.every((result) => result.status === 200));
  const replacementTokens = new Set(
    rotations.map((result) =>
      JSON.parse(result.body.toString("utf8")).session_token
    )
  );
  assert.equal(replacementTokens.size, 1);
  const replacementToken = [...replacementTokens][0];
  assert.match(replacementToken, /^ca2_[A-Za-z0-9_-]{43}$/);
  assert.notEqual(replacementToken, originalToken);
  assert.ok(upstreamRotationCalls > beforeRotationCalls);
  assert.ok(upstreamRotationCalls <= beforeRotationCalls + 40);

  activeUpstreamSessions.delete(originalCoreToken);

  const recovered = await signedRequest({
    path: "/api/integration/auth/session/rotate",
    body: {},
    authorization: `Bearer ${originalToken}`
  });
  assert.equal(
    JSON.parse(recovered.body.toString("utf8")).session_token,
    replacementToken
  );

  const context = await signedRequest({
    path: "/api/integration/app_context",
    method: "GET",
    authorization: `Bearer ${replacementToken}`
  });
  assert.equal(context.status, 200);

  const oldOffline = await signedRequest({
    path: "/api/integration/auth/presence/offline",
    body: {},
    authorization: `Bearer ${originalToken}`
  });
  assert.equal(oldOffline.status, 200);
  const offlineBeforeFinalClose = upstreamOfflineCalls;
  const finalOffline = await signedRequest({
    path: "/api/integration/auth/presence/offline",
    body: {},
    authorization: `Bearer ${replacementToken}`
  });
  assert.equal(finalOffline.status, 200);
  assert.equal(upstreamOfflineCalls, offlineBeforeFinalClose + 1);

  const closed = await signedRequest({
    path: "/api/integration/app_context",
    method: "GET",
    authorization: `Bearer ${replacementToken}`
  });
  assert.equal(closed.status, 401);
});

test("user-variable routes are canonical, bounded, session-bound, and response-bound", async () => {
  mode = "valid";
  upstreamUserVariables.clear();
  const login = await signedRequest({ body: validLogin("user-variables") });
  const sessionToken = JSON.parse(login.body.toString("utf8")).session_token;
  const authorization = `Bearer ${sessionToken}`;

  const emptyList = await signedRequest({
    path: "/api/integration/user_variables",
    method: "GET",
    authorization
  });
  assert.equal(emptyList.status, 200);
  assert.deepEqual(JSON.parse(emptyList.body.toString("utf8")), []);

  const privateName = "private preference";
  const encodedName = encodeURIComponent(privateName);
  const updated = await signedRequest({
    path: `/api/integration/user_variables/${encodedName}`,
    method: "PUT",
    body: { value: "dark" },
    authorization
  });
  assert.equal(updated.status, 200);
  assert.deepEqual(JSON.parse(updated.body.toString("utf8")), {
    name: privateName,
    value: "dark"
  });

  const populatedList = await signedRequest({
    path: "/api/integration/user_variables",
    method: "GET",
    authorization
  });
  assert.equal(populatedList.status, 200);
  assert.deepEqual(JSON.parse(populatedList.body.toString("utf8")), [
    { name: privateName, value: "dark" }
  ]);
  assert.doesNotMatch(JSON.stringify(logRecords), /private preference|private%20preference/);

  const beforeRejected = upstreamAuthenticatedRequests;
  for (const path of [
    "/api/integration/user_variables/..",
    "/api/integration/user_variables/a%2fb",
    "/api/integration/user_variables/a%5Cb",
    "/api/integration/user_variables/bad%00name",
    "/api/integration/user_variables/bad%ZZname"
  ]) {
    const rejected = await signedRequest({
      path,
      method: "PUT",
      body: { value: "blocked" },
      authorization
    });
    assert.equal(rejected.status, 404, path);
  }
  assert.equal(upstreamAuthenticatedRequests, beforeRejected);

  const extraField = await signedRequest({
    path: `/api/integration/user_variables/${encodedName}`,
    method: "PUT",
    body: { value: "dark", unexpected: true },
    authorization
  });
  assert.equal(extraField.status, 400);

  const unsafeValue = await signedRequest({
    path: `/api/integration/user_variables/${encodedName}`,
    method: "PUT",
    body: { value: "hidden\u202Evalue" },
    authorization
  });
  assert.equal(unsafeValue.status, 400);

  const missingBearer = await signedRequest({
    path: "/api/integration/user_variables",
    method: "GET"
  });
  assert.equal(missingBearer.status, 401);

  mode = "user_variable_name_mismatch";
  const substituted = await signedRequest({
    path: `/api/integration/user_variables/${encodedName}`,
    method: "PUT",
    body: { value: "dark" },
    authorization
  });
  assert.equal(substituted.status, 502);

  mode = "user_variable_duplicate_list";
  const duplicateList = await signedRequest({
    path: "/api/integration/user_variables",
    method: "GET",
    authorization
  });
  assert.equal(duplicateList.status, 502);
  mode = "valid";
});

test("context-file routes are canonical, session-bound, bounded, and integrity checked", async () => {
  mode = "valid";
  const login = await signedRequest({ body: validLogin("context-file") });
  assert.equal(login.status, 200);
  const sessionToken = JSON.parse(login.body.toString("utf8")).session_token;
  const authorization = `Bearer ${sessionToken}`;
  const path = `/api/integration/v2/files/${contextFileId}/content`;

  const downloaded = await signedRequest({
    path,
    method: "GET",
    authorization
  });
  assert.equal(downloaded.status, 200);
  const parsed = JSON.parse(downloaded.body.toString("utf8"));
  assert.equal(parsed.file_id, contextFileId);
  assert.equal(parsed.sha256, contextFileSha256);
  assert.deepEqual(Buffer.from(parsed.data, "base64url"), contextFileBytes);
  assert.doesNotMatch(JSON.stringify(logRecords), new RegExp(contextFileId));

  const missingSession = await signedRequest({ path, method: "GET" });
  assert.equal(missingSession.status, 401);

  const beforeRejected = upstreamAuthenticatedRequests;
  for (const rejectedPath of [
    `/api/integration/v2/files/${contextFileId.toUpperCase()}/content`,
    "/api/integration/v2/files/../content",
    `/api/integration/v2/files/${contextFileId}/content/extra`,
    `/api/integration/v2/files/${contextFileId}%2fextra/content`
  ]) {
    const rejected = await signedRequest({
      path: rejectedPath,
      method: "GET",
      authorization
    });
    assert.equal(rejected.status, 404, rejectedPath);
  }
  assert.equal(upstreamAuthenticatedRequests, beforeRejected);

  for (const rejectedMode of [
    "context_file_id_mismatch",
    "context_file_hash_mismatch",
    "context_file_extra_field"
  ]) {
    mode = rejectedMode;
    const rejected = await signedRequest({
      path,
      method: "GET",
      authorization
    });
    assert.equal(rejected.status, 502, rejectedMode);
  }

  mode = "context_file_not_found";
  const missing = await signedRequest({ path, method: "GET", authorization });
  assert.equal(missing.status, 404);
  mode = "valid";
});

function createAdapter(overrides = {}) {
  const config = {
    production: false,
    bindHost: "127.0.0.1",
    port: 0,
    healthPort: 0,
    maxInFlight: 128,
    maxRequestBytes: 4_096,
    maxResponseBytes: 1_024,
    maxFileBytes: 8_192,
    maxFileResponseBytes: 16 * 1024,
    requestTimeoutMs: 3_000,
    signatureWindowSeconds: 30,
    inboundApiKey: Buffer.from(inboundApiKey),
    inboundApiSecret: Buffer.from(inboundApiSecret),
    inboundRequestSigningKey: Buffer.from(inboundSigningKey),
    responseSigningKey: Buffer.from(responseSigningKey),
    serverCertificate: Buffer.from(serverCertificate),
    serverPrivateKey: Buffer.from(serverPrivateKey),
    clientCertificateAuthority: Buffer.from(ca),
    allowedClientFingerprints: new Set([approvedFingerprint]),
    redisUrl: "redis://127.0.0.1:6379/15",
    redisCertificateAuthority: Buffer.from(ca),
    redisPrefix: `rageauth:test:${crypto.randomBytes(8).toString("hex")}`,
    sessionIndexKey: Buffer.from(sessionIndexKey),
    sessionEncryptionKey: Buffer.from(sessionEncryptionKey),
    sessionRecordSigningKey: Buffer.from(sessionRecordSigningKey),
    sessionTtlSeconds: 3_600,
    rotationRecoveryTtlSeconds: 300,
    upstreamBaseUrl: new URL(
      `https://localhost:${upstreamPort}/api/integration/`
    ),
    upstreamHealthUrl: new URL(`https://localhost:${upstreamPort}/health`),
    upstreamApiKey: Buffer.from(upstreamApiKey),
    upstreamApiSecret: Buffer.from(upstreamApiSecret),
    upstreamRequestSigningKey: Buffer.from(upstreamSigningKey),
    upstreamResponseSigningKey: null,
    upstreamHostHeader: "",
    upstreamCertificateAuthority: Buffer.from(ca),
    upstreamTlsPins: [Buffer.from(serverPin), Buffer.alloc(32, 7)],
    ...overrides
  };
  return new CoreAdapter(
    config,
    new MemoryCoreNonceStore(),
    (record) => logRecords.push(record)
  );
}

async function signedRequest({
  adapterInstance = adapter,
  path = "/api/integration/auth/login",
  method = "POST",
  body,
  authorization,
  clientIp,
  nonce = crypto.randomBytes(16).toString("base64url"),
  timestamp = String(Math.floor(Date.now() / 1_000)),
  tamperSignature = false
}) {
  const address = adapterInstance.apiAddress();
  const bodyBytes = body === undefined
    ? Buffer.alloc(0)
    : Buffer.from(JSON.stringify(body), "utf8");
  const url = new URL(`https://localhost:${address.port}${path}`);
  const headers = {
    accept: "application/json",
    "accept-encoding": "identity",
    host: url.host,
    "x-api-key": inboundApiKey.toString("utf8"),
    "x-api-secret": inboundApiSecret.toString("utf8"),
    "x-request-id": crypto.randomBytes(12).toString("base64url")
  };
  if (body !== undefined) {
    headers["content-type"] = "application/json";
    headers["content-length"] = String(bodyBytes.length);
  }
  if (authorization) {
    headers.authorization = authorization;
  }
  if (clientIp) {
    headers["x-rageauth-client-ip"] = clientIp;
  }
  const requestSignature = createCoreRequestSignature({
    method,
    url,
    headers,
    body: bodyBytes,
    key: inboundSigningKey,
    timestamp,
    nonce
  });
  headers["x-signature"] = tamperSignature
    ? `${requestSignature.signature.slice(0, -1)}${
        requestSignature.signature.endsWith("A") ? "B" : "A"
      }`
    : requestSignature.signature;
  headers["x-timestamp"] = requestSignature.timestamp;
  headers["x-nonce"] = requestSignature.nonce;
  try {
    const response = await rawRequest({
      adapterInstance,
      path,
      method,
      headers,
      body: bodyBytes,
      cert: approvedClientCertificate,
      key: approvedClientPrivateKey
    });
    return { ...response, requestSignature };
  } finally {
    bodyBytes.fill(0);
  }
}

function rawRequest({
  adapterInstance = adapter,
  path = "/api/integration/auth/login",
  method = "GET",
  headers = {},
  body,
  cert,
  key
}) {
  const address = adapterInstance.apiAddress();
  return new Promise((resolve, reject) => {
    const request = https.request(
      {
        hostname: "localhost",
        port: address.port,
        path,
        method,
        headers,
        ca,
        cert,
        key,
        servername: "localhost",
        rejectUnauthorized: true,
        agent: false
      },
      (response) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
        response.on("end", () => {
          resolve({
            status: response.statusCode,
            headers: response.headers,
            body: Buffer.concat(chunks)
          });
        });
      }
    );
    request.once("error", reject);
    if (body) {
      request.end(body);
    } else {
      request.end();
    }
  });
}

async function handleUpstream(request, response) {
  const body = await readRequest(request);
  if (request.url === "/health") {
    sendJson(response, 200, { status: "ok" });
    return;
  }
  if (!request.url?.startsWith("/api/integration/")) {
    sendJson(response, 404, { code: "not_found" });
    return;
  }
  const url = new URL(`https://${request.headers.host}${request.url}`);
  const authenticated =
    request.headers["x-api-key"] === upstreamApiKey.toString("utf8") &&
    request.headers["x-api-secret"] === upstreamApiSecret.toString("utf8") &&
    verifyCoreRequestSignature({
      method: request.method,
      url,
      headers: request.headers,
      body,
      key: upstreamSigningKey,
      signature: request.headers["x-signature"] ?? "",
      timestamp: request.headers["x-timestamp"] ?? "",
      nonce: request.headers["x-nonce"] ?? ""
    });
  if (!authenticated) {
    sendJson(response, 401, { code: "auth_failed" });
    return;
  }
  upstreamAuthenticatedRequests += 1;
  lastUpstreamClientIp = request.headers["x-rageauth-client-ip"] ?? null;
  if (
    request.url === "/api/integration/auth/upgrade_v2_device_identity"
  ) {
    if (!hasActiveUpstreamSession(request)) {
      sendJson(response, 401, { code: "session_invalid" });
      return;
    }
    const parsed = JSON.parse(body.toString("utf8"));
    if (
      parsed.previous_hardware_id !== `hw2_${"1".repeat(64)}` ||
      parsed.hardware_id !== `hw2_${"2".repeat(64)}` ||
      parsed.gpu_hardware_id !== `gpu2_${"3".repeat(64)}`
    ) {
      sendJson(response, 409, { code: "device_identity_mismatch" });
      return;
    }
    sendJson(response, 200, {
      success: true,
      migrated: true,
      device_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    });
    return;
  }
  if (request.url === "/api/integration/app_context") {
    if (!hasActiveUpstreamSession(request)) {
      sendJson(response, 401, { code: "session_invalid" });
      return;
    }
    sendJson(response, 200, {
      application: { id: contextApplicationId, name: "Fixture", variables: [], files: [] },
      user: {
        id: "adapter-integration-user",
        username: "fixture-user",
        membership: {
          is_active: true,
          is_lifetime: true,
          active_until: null
        }
      },
      server_time: new Date().toISOString()
    });
    return;
  }
  if (request.url === "/api/integration/user_variables") {
    if (!hasActiveUpstreamSession(request)) {
      sendJson(response, 401, { code: "session_invalid" });
      return;
    }
    const variables = [...upstreamUserVariables.entries()]
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([name, value]) => ({ name, value }));
    if (mode === "user_variable_duplicate_list") {
      variables.push({ name: privateNameForMock(), value: "duplicate" });
    }
    sendJson(response, 200, variables);
    return;
  }
  if (
    request.method === "GET" &&
    request.url === `/api/integration/v2/files/${contextFileId}/content`
  ) {
    if (!hasActiveUpstreamSession(request)) {
      sendJson(response, 401, { code: "session_invalid" });
      return;
    }
    if (mode === "context_file_not_found") {
      sendJson(response, 404, { detail: "File not found" });
      return;
    }
    const payload = {
      success: true,
      file_id:
        mode === "context_file_id_mismatch"
          ? "00000000-0000-4000-8000-000000000098"
          : contextFileId,
      name: "fixture.bin",
      mime_type: "application/octet-stream",
      size_bytes: contextFileBytes.length,
      sha256:
        mode === "context_file_hash_mismatch"
          ? "0".repeat(64)
          : contextFileSha256,
      data: contextFileBytes.toString("base64url")
    };
    if (mode === "context_file_extra_field") {
      payload.untrusted = true;
    }
    sendJson(response, 200, payload);
    return;
  }
  if (
    request.method === "PUT" &&
    request.url?.startsWith("/api/integration/user_variables/")
  ) {
    if (!hasActiveUpstreamSession(request)) {
      sendJson(response, 401, { code: "session_invalid" });
      return;
    }
    const name = decodeURIComponent(
      request.url.slice("/api/integration/user_variables/".length)
    );
    const parsed = JSON.parse(body.toString("utf8"));
    upstreamUserVariables.set(name, parsed.value);
    sendJson(response, 200, {
      name: mode === "user_variable_name_mismatch" ? `${name}-other` : name,
      value: parsed.value
    });
    return;
  }
  if (request.url === "/api/integration/auth/presence/offline") {
    const coreToken = upstreamBearerToken(request);
    if (!coreToken || !activeUpstreamSessions.has(coreToken)) {
      sendJson(response, 401, { code: "session_invalid" });
      return;
    }
    upstreamOfflineCalls += 1;
    activeUpstreamSessions.delete(coreToken);
    sendJson(response, 200, {
      success: true,
      disconnected_at: new Date().toISOString()
    });
    return;
  }
  if (
    request.method === "GET" &&
    request.url === "/api/integration/auth/session"
  ) {
    if (!hasActiveUpstreamSession(request)) {
      sendJson(response, 401, { code: "session_invalid" });
      return;
    }
    sendJson(response, 200, {
      valid: true,
      user: { id: "adapter-integration-user" },
      server_time: new Date().toISOString()
    });
    return;
  }
  if (request.url === "/api/integration/auth/session/rotate") {
    const coreToken = upstreamBearerToken(request);
    if (!coreToken || !activeUpstreamSessions.has(coreToken)) {
      sendJson(response, 401, { code: "session_invalid" });
      return;
    }
    upstreamRotationCalls += 1;
    const replacementCoreToken =
      `adapter-issued-core-session-${++upstreamSessionSequence}`;
    activeUpstreamSessions.add(replacementCoreToken);
    sendJson(response, 200, { session_token: replacementCoreToken });
    return;
  }
  if (request.url !== "/api/integration/auth/login") {
    sendJson(response, 404, { code: "not_found" });
    return;
  }
  if (mode === "compressed") {
    response.writeHead(200, {
      "content-type": "application/json",
      "content-encoding": "gzip"
    });
    response.end(Buffer.from("not-actually-compressed", "utf8"));
    return;
  }
  if (mode === "oversized") {
    sendJson(response, 200, { session_token: "x".repeat(2_048) });
    return;
  }
  if (mode === "invalid_utf8") {
    const invalid = Buffer.from([0x7b, 0x22, 0x78, 0x22, 0x3a, 0xc0, 0xaf, 0x7d]);
    response.writeHead(200, {
      "content-type": "application/json",
      "content-length": invalid.length
    });
    response.end(invalid);
    return;
  }
  if (mode === "redirect") {
    response.writeHead(302, { location: "https://example.invalid/capture" });
    response.end();
    return;
  }
  if (mode === "unexpected_status") {
    sendJson(response, 418, { code: "unexpected" });
    return;
  }
  const coreToken = `adapter-issued-core-session-${++upstreamSessionSequence}`;
  activeUpstreamSessions.add(coreToken);
  lastLoginCoreToken = coreToken;
  sendJson(response, 200, { session_token: coreToken });
}

function upstreamBearerToken(request) {
  const authorization = request.headers.authorization;
  return typeof authorization === "string" && authorization.startsWith("Bearer ")
    ? authorization.slice("Bearer ".length)
    : null;
}

function hasActiveUpstreamSession(request) {
  const token = upstreamBearerToken(request);
  return token !== null && activeUpstreamSessions.has(token);
}

function withRequestContext(middleware, ipAddress, operation) {
  return new Promise((resolve, reject) => {
    const request = {
      ip: ipAddress,
      socket: { remoteAddress: "10.67.0.4" }
    };
    const response = { setHeader() {} };
    middleware(request, response, () => {
      Promise.resolve()
        .then(operation)
        .then(resolve, reject);
    });
  });
}

function validLogin(suffix) {
  return {
    credentials: { code: `valid-${suffix}` },
    hardware_id: `hw2_${"a".repeat(64)}`,
    gpu_hardware_id: `gpu2_${"b".repeat(64)}`
  };
}

function privateNameForMock() {
  return "private preference";
}

async function readRequest(request) {
  const chunks = [];
  for await (const chunk of request) {
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

function sendJson(response, status, value) {
  const body = Buffer.from(JSON.stringify(value), "utf8");
  response.writeHead(status, {
    "content-type": "application/json",
    "content-length": body.length
  });
  response.end(body);
}

function listen(server, port, host) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, resolve);
  });
}

function close(server) {
  if (!server?.listening) {
    return Promise.resolve();
  }
  return new Promise((resolve) => server.close(resolve));
}
