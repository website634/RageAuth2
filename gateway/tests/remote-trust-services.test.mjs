import assert from "node:assert/strict";
import crypto, { X509Certificate } from "node:crypto";
import https from "node:https";
import { setTimeout as delay } from "node:timers/promises";
import { test, after } from "node:test";
import { fileURLToPath } from "node:url";

// Public test-only certificate material. It is never used outside this test.
const TEST_CERTIFICATE = `-----BEGIN CERTIFICATE-----
MIIC0DCCAbigAwIBAgIIBwNqkUHQPFIwDQYJKoZIhvcNAQELBQAwFDESMBAGA1UE
AxMJbG9jYWxob3N0MB4XDTI2MDcyODE3NDQ1MloXDTMxMDcyOTE3NDQ1MlowFDES
MBAGA1UEAxMJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAnMoQ1LoEh17BtbKm/duoI3r2X9yb6ZlsWszpkyyRcrQrfql2cwM6yUi5qWjj
5hBN2gmzctr6mIp7arQllY66/XvkwDOG/Y8avGfR5RCpjUP2+uwhwB8HF/FEnlbr
grI09QTRzqzUSoP7Gyjf4MV7FjS6gWTrB5OK1Nq1GS5D0dYVe0yavVtqmuV/yGog
xZdI/YT9dYRgnzLJRClwm8+hesJLRr/rsq5RyLHcryUGkF6gLJZN9ueomZSdNcu4
iZSuVH5UuLf3dVl7x83jmnyVpg04CK+V837pyJ4zvUwf5wUmUHm6dvfT9cjPqF4e
Se4VTzfEWyqEDrOEBoEQwlmhyQIDAQABoyYwJDAUBgNVHREEDTALgglsb2NhbGhv
c3QwDAYDVR0TAQH/BAIwADANBgkqhkiG9w0BAQsFAAOCAQEACqoZ2oDYGJI8uuKk
gWZrDibs4wrcGNI0JhJtcQCWSYScs685UWUdz6rC+GSR2s+WQ96GdEOlqaw8dxVb
sMpAHWEutoqg96770/s9biRqfw572QifDZLs77vnXUSebIWbioXEUO6QIt1AJxcQ
krjsLycxCWkQMIfYAngY8rcdXnedgRHtJyEPirJ5rDSVch4HvPrIWVjGndLUvmLY
Daljlwam9sRiEXnP8ktiNSEascG+HZk31kpYq71hkrSOcm0PEJvO1jvai/pcbnL0
9AKyygn58npMN4UTS8mqPUG1qnJvKIDBry7BbI9/uY9DykbeSo67IeBCZpaCi087
bRUgTQ==
-----END CERTIFICATE-----`;
const TEST_PFX_B64 =
  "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";
const TEST_PFX_PASSWORD = "test-password";
const APP_ID = "00000000-0000-4000-8000-000000000099";
const KEY_ID = "remote-test-key";
const serviceSharedKey = crypto.randomBytes(32);
const signingKeys = crypto.generateKeyPairSync("ed25519");
const signingPublicKey = signingKeys.publicKey.export({ format: "jwk" }).x;
const certificate = new X509Certificate(TEST_CERTIFICATE);
const certificateSpki = certificate.publicKey.export({
  format: "der",
  type: "spki"
});
const certificatePin = crypto
  .createHash("sha256")
  .update(certificateSpki)
  .digest();
certificateSpki.fill(0);

const serverState = {
  tamperResponseSignature: false,
  invalidAttestationVerdict: false,
  mismatchedAttestationAssurance: false,
  invalidAttestationReason: false,
  staleAttestationVerdict: false,
  rejectAuditAcknowledgement: false,
  rejectHealthProbe: false,
  authenticatedRequests: 0,
  auditRecords: [],
  auditBatches: new Map()
};
const server = https.createServer(
  {
    pfx: Buffer.from(TEST_PFX_B64, "base64"),
    passphrase: TEST_PFX_PASSWORD
  },
  handleServiceRequest
);
await new Promise((resolve, reject) => {
  server.once("error", reject);
  server.listen(0, resolve);
});
const address = server.address();
if (!address || typeof address === "string") {
  throw new Error("Unable to start the trust-service test endpoint");
}
const endpoint = `https://localhost:${address.port}/internal/v1`;

Object.assign(process.env, {
  NODE_ENV: "test",
  RAGEAUTH_BASE_URL: "https://auth.example.invalid/api/integration",
  RAGEAUTH_API_KEY: "test-api-key",
  RAGEAUTH_API_SECRET: "test-api-secret",
  RAGEAUTH_APPLICATION_ID: APP_ID,
  BACKEND_SESSION_SECRET: "b".repeat(64),
  SESSION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("base64"),
  V2_ENABLED: "true",
  LEGACY_PROTOCOL_ENABLED: "false",
  V2_APPLICATION_ID: APP_ID,
  V2_SIGNING_KEY_ID: KEY_ID,
  V2_SIGNING_PROVIDER: "remote",
  V2_SIGNING_PRIVATE_KEY_B64: "",
  V2_SIGNING_PUBLIC_KEY_B64URL: signingPublicKey,
  V2_SIGNING_SERVICE_URL: endpoint,
  V2_SIGNING_SERVICE_SHARED_KEY_B64: serviceSharedKey.toString("base64"),
  V2_SIGNING_SERVICE_SPKI_SHA256_B64: certificatePin.toString("base64"),
  V2_DEVICE_ATTESTATION_MODE: "required",
  V2_ATTESTATION_VERIFIER_URL: endpoint,
  V2_ATTESTATION_SHARED_KEY_B64: serviceSharedKey.toString("base64"),
  V2_ATTESTATION_SPKI_SHA256_B64: certificatePin.toString("base64"),
  REMOTE_AUDIT_REQUIRED: "true",
  REMOTE_AUDIT_URL: endpoint,
  REMOTE_AUDIT_SHARED_KEY_B64: serviceSharedKey.toString("base64"),
  REMOTE_AUDIT_SPKI_SHA256_B64: certificatePin.toString("base64"),
  V2_ATTESTATION_VERDICT_VERSION: "2",
  V2_ATTESTATION_POLICY_ID: "rageauth-device-policy-v2",
  V2_ATTESTATION_MIN_POLICY_REVISION: "7",
  V2_ATTESTATION_MAX_VERDICT_AGE_SECONDS: "30",
  V2_REJECT_SOFTWARE_DEVICE_KEYS: "true",
  INTERNAL_SERVICE_CA_B64: Buffer.from(TEST_CERTIFICATE).toString("base64"),
  V2_ARTIFACT_ID: "remote-trust-test",
  V2_ARTIFACT_SHA256: "1".repeat(64),
  V2_ARTIFACT_PATH: fileURLToPath(import.meta.url)
});

const { V2ProtocolService } = await import(
  "../dist/services/v2Protocol.service.js"
);
const { DeviceAttestationService } = await import(
  "../dist/services/deviceAttestation.service.js"
);
const { SecureServiceClient } = await import(
  "../dist/services/secureServiceClient.js"
);
const { RemoteAuditCollectorService } = await import(
  "../dist/services/remoteAuditCollector.service.js"
);
const { V2SigningUnavailableError } = await import(
  "../dist/utils/dependencyErrors.js"
);
const { SessionService } = await import(
  "../dist/services/session.service.js"
);

const protocolService = new V2ProtocolService();
const attestationService = new DeviceAttestationService();
const remoteAuditService = new RemoteAuditCollectorService();

after(async () => {
  protocolService.close();
  attestationService.close();
  await remoteAuditService.close();
  serviceSharedKey.fill(0);
  certificatePin.fill(0);
  await new Promise((resolve) => server.close(resolve));
});

test("remote signing uses a pinned and bidirectionally authenticated service transcript", async () => {
  assert.equal(await protocolService.healthCheck(), true);
  const issuedAt = Math.floor(Date.now() / 1000);
  const token = await protocolService.signLoaderStatus({
    application_id: APP_ID,
    status: "online",
    title: "Online",
    message: "",
    revision: "test-revision",
    updated_at: new Date().toISOString(),
    issued_at: issuedAt,
    expires_at: issuedAt + 60
  });
  assert.match(token, new RegExp(`^rageauth-v2\\.${KEY_ID}\\.`));
  assert.ok(serverState.authenticatedRequests >= 2);
});

test("remote signing fails closed on a forged service response", async () => {
  serverState.tamperResponseSignature = true;
  try {
    assert.equal(await protocolService.healthCheck(), false);
    await assert.rejects(
      protocolService.signLoaderStatus({
        application_id: APP_ID,
        status: "online",
        title: "Online",
        message: "",
        revision: "forged-service-response",
        updated_at: new Date().toISOString(),
        issued_at: Math.floor(Date.now() / 1000),
        expires_at: Math.floor(Date.now() / 1000) + 60
      }),
      V2SigningUnavailableError
    );
  } finally {
    serverState.tamperResponseSignature = false;
  }
});

test("required device attestation accepts only a bound verified verdict", async () => {
  assert.equal(await attestationService.healthCheck(), true);
  const result = await attestationService.verify({
    applicationId: APP_ID,
    challengeId: "A".repeat(32),
    loaderVersion: "2.0.0",
    deviceKey: testDeviceKey("hardware"),
    evidence: {
      format: "windows-tpm-key-attestation-v1",
      statement: "A".repeat(64),
      certificate_chain: []
    }
  });
  assert.deepEqual(result, {
    assurance: "tpm2",
    evidencePresent: true,
    policyId: "rageauth-device-policy-v2",
    policyRevision: 7,
    verdictId: "V".repeat(24),
    verifiedAt: result.verifiedAt,
    expiresAt: result.expiresAt
  });
  assert.ok(result.verifiedAt <= Math.floor(Date.now() / 1000));
  assert.ok(result.expiresAt > Math.floor(Date.now() / 1000));

  await assert.rejects(
    attestationService.verify({
      applicationId: APP_ID,
      challengeId: "B".repeat(32),
      loaderVersion: "2.0.0",
      deviceKey: testDeviceKey("hardware")
    }),
    (error) => error?.publicCode === "device_attestation_required"
  );
  await assert.rejects(
    attestationService.verify({
      applicationId: APP_ID,
      challengeId: "C".repeat(32),
      loaderVersion: "2.0.0",
      deviceKey: testDeviceKey("software"),
      evidence: {
        format: "windows-tpm-key-attestation-v1",
        statement: "A".repeat(64),
        certificate_chain: []
      }
    }),
    (error) => error?.publicCode === "software_device_key_rejected"
  );
});

test("device attestation rejects substituted verifier verdict fields", async () => {
  serverState.invalidAttestationVerdict = true;
  try {
    await assert.rejects(
      attestationService.verify({
        applicationId: APP_ID,
        challengeId: "D".repeat(32),
        loaderVersion: "2.0.0",
        deviceKey: testDeviceKey("hardware"),
        evidence: {
          format: "windows-tpm-key-attestation-v1",
          statement: "A".repeat(64),
          certificate_chain: []
        }
      }),
      (error) => error?.publicCode === "device_attestation_invalid"
    );
  } finally {
    serverState.invalidAttestationVerdict = false;
  }

  serverState.mismatchedAttestationAssurance = true;
  try {
    await assert.rejects(
      attestationService.verify({
        applicationId: APP_ID,
        challengeId: "E".repeat(32),
        loaderVersion: "2.0.0",
        deviceKey: testDeviceKey("hardware"),
        evidence: {
          format: "windows-tpm-key-attestation-v1",
          statement: "A".repeat(64),
          certificate_chain: []
        }
      }),
      (error) => error?.publicCode === "device_attestation_invalid"
    );
  } finally {
    serverState.mismatchedAttestationAssurance = false;
  }

  serverState.invalidAttestationReason = true;
  try {
    await assert.rejects(
      attestationService.verify({
        applicationId: APP_ID,
        challengeId: "F".repeat(32),
        loaderVersion: "2.0.0",
        deviceKey: testDeviceKey("hardware"),
        evidence: {
          format: "windows-tpm-key-attestation-v1",
          statement: "A".repeat(64),
          certificate_chain: []
        }
      }),
      (error) => error?.publicCode === "device_attestation_invalid"
    );
  } finally {
    serverState.invalidAttestationReason = false;
  }

  serverState.staleAttestationVerdict = true;
  try {
    await assert.rejects(
      attestationService.verify({
        applicationId: APP_ID,
        challengeId: "G".repeat(32),
        loaderVersion: "2.0.0",
        deviceKey: testDeviceKey("hardware"),
        evidence: {
          format: "windows-tpm-key-attestation-v1",
          statement: "A".repeat(64),
          certificate_chain: []
        }
      }),
      (error) => error?.publicCode === "device_attestation_invalid"
    );
  } finally {
    serverState.staleAttestationVerdict = false;
  }
});

test("required attestation policy is carried into and enforced by sessions", async () => {
  const sessions = new SessionService();
  const valid = await sessions.createSession({
    rageAuthUserId: "attested-user",
    hardwareId: `hw2_${"1".repeat(64)}`,
    gpuHardwareId: `gpu2_${"2".repeat(64)}`,
    rageAuthSessionToken: "core-session",
    loaderVersion: "2.0.0",
    ipAddress: "127.0.0.1",
    protocolVersion: 2,
    applicationId: APP_ID,
    deviceSnapshotDigest: `dev2_${"3".repeat(64)}`,
    deviceKeyId: "4".repeat(64),
    deviceAttestationAssurance: "tpm2",
    deviceAttestationPolicyId: "rageauth-device-policy-v2",
    deviceAttestationPolicyRevision: 7,
    deviceAttestationVerdictId: "S".repeat(24),
    deviceAttestationVerifiedAt: Math.floor(Date.now() / 1000)
  });
  assert.ok(
    (await sessions.validateSessionTokenDetailed(valid.rawToken)).session
  );
  await sessions.recordSuccessfulPresenceCheck(valid.session, 1);
  const [onlineSession] = await sessions.listAdminSessions({
    applicationId: APP_ID
  });
  assert.equal(onlineSession.online, true);
  assert.match(
    onlineSession.last_seen_at,
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
  );
  await delay(1_100);
  const [offlineSession] = await sessions.listAdminSessions({
    applicationId: APP_ID
  });
  assert.equal(offlineSession.online, false);
  assert.equal(offlineSession.last_seen_at, onlineSession.last_seen_at);

  await assert.rejects(
    sessions.createSession({
      rageAuthUserId: "stale-policy-user",
      hardwareId: `hw2_${"5".repeat(64)}`,
      gpuHardwareId: `gpu2_${"6".repeat(64)}`,
      rageAuthSessionToken: "core-session-2",
      loaderVersion: "2.0.0",
      ipAddress: "127.0.0.1",
      protocolVersion: 2,
      applicationId: APP_ID,
      deviceSnapshotDigest: `dev2_${"7".repeat(64)}`,
      deviceKeyId: "8".repeat(64),
      deviceAttestationAssurance: "tpm2",
      deviceAttestationPolicyId: "rageauth-device-policy-v2",
      deviceAttestationPolicyRevision: 6,
      deviceAttestationVerdictId: "T".repeat(24),
      deviceAttestationVerifiedAt: Math.floor(Date.now() / 1000)
    }),
    /does not satisfy the required device-attestation policy/
  );
  await sessions.disconnect();
});

test("internal service transport rejects the wrong TLS public-key pin", async () => {
  const client = new SecureServiceClient({
    name: "Wrong-pin test service",
    url: endpoint,
    sharedKey: Buffer.alloc(32, 7),
    spkiSha256Pins: [Buffer.alloc(32, 8)],
    timeoutMs: 1000,
    certificateAuthority: Buffer.from(TEST_CERTIFICATE)
  });
  try {
    await assert.rejects(
      client.postJson({
        version: 1,
        operation: "health",
        request_id: "A".repeat(24)
      }),
      /TLS public-key pin did not match/
    );
  } finally {
    client.close();
  }
});

test("internal service transport accepts the backup TLS public-key pin", async () => {
  const client = new SecureServiceClient({
    name: "Backup-pin test service",
    url: endpoint,
    sharedKey: Buffer.from(serviceSharedKey),
    spkiSha256Pins: [Buffer.alloc(32, 8), Buffer.from(certificatePin)],
    timeoutMs: 1000,
    certificateAuthority: Buffer.from(TEST_CERTIFICATE)
  });
  try {
    const response = await client.postJson({
      version: 1,
      operation: "health",
      request_id: "B".repeat(24)
    });
    assert.equal(response.statusCode, 200);
  } finally {
    client.close();
  }
});

test("remote audit collector preserves integrity-protected records off host", async () => {
  await remoteAuditService.connect();
  remoteAuditService.enqueue({
    id: "A".repeat(16),
    type: "license_login_rejected",
    severity: "warning",
    code: "hwid_mismatch",
    message: "Test rejection.",
    ipAddress: "203.0.113.10",
    method: "POST",
    path: "/v2/auth/login",
    applicationId: APP_ID,
    createdAt: new Date()
  });
  await remoteAuditService.flush();
  assert.equal(await remoteAuditService.healthCheck(), true);
  assert.equal(serverState.auditRecords.length, 1);
  assert.equal(
    serverState.auditRecords[0].schema,
    "rageauth.security_event.v2"
  );
  assert.equal(
    serverState.auditRecords[0].integrity.algorithm,
    "hmac-sha256"
  );
});

test("remote audit health actively probes outages and recovers", async () => {
  await remoteAuditService.connect();
  assert.equal(await remoteAuditService.healthCheck(), true);
  const requestCountBeforeOutage = serverState.authenticatedRequests;
  serverState.rejectHealthProbe = true;
  try {
    assert.equal(await remoteAuditService.healthCheck(), false);
    assert.ok(serverState.authenticatedRequests > requestCountBeforeOutage);
  } finally {
    serverState.rejectHealthProbe = false;
  }
  assert.equal(await remoteAuditService.healthCheck(), true);
});

test("remote audit retry is idempotent after a lost acknowledgement", async () => {
  serverState.rejectAuditAcknowledgement = true;
  remoteAuditService.enqueue({
    id: "B".repeat(16),
    type: "license_login_rejected",
    severity: "warning",
    code: "gpu_hwid_mismatch",
    message: "Retry test rejection.",
    ipAddress: "203.0.113.11",
    method: "POST",
    path: "/v2/auth/login",
    applicationId: APP_ID,
    createdAt: new Date()
  });
  await remoteAuditService.flush();
  assert.equal(await remoteAuditService.healthCheck(), false);
  const storedAfterLostAcknowledgement = serverState.auditRecords.length;

  serverState.rejectAuditAcknowledgement = false;
  await remoteAuditService.flush();
  assert.equal(await remoteAuditService.healthCheck(), true);
  assert.equal(
    serverState.auditRecords.length,
    storedAfterLostAcknowledgement
  );
});

function testDeviceKey(storage) {
  const x = Buffer.alloc(32, 1);
  const y = Buffer.alloc(32, 2);
  const keyId = crypto
    .createHash("sha256")
    .update(Buffer.concat([Buffer.from([0x04]), x, y]))
    .digest("hex");
  return {
    algorithm: "ecdsa-p256-sha256",
    key_id: keyId,
    storage,
    x: x.toString("base64url"),
    y: y.toString("base64url")
  };
}

function handleServiceRequest(request, response) {
  const chunks = [];
  request.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
  request.on("end", () => {
    const bodyBuffer = Buffer.concat(chunks);
    for (const chunk of chunks) {
      chunk.fill(0);
    }
    try {
      verifyRequest(request, bodyBuffer);
      serverState.authenticatedRequests += 1;
      const body = JSON.parse(bodyBuffer.toString("utf8"));
      let result;
      if (body.operation === "ed25519_sign") {
        const message = Buffer.from(body.message, "base64url");
        const signature = crypto.sign(null, message, signingKeys.privateKey);
        result = {
          version: 1,
          algorithm: "ed25519",
          key_id: body.key_id,
          signature: signature.toString("base64url")
        };
        message.fill(0);
        signature.fill(0);
      } else if (body.operation === "health") {
        if (serverState.rejectHealthProbe) {
          throw new Error("Health probe rejected for outage testing");
        }
        result = {
          version: 1,
          request_id: body.request_id,
          status: "ok"
        };
      } else if (body.operation === "verify_device_key") {
        const now = Math.floor(Date.now() / 1000);
        const verifiedAt = serverState.staleAttestationVerdict
          ? now - 120
          : now;
        result = {
          version: 2,
          request_id: body.request_id,
          application_id: body.application_id,
          challenge_id: body.challenge_id,
          device_key_id: serverState.invalidAttestationVerdict
            ? "f".repeat(64)
            : body.device_key.key_id,
          verified: true,
          assurance: serverState.mismatchedAttestationAssurance
            ? "vbs"
            : (
              body.evidence.format === "windows-tpm-key-attestation-v1"
                ? "tpm2"
                : "vbs"
            ),
          reason_code: serverState.invalidAttestationReason
            ? "policy_bypassed"
            : "verified",
          evidence_sha256: crypto
            .createHash("sha256")
            .update(JSON.stringify({
              format: body.evidence.format,
              statement: body.evidence.statement,
              certificate_chain: body.evidence.certificate_chain
            }))
            .digest("hex"),
          verdict_id: "V".repeat(24),
          policy_id: "rageauth-device-policy-v2",
          policy_revision: 7,
          verified_at: verifiedAt,
          expires_at: verifiedAt + 30,
          claims: {
            secure_boot: true,
            measured_boot: true,
            debug_disabled: true,
            code_integrity: "enforced",
            vbs_status:
              body.evidence.format ===
                "windows-vbs-key-attestation-v1"
                ? "running"
                : "not_required"
          }
        };
      } else if (body.operation === "append_security_events") {
        assert.ok(Array.isArray(body.records));
        if (!serverState.auditBatches.has(body.request_id)) {
          serverState.auditBatches.set(body.request_id, body.records.length);
          serverState.auditRecords.push(...body.records);
        } else {
          assert.equal(
            serverState.auditBatches.get(body.request_id),
            body.records.length
          );
        }
        result = {
          version: 1,
          request_id: body.request_id,
          accepted_count: serverState.rejectAuditAcknowledgement
            ? body.records.length + 1
            : body.records.length,
          cursor: `test:${serverState.auditRecords.length}`
        };
      } else {
        throw new Error("Unexpected trust-service operation");
      }
      sendAuthenticatedResponse(request, response, 200, result);
    } catch {
      sendAuthenticatedResponse(request, response, 401, {
        success: false,
        error: "Unauthorized."
      });
    } finally {
      bodyBuffer.fill(0);
    }
  });
}

function verifyRequest(request, body) {
  const timestamp = request.headers["x-rageauth-service-timestamp"];
  const nonce = request.headers["x-rageauth-service-nonce"];
  const signature = request.headers["x-rageauth-service-signature"];
  assert.equal(typeof timestamp, "string");
  assert.equal(typeof nonce, "string");
  assert.equal(typeof signature, "string");
  const expected = serviceSignature([
    "rageauth-internal-service/v1",
    "POST",
    "/internal/v1",
    sha256(body),
    timestamp,
    nonce
  ]);
  assert.equal(signature, expected);
}

function sendAuthenticatedResponse(request, response, statusCode, body) {
  const serialized = Buffer.from(JSON.stringify(body), "utf8");
  const timestamp = request.headers["x-rageauth-service-timestamp"] ?? "";
  const nonce = request.headers["x-rageauth-service-nonce"] ?? "";
  let signature = serviceSignature([
    "rageauth-internal-service-response/v1",
    statusCode.toString(),
    sha256(serialized),
    String(timestamp),
    String(nonce)
  ]);
  if (serverState.tamperResponseSignature) {
    signature = `${signature.slice(0, -1)}${
      signature.endsWith("A") ? "B" : "A"
    }`;
  }
  response.writeHead(statusCode, {
    "content-type": "application/json",
    "content-length": serialized.length,
    "x-rageauth-service-signature": signature
  });
  response.end(serialized, () => serialized.fill(0));
}

function serviceSignature(parts) {
  return `v1,hmac-sha256,${crypto
    .createHmac("sha256", serviceSharedKey)
    .update(parts.join("\n"), "utf8")
    .digest("base64url")}`;
}

function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}
