import assert from "node:assert/strict";
import crypto, { X509Certificate } from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";

const fixtureRoot = path.join(
  process.cwd(),
  "tests",
  "fixtures",
  "core-adapter-pki"
);
const ca = fs.readFileSync(path.join(fixtureRoot, "ca.pem"));
const serverCertificate = fs.readFileSync(path.join(fixtureRoot, "server.pem"));
const serverPrivateKey = fs.readFileSync(
  path.join(fixtureRoot, "server-key.pem")
);
const clientCertificate = fs.readFileSync(path.join(fixtureRoot, "client.pem"));
const clientPrivateKey = fs.readFileSync(
  path.join(fixtureRoot, "client-key.pem")
);
const unapprovedCertificate = fs.readFileSync(
  path.join(fixtureRoot, "unapproved-client.pem")
);
const unapprovedPrivateKey = fs.readFileSync(
  path.join(fixtureRoot, "unapproved-client-key.pem")
);
const approvedFingerprint = new X509Certificate(clientCertificate)
  .fingerprint256.replaceAll(":", "").toLowerCase();
const temporaryRoot = fs.mkdtempSync(
  path.join(os.tmpdir(), "rageauth-single-host-trust-")
);

after(() => {
  fs.rmSync(temporaryRoot, { recursive: true, force: true });
});

test("single-host signer accepts only the exact session-rotation grant marker", async () => {
  const { signV2Message } = await import(
    "../dist/singleHostTrust/signingPolicy.js"
  );
  const signingKeys = crypto.generateKeyPairSync("ed25519");
  const keyId = "single-host-test";
  const applicationId = "00000000-0000-4000-8000-000000000099";
  const now = Math.floor(Date.now() / 1000);
  const session = crypto.randomBytes(48).toString("base64url");
  const payload = {
    version: 2,
    type: "login_grant",
    key_id: keyId,
    application_id: applicationId,
    session,
    session_binding: crypto
      .createHash("sha256")
      .update(`rageauth-v2/session-binding/v1\n${session}`, "utf8")
      .digest("hex"),
    client_nonce: crypto.randomBytes(32).toString("base64url"),
    client_public_key: crypto.randomBytes(32).toString("base64url"),
    server_public_key: crypto.randomBytes(32).toString("base64url"),
    hardware_id: `hw2_${"1".repeat(64)}`,
    gpu_hardware_id: `gpu2_${"2".repeat(64)}`,
    device_snapshot_digest: `dev2_${"3".repeat(64)}`,
    device_key_id: "4".repeat(64),
    challenge_id: "rotation",
    loader_version: "2.0.0-rc7",
    issued_at: now,
    expires_at: now + 300
  };
  const encode = (value) => Buffer.from(
    `rageauth-v2\n${keyId}\n${Buffer.from(
      JSON.stringify(value),
      "utf8"
    ).toString("base64url")}`,
    "utf8"
  ).toString("base64url");

  const signature = signV2Message({
    encodedMessage: encode(payload),
    keyId,
    applicationId,
    privateKey: signingKeys.privateKey,
    now
  });
  assert.equal(signature.length, 64);
  signature.fill(0);

  assert.throws(
    () => signV2Message({
      encodedMessage: encode({ ...payload, challenge_id: "rotate" }),
      keyId,
      applicationId,
      privateKey: signingKeys.privateKey,
      now
    }),
    /text field is invalid/
  );
});

test("single-host signer strictly bounds context file manifests", async () => {
  const { signV2Message } = await import(
    "../dist/singleHostTrust/signingPolicy.js"
  );
  const signingKeys = crypto.generateKeyPairSync("ed25519");
  const keyId = "single-host-test";
  const applicationId = "00000000-0000-4000-8000-000000000099";
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    version: 2,
    type: "context_file_manifest",
    key_id: keyId,
    application_id: applicationId,
    file_id: "01234567-89ab-4cde-8f01-23456789abcd",
    file_name: "loader-data.bin",
    mime_type: "application/octet-stream",
    file_size: 4096,
    file_sha256: "1".repeat(64),
    session_binding: "2".repeat(64),
    issued_at: now,
    expires_at: now + 120
  };
  const encode = (value) => Buffer.from(
    `rageauth-v2\n${keyId}\n${Buffer.from(
      JSON.stringify(value),
      "utf8"
    ).toString("base64url")}`,
    "utf8"
  ).toString("base64url");
  const sign = (value) => signV2Message({
    encodedMessage: encode(value),
    keyId,
    applicationId,
    privateKey: signingKeys.privateKey,
    now
  });

  const signature = sign(payload);
  assert.equal(signature.length, 64);
  signature.fill(0);

  assert.throws(
    () => sign({ ...payload, untrusted_note: "extra" }),
    /payload fields are invalid/
  );
  assert.throws(
    () => sign({
      ...payload,
      application_id: "00000000-0000-4000-8000-000000000098"
    }),
    /application is not allowed/
  );
  assert.throws(
    () => sign({
      ...payload,
      file_id: payload.file_id.toUpperCase()
    }),
    /text field is invalid/
  );
  assert.throws(
    () => sign({ ...payload, file_size: 64 * 1024 * 1024 + 1 }),
    /integer field is invalid/
  );
});

test("single-host signer enforces mTLS, authenticated freshness, replay control, and a bounded signing policy", async () => {
  const { SingleHostTrustService } = await import(
    "../dist/singleHostTrust/server.js"
  );
  const signingKeys = crypto.generateKeyPairSync("ed25519");
  const serviceKey = crypto.randomBytes(32);
  const seenNonces = new Set();
  const redis = {
    async connect() {},
    async claimNonce({ clientFingerprint, nonce }) {
      const key = `${clientFingerprint}:${nonce}`;
      if (seenNonces.has(key)) return false;
      seenNonces.add(key);
      return true;
    },
    async healthCheck() {
      return true;
    },
    async close() {}
  };
  const config = {
    role: "signer",
    port: 0,
    healthPort: 0,
    requestPath: "/internal/signing/v1",
    signatureWindowSeconds: 30,
    maxInFlight: 8,
    maxRequestsPerMinute: 100,
    serverCertificate: Buffer.from(serverCertificate),
    serverPrivateKey: Buffer.from(serverPrivateKey),
    clientCertificateAuthority: Buffer.from(ca),
    allowedClientFingerprints: new Set([approvedFingerprint]),
    sharedKey: Buffer.from(serviceKey),
    redisUrl: "rediss://unused:unused@redis.invalid:6379/0",
    redisCertificateAuthority: Buffer.from(ca),
    redisPrefix: "rageauth:v2:trust:test",
    signingKeyId: "single-host-test",
    signingApplicationId: "00000000-0000-4000-8000-000000000099",
    signingPrivateKey: signingKeys.privateKey
  };
  const service = new SingleHostTrustService(config, { redis });
  await service.start();
  try {
    const address = service.addresses().api;
    assert.ok(address && typeof address !== "string");
    const now = Math.floor(Date.now() / 1000);
    const signingPayload = {
      version: 2,
      type: "signing_health",
      key_id: config.signingKeyId,
      nonce: crypto.randomBytes(24).toString("base64url"),
      issued_at: now,
      expires_at: now + 30
    };
    const signingInput = Buffer.from(
      `rageauth-v2\n${config.signingKeyId}\n${Buffer.from(
        JSON.stringify(signingPayload),
        "utf8"
      ).toString("base64url")}`,
      "utf8"
    );
    const body = {
      version: 1,
      operation: "ed25519_sign",
      key_id: config.signingKeyId,
      message: signingInput.toString("base64url")
    };
    const headers = authenticatedHeaders(
      config.requestPath,
      body,
      serviceKey
    );
    const accepted = await postService(address.port, body, headers, {
      cert: clientCertificate,
      key: clientPrivateKey
    });
    assert.equal(accepted.status, 200);
    verifyResponseAuthentication(accepted, headers, serviceKey);
    const acceptedBody = JSON.parse(accepted.body.toString("utf8"));
    const signature = Buffer.from(acceptedBody.signature, "base64url");
    assert.equal(
      crypto.verify(null, signingInput, signingKeys.publicKey, signature),
      true
    );
    signature.fill(0);

    const errorPayload = {
      version: 2,
      type: "error_response",
      key_id: config.signingKeyId,
      application_id: config.signingApplicationId,
      method: "POST",
      path: "/v2/auth/login",
      status_code: 400,
      request_body_sha256: crypto
        .createHash("sha256")
        .update("{}", "utf8")
        .digest("hex"),
      request_nonce: "",
      code: "hardware_inventory_disabled",
      error: "Detailed hardware inventory is not enabled.",
      title: "",
      message: "",
      issued_at: now,
      expires_at: now + 30
    };
    const errorSigningInput = Buffer.from(
      `rageauth-v2\n${config.signingKeyId}\n${Buffer.from(
        JSON.stringify(errorPayload),
        "utf8"
      ).toString("base64url")}`,
      "utf8"
    );
    const errorBody = {
      version: 1,
      operation: "ed25519_sign",
      key_id: config.signingKeyId,
      message: errorSigningInput.toString("base64url")
    };
    const errorHeaders = authenticatedHeaders(
      config.requestPath,
      errorBody,
      serviceKey
    );
    const acceptedError = await postService(
      address.port,
      errorBody,
      errorHeaders,
      { cert: clientCertificate, key: clientPrivateKey }
    );
    assert.equal(acceptedError.status, 200);
    verifyResponseAuthentication(acceptedError, errorHeaders, serviceKey);
    const acceptedErrorBody = JSON.parse(
      acceptedError.body.toString("utf8")
    );
    const errorSignature = Buffer.from(
      acceptedErrorBody.signature,
      "base64url"
    );
    assert.equal(
      crypto.verify(
        null,
        errorSigningInput,
        signingKeys.publicKey,
        errorSignature
      ),
      true
    );
    errorSignature.fill(0);
    errorSigningInput.fill(0);

    const replay = await postService(address.port, body, headers, {
      cert: clientCertificate,
      key: clientPrivateKey
    });
    assert.equal(replay.status, 409);
    verifyResponseAuthentication(replay, headers, serviceKey);

    const forged = await postService(
      address.port,
      body,
      {
        ...authenticatedHeaders(config.requestPath, body, serviceKey),
        "x-rageauth-service-signature":
          `v1,hmac-sha256,${Buffer.alloc(32).toString("base64url")}`
      },
      { cert: clientCertificate, key: clientPrivateKey }
    );
    assert.equal(forged.status, 401);

    const arbitraryBody = {
      ...body,
      message: Buffer.from("sign arbitrary bytes", "utf8").toString("base64url")
    };
    const arbitraryHeaders = authenticatedHeaders(
      config.requestPath,
      arbitraryBody,
      serviceKey
    );
    const arbitrary = await postService(
      address.port,
      arbitraryBody,
      arbitraryHeaders,
      { cert: clientCertificate, key: clientPrivateKey }
    );
    assert.equal(arbitrary.status, 400);
    verifyResponseAuthentication(arbitrary, arbitraryHeaders, serviceKey);

    const unapproved = await postService(
      address.port,
      body,
      authenticatedHeaders(config.requestPath, body, serviceKey),
      { cert: unapprovedCertificate, key: unapprovedPrivateKey }
    );
    assert.equal(unapproved.status, 401);

    await assert.rejects(
      postService(
        address.port,
        body,
        authenticatedHeaders(config.requestPath, body, serviceKey),
        {}
      )
    );
    signingInput.fill(0);
  } finally {
    serviceKey.fill(0);
    await service.close();
  }
});

test("single-host audit collector authenticates records, chains batches, and deduplicates lost acknowledgements", async () => {
  const { SingleHostAuditStore } = await import(
    "../dist/singleHostTrust/auditStore.js"
  );
  const pathName = path.join(temporaryRoot, "collector-audit.log");
  const chainKey = crypto.randomBytes(32);
  const recordKey = crypto.randomBytes(48);
  const store = new SingleHostAuditStore(
    pathName,
    4 * 1024 * 1024,
    Buffer.from(chainKey),
    Buffer.from(recordKey)
  );
  await store.connect();
  try {
    const event = signedGatewayEvent("event-one", recordKey);
    const requestId = crypto.randomBytes(18).toString("base64url");
    const first = await store.appendBatch(requestId, [event]);
    const sizeAfterFirst = fs.statSync(pathName).size;
    const retry = await store.appendBatch(requestId, [event]);
    assert.deepEqual(retry, first);
    assert.equal(fs.statSync(pathName).size, sizeAfterFirst);

    await assert.rejects(
      store.appendBatch(requestId, [signedGatewayEvent("different", recordKey)]),
      /reused with different records/
    );
    const tampered = structuredClone(event);
    tampered.message = "tampered";
    await assert.rejects(
      store.appendBatch(
        crypto.randomBytes(18).toString("base64url"),
        [tampered]
      ),
      /record authentication failed/
    );
    assert.equal(await store.healthCheck(), true);

    fs.appendFileSync(pathName, "external-change\n", "utf8");
    assert.equal(await store.healthCheck(), false);
  } finally {
    chainKey.fill(0);
    recordKey.fill(0);
    await store.close();
  }
});

function signedGatewayEvent(id, key) {
  const record = {
    schema: "rageauth.security_event.v2",
    service: "rageauth-v2-test",
    source: "loader_gateway",
    event_id: id,
    event_type: "login_rejected",
    code: "invalid_license",
    message: "Test event",
    severity: "warning",
    outcome: "rejected",
    occurred_at: new Date().toISOString()
  };
  const mac = crypto
    .createHmac("sha256", key)
    .update(`security-audit-record-v2:${JSON.stringify(record)}`, "utf8")
    .digest("hex");
  return {
    ...record,
    integrity: {
      algorithm: "hmac-sha256",
      mac
    }
  };
}

function authenticatedHeaders(requestPath, body, key) {
  const serialized = Buffer.from(JSON.stringify(body), "utf8");
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const nonce = crypto.randomBytes(24).toString("base64url");
  const signature = serviceSignature(key, [
    "rageauth-internal-service/v1",
    "POST",
    requestPath,
    sha256(serialized),
    timestamp,
    nonce
  ]);
  const headers = {
    "content-type": "application/json",
    "content-length": serialized.length.toString(),
    "x-rageauth-service-timestamp": timestamp,
    "x-rageauth-service-nonce": nonce,
    "x-rageauth-service-signature": signature
  };
  serialized.fill(0);
  return headers;
}

function postService(port, body, headers, identity) {
  const serialized = Buffer.from(JSON.stringify(body), "utf8");
  return new Promise((resolve, reject) => {
    const request = https.request(
      {
        hostname: "localhost",
        port,
        path: "/internal/signing/v1",
        method: "POST",
        ca,
        cert: identity.cert,
        key: identity.key,
        rejectUnauthorized: true,
        minVersion: "TLSv1.3",
        headers
      },
      (response) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
        response.on("end", () => {
          const responseBody = Buffer.concat(chunks);
          for (const chunk of chunks) chunk.fill(0);
          resolve({
            status: response.statusCode,
            headers: response.headers,
            body: responseBody
          });
        });
      }
    );
    request.once("error", reject);
    request.end(serialized, () => serialized.fill(0));
  });
}

function verifyResponseAuthentication(response, requestHeaders, key) {
  const expected = serviceSignature(key, [
    "rageauth-internal-service-response/v1",
    response.status.toString(),
    sha256(response.body),
    requestHeaders["x-rageauth-service-timestamp"],
    requestHeaders["x-rageauth-service-nonce"]
  ]);
  assert.equal(response.headers["x-rageauth-service-signature"], expected);
}

function serviceSignature(key, parts) {
  return `v1,hmac-sha256,${crypto
    .createHmac("sha256", key)
    .update(parts.join("\n"), "utf8")
    .digest("base64url")}`;
}

function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}
