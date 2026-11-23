import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { spawn } from "node:child_process";
import { after, before, test } from "node:test";

const VALID_LICENSE = "test-license-valid";
const FROZEN_LICENSE = "test-license-frozen";
const GENERIC_FAILURE_LICENSE = "test-license-generic-failure";
const LEGACY_LICENSE = "test-license-legacy-gpu";
const MACHINE_HWID = "hw_test_machine_123456789";
const GPU_HWID = "gpu_test_device_123456789";
const LEGACY_MACHINE_HWID = `hw_${"a".repeat(64)}`;
const LEGACY_GPU_HWID = `gpu_${"b".repeat(64)}`;
const LEGACY_GPU_VARIANCE = `gpu_${"c".repeat(64)}`;
const LOADER_VERSION = "1.0.0";
const ADMIN_KEY = "a".repeat(64);
const ADMIN_APPROVAL_KEYS = crypto.generateKeyPairSync("ed25519");
const ADMIN_APPROVAL_PUBLIC_KEY =
  ADMIN_APPROVAL_KEYS.publicKey.export({ format: "jwk" }).x;
const UPSTREAM_SESSION = "mock-upstream-session";
const activeUpstreamSessions = new Set();
let upstreamOfflineCalls = 0;
let upstreamRotateCalls = 0;
let upstreamRotationSequence = 0;
let failNextUpstreamRotation = false;
let lastUpstreamRequestId = null;

let upstreamServer;
let upstreamPort;
const gatewayProcesses = [];

before(async () => {
  upstreamServer = http.createServer(async (req, res) => {
    const body = await readBody(req);
    if (req.method === "GET" && req.url === "/api/health") {
      sendJson(res, 200, { ok: true });
      return;
    }
    if (req.method === "POST" && req.url === "/api/integration/auth/login") {
      lastUpstreamRequestId = req.headers["x-request-id"] ?? null;
      const parsed = JSON.parse(body || "{}");
      if (parsed.credentials?.code === FROZEN_LICENSE) {
        sendJson(res, 403, {
          error_code: "LICENSE_FROZEN",
          message: "License is frozen"
        });
        return;
      }
      if (parsed.credentials?.code === GENERIC_FAILURE_LICENSE) {
        sendJson(res, 401, { detail: "Authentication failed" });
        return;
      }
      if (parsed.credentials?.code === LEGACY_LICENSE) {
        if (parsed.hardware_id !== LEGACY_MACHINE_HWID) {
          sendJson(res, 401, { code: "hwid_mismatch" });
          return;
        }
        if (parsed.gpu_hardware_id !== LEGACY_GPU_HWID) {
          sendJson(res, 401, { code: "gpu_hwid_mismatch" });
          return;
        }
        activeUpstreamSessions.add(UPSTREAM_SESSION);
        sendJson(res, 200, { session_token: UPSTREAM_SESSION });
        return;
      }
      if (parsed.credentials?.code !== VALID_LICENSE) {
        sendJson(res, 401, { code: "license_not_found" });
        return;
      }
      if (parsed.hardware_id !== MACHINE_HWID) {
        sendJson(res, 401, { code: "hwid_mismatch" });
        return;
      }
      if (parsed.gpu_hardware_id !== GPU_HWID) {
        sendJson(res, 401, { code: "gpu_hwid_mismatch" });
        return;
      }
      activeUpstreamSessions.add(UPSTREAM_SESSION);
      sendJson(res, 200, { session_token: UPSTREAM_SESSION });
      return;
    }

    if (req.method === "GET" && req.url === "/api/integration/app_context") {
      const sessionToken = bearerToken(req);
      if (!sessionToken || !activeUpstreamSessions.has(sessionToken)) {
        sendJson(res, 401, { code: "session_invalid" });
        return;
      }
      sendJson(res, 200, {
        user: {
          id: "test-user-id",
          membership: {
            is_active: true,
            is_lifetime: false,
            active_until: new Date(Date.now() + 3_600_000).toISOString()
          }
        }
      });
      return;
    }

    if (req.method === "GET" && req.url === "/api/integration/auth/session") {
      const sessionToken = bearerToken(req);
      if (!sessionToken || !activeUpstreamSessions.has(sessionToken)) {
        sendJson(res, 401, { code: "session_invalid" });
        return;
      }
      sendJson(res, 200, {
        valid: true,
        server_time: new Date().toISOString()
      });
      return;
    }

    if (req.method === "POST" && req.url === "/api/integration/auth/session/rotate") {
      const sessionToken = bearerToken(req);
      if (!sessionToken || !activeUpstreamSessions.has(sessionToken)) {
        sendJson(res, 401, { code: "session_invalid" });
        return;
      }
      if (failNextUpstreamRotation) {
        failNextUpstreamRotation = false;
        sendJson(res, 500, { code: "temporary_rotation_failure" });
        return;
      }
      upstreamRotateCalls += 1;
      upstreamRotationSequence += 1;
      const replacement = `${UPSTREAM_SESSION}-rotated-${upstreamRotationSequence}`;
      activeUpstreamSessions.add(replacement);
      sendJson(res, 200, { session_token: replacement });
      return;
    }

    if (req.method === "POST" && req.url === "/api/integration/auth/presence/offline") {
      const sessionToken = bearerToken(req);
      if (!sessionToken || !activeUpstreamSessions.has(sessionToken)) {
        sendJson(res, 401, { code: "session_invalid" });
        return;
      }
      upstreamOfflineCalls += 1;
      activeUpstreamSessions.delete(sessionToken);
      sendJson(res, 200, {
        success: true,
        presence_status: "offline",
        disconnected_at: new Date().toISOString()
      });
      return;
    }

    sendJson(res, 404, { error: "not found" });
  });
  await listen(upstreamServer, 0);
  upstreamPort = upstreamServer.address().port;
});

after(async () => {
  for (const child of gatewayProcesses) {
    child.kill();
  }
  if (upstreamServer) {
    await close(upstreamServer);
  }
});

test("gateway security backtest", async (context) => {
  const gateway = await startGateway({
    LOGIN_HWID_RATE_LIMIT: "2",
    TRUSTED_CLIENT_MODE: "off"
  });

  await context.test("security headers and body parser fail closed", async () => {
    const health = await fetch(`${gateway.url}/health`);
    assert.equal(health.status, 200);
    assert.equal(health.headers.get("x-content-type-options"), "nosniff");
    assert.equal(health.headers.get("x-frame-options"), "SAMEORIGIN");
    assert.ok(health.headers.get("content-security-policy"));

    const malformed = await fetch(`${gateway.url}/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{"
    });
    assert.equal(malformed.status, 400);
    assert.equal((await malformed.json()).code, "invalid_json");

    const oversized = await fetch(`${gateway.url}/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ payload: "x".repeat(20 * 1024) })
    });
    assert.equal(oversized.status, 413);
    assert.equal((await oversized.json()).code, "request_too_large");
  });

  await context.test("machine and GPU identifiers are both mandatory", async () => {
    const response = await postJson(`${gateway.url}/auth/login`, {
      license: VALID_LICENSE,
      hardware_id: "hw_missing_gpu_123456",
      loader_version: LOADER_VERSION
    });
    assert.equal(response.status, 400);
  });

  await context.test("signed admin status stops the existing SDK with a custom message", async () => {
    const updatePath = "/admin/loader-status";
    const updateBody = JSON.stringify({
      status: "update",
      title: "COD maintenance",
      message: "COD authentication is temporarily paused."
    });
    const update = await fetch(`${gateway.url}${updatePath}`, {
      method: "PUT",
      headers: signedAdminHeaders("PUT", updatePath, updateBody),
      body: updateBody
    });
    assert.equal(update.status, 200);
    const updatedStatus = await update.json();
    assert.equal(updatedStatus.status, "update");
    assert.equal(updatedStatus.title, "COD maintenance");
    assert.equal(updatedStatus.message, "COD authentication is temporarily paused.");
    assert.match(updatedStatus.manifest_signature, /^v1,hmac-sha256,/);

    const publicStatus = await postJson(`${gateway.url}/loader/status`, {});
    assert.equal(publicStatus.status, 200);
    const publicBody = await publicStatus.json();
    assert.equal(publicBody.status, "update");
    assert.equal(publicBody.title, "COD maintenance");
    assert.equal(publicBody.message, "COD authentication is temporarily paused.");

    const blockedLogin = await postJson(`${gateway.url}/auth/login`, {
      license: VALID_LICENSE,
      hardware_id: "hw_update_gate_test_123456",
      gpu_hardware_id: "gpu_update_gate_test_123456",
      loader_version: LOADER_VERSION
    });
    assert.equal(blockedLogin.status, 423);
    const blockedBody = await blockedLogin.json();
    assert.equal(blockedBody.code, "loader_update_required");
    assert.equal(blockedBody.title, "COD maintenance");
    assert.equal(blockedBody.message, "COD authentication is temporarily paused.");

    const onlineBody = JSON.stringify({ status: "online" });
    const online = await fetch(`${gateway.url}${updatePath}`, {
      method: "PUT",
      headers: signedAdminHeaders("PUT", updatePath, onlineBody),
      body: onlineBody
    });
    assert.equal(online.status, 200);
    assert.equal((await online.json()).status, "online");
  });

  await context.test("a frozen license returns a stable public code", async () => {
    const response = await postJson(`${gateway.url}/auth/login`, {
      license: FROZEN_LICENSE,
      hardware_id: MACHINE_HWID,
      gpu_hardware_id: GPU_HWID,
      loader_version: LOADER_VERSION
    });
    assert.equal(response.status, 403);
    assert.equal((await response.json()).code, "license_frozen");
  });

  await context.test("a generic upstream 401 is not mislabeled as a missing license", async () => {
    const response = await postJson(`${gateway.url}/auth/login`, {
      license: GENERIC_FAILURE_LICENSE,
      hardware_id: "hw_generic_failure_123456",
      gpu_hardware_id: "gpu_generic_failure_123456",
      loader_version: LOADER_VERSION
    });
    assert.equal(response.status, 403);
    assert.equal((await response.json()).code, "auth_failed");
    assert.match(response.headers.get("x-request-id"), /^[A-Za-z0-9_-]{16}$/);
    assert.equal(lastUpstreamRequestId, response.headers.get("x-request-id"));
  });

  await context.test("legacy GPU variance is accepted only on the session's exact machine", async () => {
    const response = await postJson(`${gateway.url}/auth/login`, {
      license: LEGACY_LICENSE,
      hardware_id: LEGACY_MACHINE_HWID,
      gpu_hardware_id: LEGACY_GPU_HWID,
      loader_version: LOADER_VERSION
    });
    assert.equal(response.status, 200);
    const body = await response.json();

    const compatible = secureRequest(
      "/auth/session",
      {
        hardware_id: LEGACY_MACHINE_HWID,
        gpu_hardware_id: LEGACY_GPU_VARIANCE,
        loader_version: LOADER_VERSION
      },
      body.session,
      body.proof_key
    );
    assert.equal(
      (await sendSecure(gateway.url, compatible, body.session, body.proof_key)).status,
      200
    );

    const nonLegacyGpu = secureRequest(
      "/auth/session",
      {
        hardware_id: LEGACY_MACHINE_HWID,
        gpu_hardware_id: "gpu_not_a_legacy_fingerprint",
        loader_version: LOADER_VERSION
      },
      body.session,
      body.proof_key
    );
    const nonLegacyResponse = await sendSecure(
      gateway.url,
      nonLegacyGpu,
      body.session,
      body.proof_key
    );
    assert.equal(nonLegacyResponse.status, 401);
    assert.equal(nonLegacyResponse.body.code, "gpu_hwid_mismatch");

    const wrongMachine = secureRequest(
      "/auth/session",
      {
        hardware_id: `hw_${"d".repeat(64)}`,
        gpu_hardware_id: LEGACY_GPU_VARIANCE,
        loader_version: LOADER_VERSION
      },
      body.session,
      body.proof_key
    );
    const wrongMachineResponse = await sendSecure(
      gateway.url,
      wrongMachine,
      body.session,
      body.proof_key
    );
    assert.equal(wrongMachineResponse.status, 401);
    assert.equal(wrongMachineResponse.body.code, "hwid_mismatch");
  });

  const login = await postJson(`${gateway.url}/auth/login`, {
    license: VALID_LICENSE,
    hardware_id: MACHINE_HWID,
    gpu_hardware_id: GPU_HWID,
    loader_version: LOADER_VERSION
  });
  assert.equal(login.status, 200);
  const loginBody = await login.json();
  let token = loginBody.session;
  let proofKey = loginBody.proof_key;
  assert.ok(token);
  assert.ok(proofKey);

  await context.test("a stolen session token is useless without its proof key", async () => {
    const response = await postJson(
      `${gateway.url}/auth/session`,
      deviceBody(),
      { authorization: `Bearer ${token}` }
    );
    assert.equal(response.status, 401);
    assert.equal((await response.json()).code, "session_signature_missing");
  });

  await context.test("signed plaintext, stale proofs, and body tampering are rejected", async () => {
    const plaintext = JSON.stringify(deviceBody());
    const plaintextProof = signedHeaders("/auth/session", plaintext, token, proofKey);
    const plaintextResponse = await fetch(`${gateway.url}/auth/session`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${token}`,
        ...plaintextProof
      },
      body: plaintext
    });
    assert.equal(plaintextResponse.status, 401);
    assert.equal((await plaintextResponse.json()).code, "session_payload_missing");

    const stale = secureRequest("/auth/session", deviceBody(), token, proofKey, {
      timestamp: Math.floor(Date.now() / 1000) - 120
    });
    const staleResponse = await sendSecure(gateway.url, stale, token, proofKey);
    assert.equal(staleResponse.status, 401);
    assert.equal(staleResponse.body.code, "session_signature_stale");

    const tampered = secureRequest("/auth/session", deviceBody(), token, proofKey);
    const envelope = JSON.parse(tampered.body);
    envelope.ciphertext = `${envelope.ciphertext[0] === "A" ? "B" : "A"}${envelope.ciphertext.slice(1)}`;
    tampered.body = JSON.stringify(envelope);
    const tamperedResponse = await sendSecure(gateway.url, tampered, token, proofKey);
    assert.equal(tamperedResponse.status, 401);
    assert.equal(tamperedResponse.body.code, "session_signature_invalid");
  });

  await context.test("an authenticated request can be consumed only once", async () => {
    const request = secureRequest("/auth/session", deviceBody(), token, proofKey);
    const first = await sendSecure(gateway.url, request, token, proofKey);
    assert.equal(first.status, 200);
    assert.equal(first.body.success, true);

    const replay = await sendSecure(gateway.url, request, token, proofKey);
    assert.equal(replay.status, 401);
    assert.equal(replay.body.code, "session_nonce_replayed");
  });

  await context.test("presence heartbeat is encrypted, bound, and replay protected", async () => {
    const unsigned = await postJson(
      `${gateway.url}/presence/heartbeat`,
      deviceBody(),
      { authorization: `Bearer ${token}` }
    );
    assert.equal(unsigned.status, 401);
    assert.equal((await unsigned.json()).code, "session_signature_missing");

    const heartbeat = secureRequest(
      "/presence/heartbeat",
      deviceBody(),
      token,
      proofKey
    );
    const accepted = await sendSecure(gateway.url, heartbeat, token, proofKey);
    assert.equal(accepted.status, 200);
    assert.equal(accepted.body.presence_status, "online");
    assert.equal(accepted.body.next_heartbeat_seconds, 20);

    const replay = await sendSecure(gateway.url, heartbeat, token, proofKey);
    assert.equal(replay.status, 401);
    assert.equal(replay.body.code, "session_nonce_replayed");

    const wrongGpu = secureRequest(
      "/presence/heartbeat",
      { ...deviceBody(), gpu_hardware_id: "gpu_other_device_123456" },
      token,
      proofKey
    );
    const rejected = await sendSecure(gateway.url, wrongGpu, token, proofKey);
    assert.equal(rejected.status, 401);
    assert.equal(rejected.body.code, "gpu_hwid_mismatch");
  });

  await context.test("machine, GPU, and loader-version binding fail closed", async () => {
    const wrongMachine = secureRequest(
      "/auth/session",
      { ...deviceBody(), hardware_id: "hw_other_machine_123456" },
      token,
      proofKey
    );
    const wrongMachineResponse = await sendSecure(gateway.url, wrongMachine, token, proofKey);
    assert.equal(wrongMachineResponse.status, 401);
    assert.equal(wrongMachineResponse.body.code, "hwid_mismatch");

    const wrongGpu = secureRequest(
      "/auth/session",
      { ...deviceBody(), gpu_hardware_id: "gpu_other_device_123456" },
      token,
      proofKey
    );
    const wrongGpuResponse = await sendSecure(gateway.url, wrongGpu, token, proofKey);
    assert.equal(wrongGpuResponse.status, 401);
    assert.equal(wrongGpuResponse.body.code, "gpu_hwid_mismatch");

    const wrongVersion = secureRequest(
      "/auth/session",
      { ...deviceBody(), loader_version: "9.9.9" },
      token,
      proofKey
    );
    const wrongVersionResponse = await sendSecure(gateway.url, wrongVersion, token, proofKey);
    assert.equal(wrongVersionResponse.status, 401);
    assert.equal(wrongVersionResponse.body.code, "loader_version_mismatch");
  });

  await context.test("a failed core rotation preserves the old session and permits retry", async () => {
    failNextUpstreamRotation = true;
    const failedRotation = secureRequest("/auth/rotate", deviceBody(), token, proofKey);
    const failedResponse = await sendSecure(gateway.url, failedRotation, token, proofKey);
    assert.equal(failedResponse.status, 502);

    const oldSession = secureRequest("/auth/session", deviceBody(), token, proofKey);
    const oldSessionResponse = await sendSecure(gateway.url, oldSession, token, proofKey);
    assert.equal(oldSessionResponse.status, 200);
    assert.equal(oldSessionResponse.body.success, true);
  });

  await context.test("concurrent session rotation creates only one replacement", async () => {
    const firstRequest = secureRequest("/auth/rotate", deviceBody(), token, proofKey);
    const secondRequest = secureRequest("/auth/rotate", deviceBody(), token, proofKey);
    const responses = await Promise.all([
      sendSecure(gateway.url, firstRequest, token, proofKey),
      sendSecure(gateway.url, secondRequest, token, proofKey)
    ]);
    assert.equal(responses.filter((response) => response.status === 200).length, 1);
    const success = responses.find((response) => response.status === 200);
    token = success.body.session;
    proofKey = success.body.proof_key;
    assert.ok(token);
    assert.ok(proofKey);
    assert.equal(upstreamRotateCalls, 1);
    assert.equal(upstreamOfflineCalls, 1);

    const current = secureRequest("/protected/action", deviceBody(), token, proofKey);
    const currentResponse = await sendSecure(gateway.url, current, token, proofKey);
    assert.equal(currentResponse.status, 200);

    const heartbeat = secureRequest(
      "/presence/heartbeat",
      deviceBody(),
      token,
      proofKey
    );
    const heartbeatResponse = await sendSecure(gateway.url, heartbeat, token, proofKey);
    assert.equal(heartbeatResponse.status, 200);
    assert.equal(heartbeatResponse.body.presence_status, "online");
  });

  await context.test("admin calls require key, signature, freshness, and a unique nonce", async () => {
    const noKey = await fetch(`${gateway.url}/admin/security-events`);
    assert.equal(noKey.status, 401);

    const keyOnly = await fetch(`${gateway.url}/admin/security-events`, {
      headers: { "x-admin-api-key": ADMIN_KEY }
    });
    assert.equal(keyOnly.status, 401);
    assert.equal((await keyOnly.json()).code, "admin_signature_missing");

    const path = "/admin/security-events?limit=5&minutes=60";
    const headers = signedAdminHeaders("GET", path, "");
    const valid = await fetch(`${gateway.url}${path}`, { headers });
    assert.equal(valid.status, 200);

    const replay = await fetch(`${gateway.url}${path}`, { headers });
    assert.equal(replay.status, 401);
    assert.equal((await replay.json()).code, "admin_nonce_replayed");
  });

  await context.test("device rate limiting resists repeated license guessing", async () => {
    const body = {
      license: "does-not-exist",
      hardware_id: "hw_rate_limit_target_123",
      gpu_hardware_id: "gpu_rate_limit_target_123",
      loader_version: LOADER_VERSION
    };
    assert.equal((await postJson(`${gateway.url}/auth/login`, body)).status, 403);
    assert.equal((await postJson(`${gateway.url}/auth/login`, body)).status, 403);
    const limited = await postJson(`${gateway.url}/auth/login`, body);
    assert.equal(limited.status, 429);
  });

  await context.test("authenticated logout marks the core session offline", async () => {
    const request = secureRequest("/auth/logout", deviceBody(), token, proofKey);
    const response = await sendSecure(gateway.url, request, token, proofKey);
    assert.equal(response.status, 200);
    assert.equal(response.body.success, true);
    assert.equal(upstreamOfflineCalls, 2);
  });
});

test("trusted-client mode cannot be bypassed with a spoofed fingerprint header", async () => {
  const proxySecret = "p".repeat(64);
  const clientFingerprint = Array(32).fill("aa").join(":");
  const gateway = await startGateway({
    TRUSTED_CLIENT_MODE: "required",
    TRUSTED_CLIENT_FINGERPRINTS: clientFingerprint,
    TRUSTED_CLIENT_PROXY_SECRET: proxySecret
  });
  const missing = await postJson(`${gateway.url}/loader/status`, {});
  assert.equal(missing.status, 403);

  const spoofed = await postJson(
    `${gateway.url}/loader/status`,
    {},
    { "x-rageauth-client-fingerprint": clientFingerprint }
  );
  assert.equal(spoofed.status, 403);

  const verified = await postJson(
    `${gateway.url}/loader/status`,
    {},
    {
      "x-rageauth-client-fingerprint": clientFingerprint,
      "x-rageauth-client-verified": "SUCCESS"
    }
  );
  assert.equal(verified.status, 403);

  const proxyAttested = await postJson(
    `${gateway.url}/loader/status`,
    {},
    {
      "x-rageauth-client-fingerprint": clientFingerprint,
      "x-rageauth-client-verified": "SUCCESS",
      "x-rageauth-proxy-attestation": proxySecret
    }
  );
  assert.equal(proxyAttested.status, 200);
});

test("an unset admin key never authenticates, even outside production", async () => {
  const gateway = await startGateway({
    LOADER_GATEWAY_ADMIN_KEY: "",
    LOADER_GATEWAY_ADMIN_SIGNING_KEY: ""
  });
  const response = await fetch(`${gateway.url}/admin/loader-status`, {
    headers: {
      "x-admin-api-key": ""
    }
  });
  assert.equal(response.status, 401);
  assert.equal((await response.json()).code, "admin_key_invalid");
});

test("destructive admin actions require a distinct one-use approval", async () => {
  const gateway = await startGateway({
    REQUIRE_DUAL_CONTROL_ADMIN_ACTIONS: "true",
    LOADER_GATEWAY_ADMIN_APPROVAL_PUBLIC_KEY_B64URL:
      ADMIN_APPROVAL_PUBLIC_KEY
  });
  const path = "/admin/loader-status";
  const body = JSON.stringify({
    status: "update",
    title: "Maintenance",
    message: "Try again shortly."
  });

  const unapprovedHeaders = signedAdminHeaders("PUT", path, body);
  const unapproved = await fetch(`${gateway.url}${path}`, {
    method: "PUT",
    headers: unapprovedHeaders,
    body
  });
  assert.equal(unapproved.status, 403);
  assert.equal((await unapproved.json()).code, "admin_approval_missing");

  const primary = signedAdminHeaders("PUT", path, body);
  const approvalNonce = crypto.randomBytes(24).toString("base64url");
  const approvedHeaders = {
    ...primary,
    ...signedAdminApprovalHeaders(
      "PUT",
      path,
      body,
      primary,
      approvalNonce
    )
  };
  const approved = await fetch(`${gateway.url}${path}`, {
    method: "PUT",
    headers: approvedHeaders,
    body
  });
  assert.equal(approved.status, 200);

  const replayPrimary = signedAdminHeaders("PUT", path, body);
  const replay = await fetch(`${gateway.url}${path}`, {
    method: "PUT",
    headers: {
      ...replayPrimary,
      ...signedAdminApprovalHeaders(
        "PUT",
        path,
        body,
        replayPrimary,
        approvalNonce
      )
    },
    body
  });
  assert.equal(replay.status, 403);
  assert.equal((await replay.json()).code, "admin_approval_replayed");
});

async function startGateway(overrides = {}) {
  const port = await reservePort();
  const env = {
    ...process.env,
    NODE_ENV: "test",
    PORT: String(port),
    RAGEAUTH_BASE_URL: `http://127.0.0.1:${upstreamPort}/api/integration`,
    RAGEAUTH_API_KEY: "test-api-key",
    RAGEAUTH_API_SECRET: "test-api-secret",
    RAGEAUTH_REQUEST_SIGNING_KEY: "",
    RAGEAUTH_HOST_HEADER: "",
    BACKEND_SESSION_SECRET: "b".repeat(64),
    SESSION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("base64"),
    LOADER_GATEWAY_ADMIN_KEY: ADMIN_KEY,
    LOADER_MANIFEST_SIGNING_KEY: "m".repeat(64),
    ALLOWED_LOADER_VERSIONS: LOADER_VERSION,
    SESSION_TTL_SECONDS: "300",
    SESSION_PROOF_WINDOW_SECONDS: "30",
    PRESENCE_HEARTBEAT_SECONDS: "20",
    ADMIN_SIGNATURE_WINDOW_SECONDS: "30",
    REQUIRE_SIGNED_ADMIN_REQUESTS: "true",
    REQUIRE_ENCRYPTED_SESSION_PAYLOADS: "true",
    RECHECK_RAGEAUTH_ON_PROTECTED_ACTION: "true",
    LEGACY_PROTOCOL_ENABLED: "true",
    V2_ENABLED: "false",
    LOGIN_IP_RATE_LIMIT: "1000",
    LOGIN_HWID_RATE_LIMIT: "1000",
    LOADER_STATUS_RATE_LIMIT: "1000",
    SESSION_RATE_LIMIT: "1000",
    ADMIN_RATE_LIMIT: "1000",
    ...overrides
  };
  delete env.REDIS_URL;
  delete env.LOADER_STATUS_REDIS_URL;
  delete env.SECURITY_EVENTS_REDIS_URL;

  const child = spawn(process.execPath, ["dist/index.js"], {
    cwd: process.cwd(),
    env,
    stdio: ["ignore", "pipe", "pipe"]
  });
  gatewayProcesses.push(child);
  let output = "";
  child.stdout.on("data", (chunk) => { output += chunk.toString(); });
  child.stderr.on("data", (chunk) => { output += chunk.toString(); });

  const url = `http://127.0.0.1:${port}`;
  for (let attempt = 0; attempt < 200; attempt += 1) {
    if (child.exitCode !== null) {
      throw new Error(`Gateway exited before startup: ${output}`);
    }
    try {
      const response = await fetch(`${url}/health/live`);
      if (response.ok) {
        return { child, url };
      }
    } catch {
      // Startup polling.
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`Gateway did not start: ${output}`);
}

function deviceBody() {
  return {
    hardware_id: MACHINE_HWID,
    gpu_hardware_id: GPU_HWID,
    loader_version: LOADER_VERSION
  };
}

function secureRequest(path, body, token, proofKey, options = {}) {
  const envelope = encryptEnvelope(path, JSON.stringify(body), token, proofKey, "request");
  const serialized = JSON.stringify(envelope);
  return {
    path,
    body: serialized,
    headers: {
      "content-type": "application/json",
      "x-session-payload": "encrypted-v1",
      ...signedHeaders(path, serialized, token, proofKey, options)
    }
  };
}

function signedHeaders(path, body, token, proofKey, options = {}) {
  const timestamp = String(options.timestamp ?? Math.floor(Date.now() / 1000));
  const nonce = options.nonce ?? crypto.randomBytes(24).toString("base64url");
  const canonical = [
    "POST",
    path,
    crypto.createHash("sha256").update(body).digest("hex"),
    timestamp,
    nonce,
    token
  ].join("\n");
  const signature = crypto.createHmac("sha256", proofKey).update(canonical).digest("base64url");
  return {
    "x-session-timestamp": timestamp,
    "x-session-nonce": nonce,
    "x-session-signature": `v1,hmac-sha256,${signature}`
  };
}

async function sendSecure(baseUrl, request, token, proofKey) {
  const response = await fetch(`${baseUrl}${request.path}`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      ...request.headers
    },
    body: request.body
  });
  const raw = await response.text();
  let body = raw ? JSON.parse(raw) : {};
  if (response.headers.get("x-session-payload") === "encrypted-v1") {
    body = JSON.parse(decryptEnvelope(request.path, body, token, proofKey, "response"));
  }
  return { status: response.status, body };
}

function encryptEnvelope(path, plaintext, token, proofKey, direction) {
  const key = deriveEnvelopeKey(token, proofKey, `rageauth-loader-gateway/${direction}/v1`);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(`${direction}\nPOST\n${path}\n${token}`, "utf8"));
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return {
    enc: "v1",
    alg: "aes-256-gcm",
    iv: iv.toString("base64url"),
    ciphertext: ciphertext.toString("base64url"),
    tag: cipher.getAuthTag().toString("base64url")
  };
}

function decryptEnvelope(path, envelope, token, proofKey, direction) {
  const key = deriveEnvelopeKey(token, proofKey, `rageauth-loader-gateway/${direction}/v1`);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(envelope.iv, "base64url"));
  decipher.setAAD(Buffer.from(`${direction}\nPOST\n${path}\n${token}`, "utf8"));
  decipher.setAuthTag(Buffer.from(envelope.tag, "base64url"));
  return Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, "base64url")),
    decipher.final()
  ]).toString("utf8");
}

function deriveEnvelopeKey(token, proofKey, info) {
  return Buffer.from(crypto.hkdfSync(
    "sha256",
    Buffer.from(proofKey, "utf8"),
    Buffer.from(token, "utf8"),
    Buffer.from(info, "utf8"),
    32
  ));
}

function signedAdminHeaders(method, path, body) {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(24).toString("base64url");
  const canonical = [
    method,
    path,
    crypto.createHash("sha256").update(body).digest("hex"),
    timestamp,
    nonce
  ].join("\n");
  const signature = crypto.createHmac("sha256", ADMIN_KEY).update(canonical).digest("base64url");
  return {
    "content-type": "application/json",
    "x-admin-api-key": ADMIN_KEY,
    "x-admin-timestamp": timestamp,
    "x-admin-nonce": nonce,
    "x-admin-signature": `v1,hmac-sha256,${signature}`
  };
}

function signedAdminApprovalHeaders(
  method,
  path,
  body,
  primaryHeaders,
  nonce = crypto.randomBytes(24).toString("base64url")
) {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const canonical = [
    "rageauth-admin-dual-control/v1",
    method,
    path,
    crypto.createHash("sha256").update(body).digest("hex"),
    primaryHeaders["x-admin-timestamp"],
    primaryHeaders["x-admin-nonce"],
    timestamp,
    nonce
  ].join("\n");
  const signature = crypto
    .sign(null, Buffer.from(canonical, "utf8"), ADMIN_APPROVAL_KEYS.privateKey)
    .toString("base64url");
  return {
    "x-admin-approval-timestamp": timestamp,
    "x-admin-approval-nonce": nonce,
    "x-admin-approval-signature": `v1,ed25519,${signature}`
  };
}

async function postJson(url, body, headers = {}) {
  return fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body)
  });
}

function sendJson(res, status, body) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

function bearerToken(req) {
  const match = (req.headers.authorization ?? "").match(/^Bearer (.+)$/);
  return match?.[1] ?? null;
}

async function readBody(req) {
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function reservePort() {
  const server = http.createServer();
  await listen(server, 0);
  const port = server.address().port;
  await close(server);
  return port;
}

function listen(server, port) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
}

function close(server) {
  return new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
}
