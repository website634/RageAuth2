import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync
} from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { after, before, test } from "node:test";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const execFile = promisify(
  (await import("node:child_process")).execFile
);

const APP_ID = "00000000-0000-4000-8000-000000000001";
const LOADER_VERSION = "2.0.0-lab";
const LICENSE = "v2-test-license";
const CONTEXT_FILE_ID = "00000000-0000-4000-8000-000000000099";
const CONTEXT_FILE_BYTES = Buffer.alloc(300 * 1024, 0x5a);
const CONTEXT_FILE_SHA256 = crypto
  .createHash("sha256")
  .update(CONTEXT_FILE_BYTES)
  .digest("hex");
const deviceKeys = crypto.generateKeyPairSync("ec", {
  namedCurve: "prime256v1"
});
const devicePublicJwk = deviceKeys.publicKey.export({ format: "jwk" });
const DEVICE_KEY_ID = crypto
  .createHash("sha256")
  .update(Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(devicePublicJwk.x, "base64url"),
    Buffer.from(devicePublicJwk.y, "base64url")
  ]))
  .digest("hex");

if (process.env.RAGEAUTH_V2_CPP_INTEROP_EXE) {
  process.env.RAGEAUTH_V2_INTEROP_TEST_HTTP = "1";
  process.env.RAGEAUTH_V2_INTEROP_TEST_LOADER_VERSION = LOADER_VERSION;
}
const FINGERPRINT_COMPONENTS = [
  {
    kind: "device_key_anchor",
    digest: componentDigest(
      "device_key_anchor",
      DEVICE_KEY_ID.toUpperCase()
    ),
    stability: 100
  },
  {
    kind: "smbios_system_uuid",
    digest: componentDigest(
      "smbios_system_uuid",
      "00112233445566778899AABBCCDDEEFF"
    ),
    stability: 100
  },
  {
    kind: "gpu_vendor_uuid",
    digest: componentDigest(
      "gpu_vendor_uuid",
      "GPU-11111111-2222-3333-4444-555555555555"
    ),
    stability: 100
  },
  {
    kind: "gpu_hardware",
    digest: componentDigest(
      "gpu_hardware",
      "PCI-VEN-10DE-DEV-2684-SUBSYS-12345678"
    ),
    stability: 80
  }
].sort((left, right) =>
  left.kind.localeCompare(right.kind) ||
  left.digest.localeCompare(right.digest)
);
const TEST_FINGERPRINT = deriveFingerprint(FINGERPRINT_COMPONENTS);
const MACHINE_ID = TEST_FINGERPRINT.hardwareId;
const GPU_ID = TEST_FINGERPRINT.gpuHardwareId;
const SNAPSHOT = TEST_FINGERPRINT.snapshotDigest;
const HARDWARE_INVENTORY = {
  schema_version: 1,
  consent_version: "privacy-notice-v1",
  items: [
    {
      category: "baseboard",
      instance: "board_0",
      name: "serial_number",
      value: "BOARD-SERIAL-TEST-42",
      identifier: true,
      source: "smbios"
    },
    {
      category: "gpu",
      instance: "gpu_0",
      name: "description",
      value: "Test Display Adapter",
      identifier: false,
      source: "setupapi"
    },
    {
      category: "system",
      instance: "system",
      name: "manufacturer",
      value: "Test Manufacturer",
      identifier: false,
      source: "smbios"
    }
  ]
};
const EXTENDED_HARDWARE_INVENTORY = {
  schema_version: 1,
  consent_version: "privacy-notice-v2",
  items: [
    ...Array.from({ length: 512 }, (_, index) => ({
      category: "application",
      instance: `app_${String(index).padStart(4, "0")}`,
      name: "summary",
      value: [
        `name=Diagnostic Application ${String(index).padStart(4, "0")}`,
        "version=1.2.3",
        "publisher=Example Publisher",
        "scope=machine_x64",
        `padding=${"x".repeat(160)}`
      ].join(" | "),
      identifier: false,
      source: "uninstall_registry"
    })),
    {
      category: "application",
      instance: "summary",
      name: "reported_count",
      value: "512",
      identifier: false,
      source: "uninstall_registry"
    },
    {
      category: "network",
      instance: "adapter_0",
      name: "dns_servers",
      value: "192.0.2.53,2001:db8::53",
      identifier: false,
      source: "ip_helper"
    },
    {
      category: "security",
      instance: "platform",
      name: "tpm_2_0_available",
      value: "true",
      identifier: false,
      source: "tbs"
    },
    {
      category: "time_sync",
      instance: "windows_time",
      name: "configured_and_running",
      value: "true",
      identifier: false,
      source: "service_control"
    }
  ].sort((left, right) => {
    const leftKey = `${left.category}\0${left.instance}\0${left.name}`;
    const rightKey = `${right.category}\0${right.instance}\0${right.name}`;
    return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
  })
};
const ARTIFACT_ID = "cod-lab-payload";
const ARTIFACT_PATH = fileURLToPath(import.meta.url);
const ARTIFACT_BYTES = readFileSync(ARTIFACT_PATH);
const ARTIFACT_SHA256 = crypto
  .createHash("sha256")
  .update(ARTIFACT_BYTES)
  .digest("hex");
const CORE_SESSION = "v2-mock-core-session";
const KEY_ID = "lab-ed25519-1";
const ADMIN_KEY = "a".repeat(64);
const CORE_REQUEST_SIGNING_KEY = crypto.randomBytes(32);
const CORE_RESPONSE_SIGNING_KEY = crypto.randomBytes(32);

const signingKeys = crypto.generateKeyPairSync("ed25519");
const signingPrivateDer = signingKeys.privateKey
  .export({ format: "der", type: "pkcs8" })
  .toString("base64");
const signingPublicJwk = signingKeys.publicKey.export({ format: "jwk" });
let upstreamServer;
let upstreamPort;
let tamperNextCoreResponseSignature = false;
let failNextAppContext = false;
let forceInactiveAppContext = false;
let coreRotationBarrier = null;
let coreHeartbeatCount = 0;
let coreAppContextCount = 0;
let coreLicenseLoginCount = 0;
let coreContextFileMode = "valid";
const coreUserVariables = new Map([["theme", "dark"]]);
const gatewayProcesses = [];

function pythonUtcTimestamp(date = new Date()) {
  return date
    .toISOString()
    .replace(/(\.\d{3})Z$/, (_match, fraction) =>
      `${fraction}000+00:00`
    );
}

before(async () => {
  upstreamServer = http.createServer(async (req, res) => {
    const body = await readBody(req);
    if (req.method === "GET" && req.url === "/api/health") {
      sendJson(res, 200, { ok: true });
      return;
    }
    if (req.method === "POST" && req.url === "/api/integration/auth/login") {
      coreLicenseLoginCount += 1;
      const parsed = JSON.parse(body || "{}");
      if (
        parsed.credentials?.code !== LICENSE ||
        parsed.hardware_id !== MACHINE_ID ||
        parsed.gpu_hardware_id !== GPU_ID
      ) {
        sendCoreJson(req, res, 401, { code: "license_not_found" });
        return;
      }
      sendCoreJson(req, res, 200, { session_token: CORE_SESSION });
      return;
    }

    if (req.method === "GET" && req.url === "/api/integration/app_context") {
      coreAppContextCount += 1;
      if (!bearerToken(req)?.startsWith(CORE_SESSION)) {
        sendCoreJson(req, res, 401, { code: "session_invalid" });
        return;
      }
      if (forceInactiveAppContext) {
        sendCoreJson(req, res, 200, {
          application: { id: APP_ID },
          user: {
            id: "v2-test-user",
            membership: {
              is_active: false,
              is_lifetime: false,
              active_until: null
            }
          }
        });
        return;
      }
      if (failNextAppContext) {
        failNextAppContext = false;
        sendCoreJson(req, res, 503, { code: "temporarily_unavailable" });
        return;
      }
      sendCoreJson(req, res, 200, {
        application: {
          id: APP_ID,
          name: "RageAuth V2 Test",
          variables: [
            { name: "channel", value: "stable" }
          ],
          files: [
            {
              id: CONTEXT_FILE_ID,
              name: "payload",
              mime_type: "application/octet-stream",
              is_encrypted: true
            }
          ]
        },
        user: {
          id: "v2-test-user",
          username: "v2-license-user",
          membership: {
            is_active: true,
            is_lifetime: false,
            active_until: pythonUtcTimestamp(
              new Date(Date.now() + 3_600_000)
            )
          }
        },
        server_time: pythonUtcTimestamp()
      });
      return;
    }

    if (
      req.method === "GET" &&
      req.url ===
        `/api/integration/v2/files/${CONTEXT_FILE_ID}/content`
    ) {
      if (!bearerToken(req)?.startsWith(CORE_SESSION)) {
        sendCoreJson(req, res, 401, { code: "session_invalid" });
        return;
      }
      if (coreContextFileMode === "not_found") {
        sendCoreJson(req, res, 404, { detail: "File not found" });
        return;
      }
      const payload = {
        success: true,
        file_id:
          coreContextFileMode === "file_id_mismatch"
            ? "00000000-0000-4000-8000-000000000098"
            : CONTEXT_FILE_ID,
        name: "payload",
        mime_type: "application/octet-stream",
        size_bytes: CONTEXT_FILE_BYTES.length,
        sha256:
          coreContextFileMode === "hash_mismatch"
            ? "0".repeat(64)
            : CONTEXT_FILE_SHA256,
        data: CONTEXT_FILE_BYTES.toString("base64url")
      };
      if (coreContextFileMode === "extra_field") {
        payload.untrusted = true;
      }
      if (coreContextFileMode === "deactivate_after_read") {
        forceInactiveAppContext = true;
      }
      sendCoreJson(req, res, 200, payload);
      return;
    }

    if (req.method === "GET" && req.url === "/api/integration/user_variables") {
      if (!bearerToken(req)?.startsWith(CORE_SESSION)) {
        sendCoreJson(req, res, 401, { code: "session_invalid" });
        return;
      }
      sendCoreJson(
        req,
        res,
        200,
        [...coreUserVariables.entries()]
          .sort(([left], [right]) => left.localeCompare(right))
          .map(([name, value]) => ({ name, value }))
      );
      return;
    }

    if (
      req.method === "PUT" &&
      req.url?.startsWith("/api/integration/user_variables/")
    ) {
      if (!bearerToken(req)?.startsWith(CORE_SESSION)) {
        sendCoreJson(req, res, 401, { code: "session_invalid" });
        return;
      }
      const name = decodeURIComponent(
        req.url.slice("/api/integration/user_variables/".length)
      );
      const parsed = JSON.parse(body || "{}");
      coreUserVariables.set(name, parsed.value);
      sendCoreJson(req, res, 200, { name, value: parsed.value });
      return;
    }

    if (req.method === "POST" && req.url === "/api/integration/auth/session/rotate") {
      if (!bearerToken(req)?.startsWith(CORE_SESSION)) {
        sendCoreJson(req, res, 401, { code: "session_invalid" });
        return;
      }
      const barrier = coreRotationBarrier;
      if (barrier) {
        barrier.markEntered();
        await barrier.waitForRelease;
        if (coreRotationBarrier === barrier) {
          coreRotationBarrier = null;
        }
      }
      sendCoreJson(req, res, 200, {
        session_token: `${CORE_SESSION}-${crypto.randomUUID()}`
      });
      return;
    }

    if (req.method === "GET" && req.url === "/api/integration/auth/session") {
      if (!bearerToken(req)?.startsWith(CORE_SESSION)) {
        sendCoreJson(req, res, 401, { code: "session_invalid" });
        return;
      }
      coreHeartbeatCount += 1;
      sendCoreJson(req, res, 200, {
        valid: true,
        user: { id: "v2-test-user" },
        server_time: new Date().toISOString()
      });
      return;
    }

    if (req.method === "POST" && req.url === "/api/integration/auth/presence/offline") {
      sendCoreJson(req, res, 200, { success: true });
      return;
    }
    sendJson(res, 404, { code: "not_found" });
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

test("v2 auth-swap and emulation resistance backtest", async (context) => {
  const gateway = await startGateway();
  await context.test("public configuration is authenticated and contains no private credentials", async () => {
    const path = "/admin/v2/public-configuration";
    const denied = await fetch(`${gateway.url}${path}`);
    assert.equal(denied.status, 401);
    const response = await adminGet(gateway.url, path);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("cache-control"), "no-store");
    const body = await response.json();
    assert.deepEqual(Object.keys(body).sort(), ["success", "application_id", "signing_key_id", "server_public_key", "allowed_loader_versions"].sort());
    assert.equal(body.application_id, APP_ID);
    assert.equal(body.signing_key_id, KEY_ID);
    assert.equal(body.server_public_key, signingPublicJwk.x);
    assert.ok(body.allowed_loader_versions.includes(LOADER_VERSION));
  });

  await context.test("readiness probes all configured v2 dependencies", async () => {
    const response = await fetch(`${gateway.url}/health/ready`);
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), {
      ok: true,
      status: "ready"
    });
  });

  await context.test("signed grant is bound to client, application, device, and loader", async () => {
    const login = await loginV2(gateway.url);
    assert.equal(login.response.status, 200);
    assert.equal(login.payload.type, "login_grant");
    assert.equal(login.payload.application_id, APP_ID);
    assert.equal(
      login.payload.session_binding,
      crypto
        .createHash("sha256")
        .update(
          `rageauth-v2/session-binding/v1\n${login.payload.session}`,
          "utf8"
        )
        .digest("hex")
    );
    assert.equal(login.payload.client_nonce, login.clientNonce);
    assert.equal(login.payload.client_public_key, login.clientPublicJwk.x);
    assert.equal(login.payload.hardware_id, MACHINE_ID);
    assert.equal(login.payload.gpu_hardware_id, GPU_ID);
    assert.equal(login.payload.device_snapshot_digest, SNAPSHOT);
    assert.equal(login.payload.device_key_id, login.deviceIdentity.key_id);
    assert.equal(login.payload.challenge_id, login.challengePayload.challenge_id);
    assert.equal(login.payload.loader_version, LOADER_VERSION);
    assert.ok(login.payload.expires_at > login.payload.issued_at);

    assert.throws(
      () => validateGrant(login.grant, { ...login, clientNonce: random32() }),
      /client nonce/
    );
    assert.throws(
      () => validateGrant(login.grant, { ...login, expectedApplicationId: crypto.randomUUID() }),
      /application/
    );
  });

  await context.test("pre-authentication traffic hides credentials and device evidence", async () => {
    const prepared = await prepareLogin(
      gateway.url,
      createClientMaterial()
    );
    const serializedRequest = JSON.stringify(prepared.loginBody);
    for (const sensitiveValue of [
      LICENSE,
      MACHINE_ID,
      GPU_ID,
      SNAPSHOT,
      prepared.loginPayload.device_key.signature,
      ...FINGERPRINT_COMPONENTS.map((component) => component.digest)
    ]) {
      assert.ok(
        !serializedRequest.includes(sensitiveValue),
        "sensitive login material appeared outside the pre-auth envelope"
      );
    }
    for (const forbiddenField of [
      "hardware_id",
      "gpu_hardware_id",
      "device_snapshot_digest",
      "components_digest"
    ]) {
      assert.ok(
        !Object.hasOwn(prepared.challengePayload, forbiddenField),
        `${forbiddenField} leaked through the signed bootstrap challenge`
      );
    }

    const response = await postJson(
      `${gateway.url}/v2/auth/login`,
      prepared.loginBody
    );
    assert.equal(response.status, 200);
    assert.equal(
      response.headers.get("x-preauth-payload"),
      "encrypted-v2"
    );
    const rawResponse = await response.text();
    const decrypted = decryptPreAuthTestPayload({
      envelope: JSON.parse(rawResponse),
      key: prepared.preAuthKey,
      challenge: prepared.challenge,
      challengeId: prepared.challengePayload.challenge_id,
      direction: "response"
    });
    prepared.preAuthKey.fill(0);
    assert.equal(decrypted.success, true);
    assert.equal(decrypted.membership.is_active, true);
    assert.equal(decrypted.membership.is_lifetime, false);
    assert.match(decrypted.membership.active_until, /Z$/);
    assert.ok(decrypted.membership.remaining_seconds > 0);
    assert.ok(!rawResponse.includes(decrypted.grant));
    assert.ok(!rawResponse.includes(decrypted.membership.active_until));
  });

  await context.test("authenticated context parity stays encrypted and session bound", async () => {
    const login = await loginV2(gateway.url);
    const proofKey = deriveProofKey(login);
    const request = secureRequest(
      "/v2/protected/context",
      deviceBody(),
      login.payload.session,
      proofKey
    );
    const response = await sendSecure(
      gateway.url,
      request,
      login.payload.session,
      proofKey
    );
    assert.equal(response.status, 200);
    assert.equal(response.body.application.id, APP_ID);
    assert.equal(response.body.application.variables[0].name, "channel");
    assert.equal(response.body.application.variables[0].value, "stable");
    assert.equal(response.body.application.files[0].is_encrypted, true);
    assert.equal(response.body.user.username, "v2-license-user");
    assert.equal(response.body.user.membership.is_active, true);
    assert.match(response.body.user.membership.active_until, /Z$/);
    assert.match(response.body.server_time, /Z$/);
  });

  await context.test("File ID downloads are encrypted, signed, scoped, and revalidated", async () => {
    const login = await loginV2(gateway.url);
    const proofKey = deriveProofKey(login);
    const request = secureRequest(
      "/v2/protected/files/download",
      { ...deviceBody(), file_id: CONTEXT_FILE_ID },
      login.payload.session,
      proofKey
    );
    const response = await sendSecure(
      gateway.url,
      request,
      login.payload.session,
      proofKey
    );
    assert.equal(response.status, 200);
    assert.equal(response.encrypted, true);
    assert.equal(response.body.file_id, CONTEXT_FILE_ID);
    assert.equal(response.body.size_bytes, CONTEXT_FILE_BYTES.length);
    assert.equal(response.body.sha256, CONTEXT_FILE_SHA256);
    assert.deepEqual(
      Buffer.from(response.body.data, "base64url"),
      CONTEXT_FILE_BYTES
    );
    const manifest = validateCompactSignature(
      response.body.manifest,
      signingKeys.publicKey
    );
    assert.deepEqual(Object.keys(manifest).sort(), [
      "application_id",
      "expires_at",
      "file_id",
      "file_name",
      "file_sha256",
      "file_size",
      "issued_at",
      "key_id",
      "mime_type",
      "session_binding",
      "type",
      "version"
    ]);
    assert.equal(manifest.type, "context_file_manifest");
    assert.equal(manifest.application_id, APP_ID);
    assert.equal(manifest.file_id, CONTEXT_FILE_ID);
    assert.equal(manifest.file_sha256, CONTEXT_FILE_SHA256);
    assert.equal(manifest.file_size, CONTEXT_FILE_BYTES.length);
    assert.equal(manifest.session_binding, login.payload.session_binding);

    const unknownId = crypto.randomUUID();
    const unknownRequest = secureRequest(
      "/v2/protected/files/download",
      { ...deviceBody(), file_id: unknownId },
      login.payload.session,
      proofKey
    );
    const unknown = await sendSecure(
      gateway.url,
      unknownRequest,
      login.payload.session,
      proofKey
    );
    assert.equal(unknown.status, 404);
    assert.equal(unknown.body.code, "context_file_not_found");

    for (const rejectedMode of [
      "file_id_mismatch",
      "hash_mismatch",
      "extra_field"
    ]) {
      coreContextFileMode = rejectedMode;
      const rejectedRequest = secureRequest(
        "/v2/protected/files/download",
        { ...deviceBody(), file_id: CONTEXT_FILE_ID },
        login.payload.session,
        proofKey
      );
      const rejected = await sendSecure(
        gateway.url,
        rejectedRequest,
        login.payload.session,
        proofKey
      );
      assert.equal(rejected.status, 502, rejectedMode);
    }

    coreContextFileMode = "deactivate_after_read";
    const inactiveRequest = secureRequest(
      "/v2/protected/files/download",
      { ...deviceBody(), file_id: CONTEXT_FILE_ID },
      login.payload.session,
      proofKey
    );
    const inactive = await sendSecure(
      gateway.url,
      inactiveRequest,
      login.payload.session,
      proofKey
    );
    assert.equal(inactive.status, 403);
    coreContextFileMode = "valid";
    forceInactiveAppContext = false;
  });

  await context.test("user variables remain encrypted, session bound, and replay protected", async () => {
    const login = await loginV2(gateway.url);
    const proofKey = deriveProofKey(login);
    const value = "user-variable-secret-value";
    const setRequest = secureRequest(
      "/v2/protected/user-variables/set",
      { ...deviceBody(), name: "session_preference", value },
      login.payload.session,
      proofKey
    );
    const setResponse = await sendSecure(
      gateway.url,
      setRequest,
      login.payload.session,
      proofKey
    );
    assert.equal(setResponse.status, 200);
    assert.equal(setResponse.encrypted, true);
    assert.equal(setResponse.body.variable.value, value);
    assert.ok(!setResponse.raw.includes(value));

    const replay = await fetch(
      `${gateway.url}${setRequest.path}`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${login.payload.session}`,
          ...setRequest.headers
        },
        body: setRequest.body
      }
    );
    assert.equal(replay.status, 401);

    const listRequest = secureRequest(
      "/v2/protected/user-variables/list",
      deviceBody(),
      login.payload.session,
      proofKey
    );
    const listed = await sendSecure(
      gateway.url,
      listRequest,
      login.payload.session,
      proofKey
    );
    assert.equal(listed.status, 200);
    assert.equal(listed.encrypted, true);
    assert.equal(
      listed.body.variables.find((item) => item.name === "session_preference")?.value,
      value
    );
    assert.ok(!listed.raw.includes(value));
  });

  await context.test("raw hardware inventory is encrypted, bounded, and admin audited", async () => {
    const inventoryGateway = await startGateway({
      V2_HARDWARE_INVENTORY_MODE: "optional",
      V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64:
        crypto.randomBytes(32).toString("base64")
    });
    const prepared = await prepareLogin(
      inventoryGateway.url,
      createClientMaterial()
    );
    prepared.loginPayload.hardware_inventory =
      structuredClone(HARDWARE_INVENTORY);
    reencryptPreparedLogin(prepared);
    const wire = JSON.stringify(prepared.loginBody);
    assert.ok(!wire.includes("BOARD-SERIAL-TEST-42"));
    assert.ok(!wire.includes("Test Manufacturer"));

    const loginResponse = await postJson(
      `${inventoryGateway.url}/v2/auth/login`,
      prepared.loginBody
    );
    assert.equal(loginResponse.status, 200);
    const encryptedLoginResponse = await loginResponse.json();
    const decryptedLoginResponse = decryptPreAuthTestPayload({
      envelope: encryptedLoginResponse,
      key: prepared.preAuthKey,
      challenge: prepared.challenge,
      challengeId: prepared.challengePayload.challenge_id,
      direction: "response",
      statusCode: 200
    });
    prepared.preAuthKey.fill(0);
    assert.equal(decryptedLoginResponse.success, true);

    const inventoryPath =
      "/admin/v2/hardware-inventory/v2-test-user";
    const unauthorized = await fetch(
      `${inventoryGateway.url}${inventoryPath}`
    );
    assert.equal(unauthorized.status, 401);

    const revealed = await adminGet(
      inventoryGateway.url,
      inventoryPath
    );
    assert.equal(revealed.status, 200);
    const revealedBody = await revealed.json();
    assert.equal(revealedBody.success, true);
    assert.equal(revealedBody.inventory.item_count, 3);
    assert.equal(revealedBody.inventory.collection_profile, "hardware");
    assert.equal(
      revealedBody.inventory.items[0].value,
      "BOARD-SERIAL-TEST-42"
    );
    assert.match(
      revealedBody.inventory.inventory_digest,
      /^[0-9a-f]{64}$/
    );

    await new Promise((resolve) => setTimeout(resolve, 50));
    const events = await adminGet(
      inventoryGateway.url,
      "/admin/security-events?limit=100&minutes=60"
    );
    assert.equal(events.status, 200);
    const serializedEvents = JSON.stringify(await events.json());
    assert.ok(!serializedEvents.includes("BOARD-SERIAL-TEST-42"));
    assert.ok(serializedEvents.includes("v2_hardware_inventory_viewed"));

    const removed = await adminDelete(
      inventoryGateway.url,
      inventoryPath
    );
    assert.equal(removed.status, 200);
    assert.equal((await removed.json()).removed, true);
    const afterDelete = await adminGet(
      inventoryGateway.url,
      inventoryPath
    );
    assert.equal(afterDelete.status, 404);
  });

  await context.test(
    "extended telemetry remains bounded, encrypted, retained, and absent from logs",
    async () => {
      const inventoryGateway = await startGateway({
        V2_HARDWARE_INVENTORY_MODE: "optional",
        V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64:
          crypto.randomBytes(32).toString("base64")
      });
      const prepared = await prepareLogin(
        inventoryGateway.url,
        createClientMaterial()
      );
      prepared.loginPayload.hardware_inventory =
        structuredClone(EXTENDED_HARDWARE_INVENTORY);
      reencryptPreparedLogin(prepared);
      const wire = JSON.stringify(prepared.loginBody);
      assert.ok(wire.length > 128 * 1024);
      assert.ok(!wire.includes("Diagnostic Application 0000"));
      assert.ok(!wire.includes("192.0.2.53"));

      const loginResponse = await postJson(
        `${inventoryGateway.url}/v2/auth/login`,
        prepared.loginBody
      );
      assert.equal(loginResponse.status, 200);
      const decryptedLoginResponse = decryptPreAuthTestPayload({
        envelope: await loginResponse.json(),
        key: prepared.preAuthKey,
        challenge: prepared.challenge,
        challengeId: prepared.challengePayload.challenge_id,
        direction: "response",
        statusCode: 200
      });
      prepared.preAuthKey.fill(0);
      assert.equal(decryptedLoginResponse.success, true);

      const inventoryPath =
        "/admin/v2/hardware-inventory/v2-test-user";
      const revealed = await adminGet(
        inventoryGateway.url,
        inventoryPath
      );
      assert.equal(revealed.status, 200);
      const revealedBody = await revealed.json();
      assert.equal(
        revealedBody.inventory.item_count,
        EXTENDED_HARDWARE_INVENTORY.items.length
      );
      assert.equal(
        revealedBody.inventory.consent_version,
        "privacy-notice-v2"
      );
      assert.equal(
        revealedBody.inventory.collection_profile,
        "extended"
      );
      assert.equal(
        revealedBody.inventory.category_counts.application,
        513
      );
      assert.ok(
        revealedBody.inventory.items.some(
          (item) =>
            item.category === "application" &&
            item.value.includes("Diagnostic Application 0000")
        )
      );
      assert.ok(
        revealedBody.inventory.items.some(
          (item) =>
            item.category === "network" &&
            item.name === "dns_servers" &&
            item.value === "192.0.2.53,2001:db8::53"
        )
      );

      await new Promise((resolve) => setTimeout(resolve, 50));
      const events = await adminGet(
        inventoryGateway.url,
        "/admin/security-events?limit=100&minutes=60"
      );
      assert.equal(events.status, 200);
      const serializedEvents = JSON.stringify(await events.json());
      assert.ok(!serializedEvents.includes("Diagnostic Application"));
      assert.ok(!serializedEvents.includes("192.0.2.53"));
      assert.ok(serializedEvents.includes("v2_hardware_inventory_viewed"));

      const removed = await adminDelete(
        inventoryGateway.url,
        inventoryPath
      );
      assert.equal(removed.status, 200);
      assert.equal((await removed.json()).removed, true);
    }
  );

  await context.test(
    "extended telemetry rejects item-count and aggregate-value exhaustion",
    async () => {
      const boundedGateway = await startGateway({
        V2_HARDWARE_INVENTORY_MODE: "optional",
        V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64:
          crypto.randomBytes(32).toString("base64")
      });
      for (const testCase of [
        {
          count: 897,
          value: "x"
        },
        {
          count: 513,
          value: "y".repeat(512)
        }
      ]) {
        const prepared = await prepareLogin(
          boundedGateway.url,
          createClientMaterial()
        );
        prepared.loginPayload.hardware_inventory = {
          schema_version: 1,
          consent_version: "privacy-notice-v2",
          items: Array.from(
            { length: testCase.count },
            (_, index) => ({
              category: "application",
              instance: `app_${String(index).padStart(4, "0")}`,
              name: "summary",
              value: testCase.value,
              identifier: false,
              source: "uninstall_registry"
            })
          )
        };
        reencryptPreparedLogin(prepared);
        const rejected = await postJson(
          `${boundedGateway.url}/v2/auth/login`,
          prepared.loginBody
        );
        prepared.preAuthKey.fill(0);
        assert.equal(rejected.status, 400);
        assert.equal((await rejected.json()).code, "invalid_request");
      }
      const ready = await fetch(`${boundedGateway.url}/health/ready`);
      assert.equal(ready.status, 200);
    }
  );

  await context.test("pre-authentication envelopes reject tampering and cross-challenge replay", async () => {
    const tampered = await prepareLogin(
      gateway.url,
      createClientMaterial()
    );
    const tag = Buffer.from(
      tampered.loginBody.envelope.tag,
      "base64url"
    );
    tag[0] ^= 0x80;
    tampered.loginBody.envelope.tag = tag.toString("base64url");
    tag.fill(0);
    const rejected = await postJson(
      `${gateway.url}/v2/auth/login`,
      tampered.loginBody
    );
    assert.equal(rejected.status, 401);
    assert.equal((await rejected.json()).code, "preauth_payload_invalid");
    const consumedReplay = await postJson(
      `${gateway.url}/v2/auth/login`,
      reencryptPreparedLogin(tampered)
    );
    assert.equal(consumedReplay.status, 401);
    assert.equal(
      (await consumedReplay.json()).code,
      "login_challenge_invalid"
    );

    const owner = await prepareLogin(
      gateway.url,
      createClientMaterial()
    );
    const other = await prepareLogin(
      gateway.url,
      createClientMaterial()
    );
    const swapped = await postJson(`${gateway.url}/v2/auth/login`, {
      challenge: other.challenge,
      envelope: owner.loginBody.envelope
    });
    assert.equal(swapped.status, 401);
    assert.equal((await swapped.json()).code, "preauth_payload_invalid");
    const ownerResponse = await postJson(
      `${gateway.url}/v2/auth/login`,
      owner.loginBody
    );
    assert.equal(ownerResponse.status, 200);
    const otherReplay = await postJson(
      `${gateway.url}/v2/auth/login`,
      other.loginBody
    );
    assert.equal(otherReplay.status, 401);
    assert.equal(
      (await otherReplay.json()).code,
      "login_challenge_invalid"
    );
  });

  await context.test("a fake gateway cannot forge the trusted login grant", async () => {
    const login = await loginV2(gateway.url);
    const attacker = crypto.generateKeyPairSync("ed25519");
    const parts = login.grant.split(".");
    const forgedSignature = crypto
      .sign(
        null,
        Buffer.from(`rageauth-v2\n${parts[1]}\n${parts[2]}`, "utf8"),
        attacker.privateKey
      )
      .toString("base64url");
    const forged = [parts[0], parts[1], parts[2], forgedSignature].join(".");
    assert.throws(() => validateGrant(forged, login), /signature/);

    const payload = JSON.parse(Buffer.from(parts[2], "base64url").toString("utf8"));
    payload.expires_at += 3600;
    const tamperedPayload = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
    const tampered = [parts[0], parts[1], tamperedPayload, parts[3]].join(".");
    assert.throws(() => validateGrant(tampered, login), /signature/);
  });

  await context.test("tampered core responses are rejected before use", async () => {
    const isolatedGateway = await startGateway();
    const prepared = await prepareLogin(
      isolatedGateway.url,
      createClientMaterial()
    );
    tamperNextCoreResponseSignature = true;
    const response = await postJson(
      `${isolatedGateway.url}/v2/auth/login`,
      prepared.loginBody
    );
    assert.equal(response.status, 502);
    assert.equal(
      (await response.json()).code,
      "upstream_response_signature_invalid"
    );
  });

  await context.test("derived session rejects missing, stolen, and replayed proofs", async () => {
    const login = await loginV2(gateway.url);
    const proofKey = deriveProofKey(login);
    const unsigned = await postJson(
      `${gateway.url}/v2/auth/session`,
      deviceBody(),
      { authorization: `Bearer ${login.payload.session}` }
    );
    assert.equal(unsigned.status, 401);
    assert.equal((await unsigned.json()).code, "session_signature_missing");

    const wrongProof = random32();
    const wrongRequest = secureRequest(
      "/v2/auth/session",
      deviceBody(),
      login.payload.session,
      wrongProof
    );
    const rejected = await sendSecure(
      gateway.url,
      wrongRequest,
      login.payload.session,
      wrongProof
    );
    assert.equal(rejected.status, 401);
    assert.equal(rejected.body.code, "session_signature_invalid");

    const request = secureRequest(
      "/v2/auth/session",
      deviceBody(),
      login.payload.session,
      proofKey
    );
    const accepted = await sendSecure(
      gateway.url,
      request,
      login.payload.session,
      proofKey
    );
    assert.equal(accepted.status, 200);
    assert.equal(accepted.body.success, true);

    const replayed = await sendSecure(
      gateway.url,
      request,
      login.payload.session,
      proofKey
    );
    assert.equal(replayed.status, 401);
    assert.equal(replayed.body.code, "session_nonce_replayed");
  });

  await context.test("new logins evict only the oldest session at the configured cap", async () => {
    const isolatedGateway = await startGateway({
      MAX_CONCURRENT_SESSIONS_PER_USER: "2"
    });
    const first = await loginV2(isolatedGateway.url);
    const second = await loginV2(isolatedGateway.url);
    const third = await loginV2(isolatedGateway.url);

    const firstProof = deriveProofKey(first);
    const firstRequest = secureRequest(
      "/v2/auth/session",
      deviceBody(),
      first.payload.session,
      firstProof
    );
    const evicted = await sendSecure(
      isolatedGateway.url,
      firstRequest,
      first.payload.session,
      firstProof
    );
    assert.equal(evicted.status, 401);
    assert.equal(evicted.body.code, "session_invalid");

    for (const active of [second, third]) {
      const proofKey = deriveProofKey(active);
      const request = secureRequest(
        "/v2/auth/session",
        deviceBody(),
        active.payload.session,
        proofKey
      );
      const accepted = await sendSecure(
        isolatedGateway.url,
        request,
        active.payload.session,
        proofKey
      );
      assert.equal(accepted.status, 200);
      assert.equal(accepted.body.success, true);
    }
  });

  await context.test("encrypted responses are padded and bound to one request nonce", async () => {
    const login = await loginV2(gateway.url);
    const proofKey = deriveProofKey(login);
    const request = secureRequest(
      "/v2/auth/session",
      deviceBody(),
      login.payload.session,
      proofKey
    );
    const response = await fetch(`${gateway.url}${request.path}`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${login.payload.session}`,
        ...request.headers
      },
      body: request.body
    });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("x-session-payload"), "encrypted-v2");
    const envelope = await response.json();
    const plaintext = decryptEnvelope(
      request.path,
      envelope,
      login.payload.session,
      proofKey,
      request.nonce,
      "response",
      response.status
    );
    const wrapped = JSON.parse(plaintext);
    assert.equal(wrapped.version, 2);
    assert.equal(wrapped.request_nonce, request.nonce);
    assert.ok(wrapped.padding.length >= 16);
    assert.equal(wrapped.payload.success, true);
    assert.throws(
      () => decryptEnvelope(
        request.path,
        envelope,
        login.payload.session,
        proofKey,
        request.nonce,
        "response",
        response.status + 1
      )
    );

    const otherNonce = crypto.randomBytes(24).toString("base64url");
    assert.throws(
      () => decryptEnvelope(
        request.path,
        envelope,
        login.payload.session,
        proofKey,
        otherNonce,
        "response",
        response.status
      )
    );
  });

  await context.test("session envelopes and timestamps require one canonical representation", async () => {
    const login = await loginV2(gateway.url);
    const proofKey = deriveProofKey(login);
    const extraFieldRequest = secureRequest(
      "/v2/auth/session",
      deviceBody(),
      login.payload.session,
      proofKey
    );
    const envelope = JSON.parse(extraFieldRequest.body);
    envelope.unexpected = "must-be-rejected";
    const body = JSON.stringify(envelope);
    const timestamp = extraFieldRequest.headers["x-session-timestamp"];
    const headers = {
      "content-type": "application/json",
      "x-session-payload": "encrypted-v2",
      ...signedHeaders(
        extraFieldRequest.path,
        body,
        login.payload.session,
        proofKey,
        timestamp,
        extraFieldRequest.nonce
      )
    };
    const extraFieldResponse = await fetch(
      `${gateway.url}${extraFieldRequest.path}`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${login.payload.session}`,
          ...headers
        },
        body
      }
    );
    assert.equal(extraFieldResponse.status, 401);
    assert.equal(
      (await extraFieldResponse.json()).code,
      "session_payload_invalid"
    );

    const nonCanonicalTimestampRequest = secureRequest(
      "/v2/auth/session",
      deviceBody(),
      login.payload.session,
      proofKey
    );
    const nonCanonicalTimestamp =
      `${Math.floor(Date.now() / 1000)}.0`;
    const timestampResponse = await fetch(
      `${gateway.url}${nonCanonicalTimestampRequest.path}`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${login.payload.session}`,
          "content-type": "application/json",
          "x-session-payload": "encrypted-v2",
          ...signedHeaders(
            nonCanonicalTimestampRequest.path,
            nonCanonicalTimestampRequest.body,
            login.payload.session,
            proofKey,
            nonCanonicalTimestamp,
            nonCanonicalTimestampRequest.nonce
          )
        },
        body: nonCanonicalTimestampRequest.body
      }
    );
    assert.equal(timestampResponse.status, 401);
    assert.equal(
      (await timestampResponse.json()).code,
      "session_signature_missing"
    );
  });

  await context.test("v2 mode exposes no legacy authentication downgrade", async () => {
    for (const path of [
      "/auth/login",
      "/auth/session",
      "/loader/status",
      "/protected/action",
      "/presence/heartbeat"
    ]) {
      const response = await postJson(`${gateway.url}${path}`, {});
      assert.equal(response.status, 404, path);
    }
  });

  await context.test("oversized hardware identifiers are rejected without a server error", async () => {
    const response = await postJson(`${gateway.url}/v2/auth/login`, {
      hardware_id: "x".repeat(3000)
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).code, "invalid_request");
  });

  await context.test("only the encrypted login route receives the larger bounded body budget", async () => {
    const largeEnvelopeResponse = await postJson(
      `${gateway.url}/v2/auth/login`,
      {
        challenge: `rageauth-v2.${"A".repeat(128)}`,
        envelope: {
          enc: "v2-preauth",
          alg: "aes-256-gcm",
          iv: "A".repeat(16),
          ciphertext: "A".repeat(900 * 1024),
          tag: "A".repeat(22)
        }
      }
    );
    assert.equal(largeEnvelopeResponse.status, 401);
    assert.equal(
      (await largeEnvelopeResponse.json()).code,
      "login_challenge_invalid"
    );

    const standardRouteResponse = await postJson(
      `${gateway.url}/v2/auth/challenge`,
      {
        padding: "A".repeat(32 * 1024)
      }
    );
    assert.equal(standardRouteResponse.status, 413);
    assert.equal(
      (await standardRouteResponse.json()).code,
      "request_too_large"
    );
  });

  await context.test("compressed request bodies fail closed without a server error", async () => {
    const response = await fetch(`${gateway.url}/v2/auth/challenge`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "content-encoding": "gzip"
      },
      body: gzipSync(Buffer.from("{}", "utf8"))
    });
    assert.equal(response.status, 415);
    assert.equal(
      (await response.json()).code,
      "unsupported_content_encoding"
    );
  });

  await context.test("device and application substitutions fail closed", async () => {
    const wrongApplication = await postJson(`${gateway.url}/v2/auth/challenge`, {
      ...challengeBody(createClientMaterial()),
      application_id: crypto.randomUUID()
    });
    assert.equal(wrongApplication.status, 401);
    assert.equal((await wrongApplication.json()).code, "application_mismatch");

    const missingGpuAnchor = await prepareLogin(
      gateway.url,
      createClientMaterial()
    );
    missingGpuAnchor.loginPayload.components = [
      {
        kind: "smbios_system_uuid",
        digest: "a".repeat(64),
        stability: 100
      },
      {
        kind: "gpu_description",
        digest: "b".repeat(64),
        stability: 15
      }
    ];
    const missingGpuAnchorResponse = await postJson(
      `${gateway.url}/v2/auth/login`,
      reencryptPreparedLogin(missingGpuAnchor)
    );
    assert.equal(missingGpuAnchorResponse.status, 403);
    assert.equal(
      (await missingGpuAnchorResponse.json()).code,
      "physical_gpu_anchor_required"
    );

    const forgedFingerprint = await prepareLogin(
      gateway.url,
      createClientMaterial()
    );
    forgedFingerprint.loginPayload.hardware_id = `hw2_${"4".repeat(64)}`;
    const forgedFingerprintLoginResponse = await postJson(
      `${gateway.url}/v2/auth/login`,
      reencryptPreparedLogin(forgedFingerprint)
    );
    assert.equal(forgedFingerprintLoginResponse.status, 401);
    assert.equal(
      (await forgedFingerprintLoginResponse.json()).code,
      "device_fingerprint_invalid"
    );

    const duplicateComponents = await prepareLogin(
      gateway.url,
      createClientMaterial()
    );
    duplicateComponents.loginPayload.components.push({
      ...duplicateComponents.loginPayload.components[0]
    });
    const duplicateFingerprint = await postJson(
      `${gateway.url}/v2/auth/login`,
      reencryptPreparedLogin(duplicateComponents)
    );
    assert.equal(duplicateFingerprint.status, 401);
    assert.equal(
      (await duplicateFingerprint.json()).code,
      "device_fingerprint_invalid"
    );

    const missingDeviceAnchor = await prepareLogin(
      gateway.url,
      createClientMaterial()
    );
    missingDeviceAnchor.loginPayload.components =
      missingDeviceAnchor.loginPayload.components.filter(
        (component) => component.kind !== "device_key_anchor"
      );
    const withoutDeviceAnchor = deriveFingerprint(
      missingDeviceAnchor.loginPayload.components
    );
    missingDeviceAnchor.loginPayload.hardware_id =
      withoutDeviceAnchor.hardwareId;
    missingDeviceAnchor.loginPayload.gpu_hardware_id =
      withoutDeviceAnchor.gpuHardwareId;
    missingDeviceAnchor.loginPayload.device_snapshot_digest =
      withoutDeviceAnchor.snapshotDigest;
    const missingDeviceAnchorResponse = await postJson(
      `${gateway.url}/v2/auth/login`,
      reencryptPreparedLogin(missingDeviceAnchor)
    );
    assert.equal(missingDeviceAnchorResponse.status, 401);
    assert.equal(
      (await missingDeviceAnchorResponse.json()).code,
      "device_key_anchor_invalid"
    );

    const substitutedDeviceAnchor = await prepareLogin(
      gateway.url,
      createClientMaterial()
    );
    substitutedDeviceAnchor.loginPayload.components =
      substitutedDeviceAnchor.loginPayload.components.map((component) =>
        component.kind === "device_key_anchor"
          ? {
              ...component,
              digest: componentDigest(
                "device_key_anchor",
                "f".repeat(64).toUpperCase()
              )
            }
          : component
      );
    const withSubstitutedAnchor = deriveFingerprint(
      substitutedDeviceAnchor.loginPayload.components
    );
    substitutedDeviceAnchor.loginPayload.hardware_id =
      withSubstitutedAnchor.hardwareId;
    substitutedDeviceAnchor.loginPayload.gpu_hardware_id =
      withSubstitutedAnchor.gpuHardwareId;
    substitutedDeviceAnchor.loginPayload.device_snapshot_digest =
      withSubstitutedAnchor.snapshotDigest;
    const substitutedDeviceAnchorResponse = await postJson(
      `${gateway.url}/v2/auth/login`,
      reencryptPreparedLogin(substitutedDeviceAnchor)
    );
    assert.equal(substitutedDeviceAnchorResponse.status, 401);
    assert.equal(
      (await substitutedDeviceAnchorResponse.json()).code,
      "device_key_anchor_invalid"
    );

    const lowOrderClient = createClientMaterial();
    lowOrderClient.clientPublicJwk.x = Buffer.alloc(32).toString("base64url");
    const invalidClientKey = await postJson(
      `${gateway.url}/v2/auth/challenge`,
      challengeBody(lowOrderClient)
    );
    assert.equal(invalidClientKey.status, 401);
    assert.equal((await invalidClientKey.json()).code, "client_key_invalid");
  });

  await context.test("malformed v2 input fails closed without server errors", async () => {
    const signedErrorRequest = "{}";
    const signedErrorResponse = await fetch(
      `${gateway.url}/v2/auth/challenge`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: signedErrorRequest
      }
    );
    assert.equal(signedErrorResponse.status, 400);
    const signedErrorBody = await signedErrorResponse.json();
    const errorProof = validateCompactSignature(
      signedErrorBody.error_proof,
      signingKeys.publicKey
    );
    assert.equal(errorProof.type, "error_response");
    assert.equal(errorProof.application_id, APP_ID);
    assert.equal(errorProof.method, "POST");
    assert.equal(errorProof.path, "/v2/auth/challenge");
    assert.equal(errorProof.status_code, 400);
    assert.equal(
      errorProof.request_body_sha256,
      crypto
        .createHash("sha256")
        .update(signedErrorRequest, "utf8")
        .digest("hex")
    );
    assert.equal(errorProof.request_nonce, "");
    assert.equal(errorProof.code, signedErrorBody.code);
    assert.equal(errorProof.error, signedErrorBody.error);

    const malformed = [
      null,
      [],
      {},
      { application_id: APP_ID },
      {
        ...challengeBody(createClientMaterial()),
        components: "not-an-array"
      },
      {
        ...challengeBody(createClientMaterial()),
        hardware_id: `hw2_${"g".repeat(64)}`
      },
      {
        ...challengeBody(createClientMaterial()),
        device_key: {
          algorithm: "ecdsa-p256-sha256",
          key_id: "0".repeat(64),
          x: "A".repeat(43),
          y: "A".repeat(43),
          storage: "hardware"
        }
      },
      {
        ...challengeBody(createClientMaterial()),
        unexpected_authorization: "must-be-rejected"
      }
    ];

    for (const body of malformed) {
      const response = await postJson(`${gateway.url}/v2/auth/challenge`, body);
      assert.ok(
        response.status >= 400 && response.status < 500,
        `malformed challenge returned ${response.status}`
      );
    }

    const invalidLogins = [
      {},
      { challenge: "rageauth-v2.invalid" },
      {
        ...challengeBody(createClientMaterial()),
        license: "invalid-license",
        challenge: `rageauth-v2.${"A".repeat(100)}`,
        device_key: {
          algorithm: "ecdsa-p256-sha256",
          key_id: "0".repeat(64),
          x: "A".repeat(43),
          y: "A".repeat(43),
          storage: "software",
          signature: "A".repeat(86)
        }
      }
    ];
    for (const body of invalidLogins) {
      const response = await postJson(`${gateway.url}/v2/auth/login`, body);
      assert.ok(
        response.status >= 400 && response.status < 500,
        `malformed login returned ${response.status}`
      );
    }

    const login = await loginV2(gateway.url);
    const proofKey = deriveProofKey(login);
    const extraField = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/auth/session",
        {
          ...deviceBody(),
          ignored_if_not_strict: true
        },
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey
    );
    assert.equal(extraField.status, 400);
    assert.equal(
      extraField.body.code,
      "session_payload_schema_invalid"
    );
  });

  await context.test("deterministic HTTP mutation corpus fails closed and preserves readiness", async () => {
    const fuzzGateway = await startGateway({
      V2_LOGIN_CHALLENGE_RATE_LIMIT: "1000",
      SESSION_RATE_LIMIT: "5000"
    });
    const seed = challengeBody(createClientMaterial());
    const malformedBodies = Array.from(
      { length: 256 },
      (_, index) => mutateChallengeBody(seed, index)
    );

    await runWithConcurrency(
      malformedBodies,
      24,
      async (body, index) => {
        const response = await postJson(
          `${fuzzGateway.url}/v2/auth/challenge`,
          body,
          { "x-fuzz-case": String(index) }
        );
        assert.ok(
          response.status >= 400 && response.status < 500,
          `mutation ${index} returned ${response.status}`
        );
        const text = await response.text();
        assert.ok(
          Buffer.byteLength(text, "utf8") <= 16 * 1024,
          `mutation ${index} returned an oversized error`
        );
        assert.doesNotMatch(
          text,
          /node_modules|[A-Za-z]:\\|\/dist\/|\"stack\"/i
        );
        const parsed = JSON.parse(text);
        assert.equal(typeof parsed.code, "string");
      }
    );

    const rawBodies = [
      "",
      "{",
      "[",
      "{\"a\":}",
      "{\"a\":1,}",
      "{\"__proto__\":{\"polluted\":true}}",
      `{"components":${"[".repeat(300)}0${"]".repeat(300)}}`,
      `"${"x".repeat(17 * 1024)}"`
    ];
    await runWithConcurrency(rawBodies, 8, async (body, index) => {
      const response = await fetch(
        `${fuzzGateway.url}/v2/auth/challenge`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-raw-fuzz-case": String(index)
          },
          body
        }
      );
      assert.ok(
        response.status >= 400 && response.status < 500,
        `raw mutation ${index} returned ${response.status}`
      );
      const text = await response.text();
      assert.ok(Buffer.byteLength(text, "utf8") <= 16 * 1024);
      assert.doesNotMatch(
        text,
        /node_modules|[A-Za-z]:\\|\/dist\/|\"stack\"/i
      );
    });

    const readiness = await fetch(`${fuzzGateway.url}/health/ready`);
    assert.equal(readiness.status, 200);
    assert.equal(fuzzGateway.child.exitCode, null);
  });

  await context.test("bounded concurrent signed-status load remains responsive", async () => {
    const loadGateway = await startGateway({
      LOADER_STATUS_RATE_LIMIT: "1000"
    });
    const startedAt = Date.now();
    const responses = await runWithConcurrency(
      Array.from({ length: 300 }, (_, index) => index),
      30,
      async () => {
        const response = await postJson(
          `${loadGateway.url}/v2/loader/status`,
          {}
        );
        const body = await response.json();
        return { status: response.status, body };
      }
    );
    const durationMs = Date.now() - startedAt;

    assert.ok(
      responses.every((response) => response.status === 200),
      "signed status load produced a non-200 response"
    );
    assert.ok(durationMs < 20_000, `status load took ${durationMs}ms`);
    for (const sample of [
      responses[0],
      responses[Math.floor(responses.length / 2)],
      responses.at(-1)
    ]) {
      const manifest = validateCompactSignature(
        sample.body.manifest,
        signingKeys.publicKey
      );
      assert.equal(manifest.type, "loader_status");
      assert.equal(manifest.status, "online");
    }
    const readiness = await fetch(`${loadGateway.url}/health/ready`);
    assert.equal(readiness.status, 200);
    assert.equal(loadGateway.child.exitCode, null);
  });

  await context.test("login challenge and device proof are one use and tamper evident", async () => {
    const material = createClientMaterial();
    const prepared = await prepareLogin(gateway.url, material);
    const accepted = await postJson(
      `${gateway.url}/v2/auth/login`,
      prepared.loginBody
    );
    assert.equal(accepted.status, 200);

    const replay = await postJson(
      `${gateway.url}/v2/auth/login`,
      prepared.loginBody
    );
    assert.equal(replay.status, 401);
    assert.equal((await replay.json()).code, "login_challenge_invalid");

    const tampered = await prepareLogin(gateway.url, createClientMaterial());
    const signatureBytes = Buffer.from(
      tampered.loginPayload.device_key.signature,
      "base64url"
    );
    signatureBytes[0] ^= 0x80;
    tampered.loginPayload.device_key.signature =
      signatureBytes.toString("base64url");
    tampered.loginBody = encryptPreparedLogin({
      loginPayload: tampered.loginPayload,
      preAuthKey: tampered.preAuthKey,
      challenge: tampered.challenge,
      challengeId: tampered.challengePayload.challenge_id
    });
    const rejected = await postJson(
      `${gateway.url}/v2/auth/login`,
      tampered.loginBody
    );
    assert.equal(rejected.status, 401);
    assert.equal((await rejected.json()).code, "device_proof_invalid");
  });

  await context.test("verified non-disk anchors retain the core identity after firmware drift", async () => {
    const continuityGateway = await startGateway();
    const baseline = await prepareLogin(
      continuityGateway.url,
      createClientMaterial()
    );
    baseline.loginPayload.components = [
      ...baseline.loginPayload.components,
      {
        kind: "baseboard_serial",
        digest: componentDigest("baseboard_serial", "BOARD-SERIAL-001"),
        stability: 95
      },
      {
        kind: "system_serial",
        digest: componentDigest("system_serial", "SYSTEM-SERIAL-001"),
        stability: 90
      }
    ].sort((left, right) =>
      left.kind.localeCompare(right.kind) ||
      left.digest.localeCompare(right.digest)
    );
    const baselineFingerprint = deriveFingerprint(
      baseline.loginPayload.components
    );
    Object.assign(baseline.loginPayload, {
      hardware_id: baselineFingerprint.hardwareId,
      gpu_hardware_id: baselineFingerprint.gpuHardwareId,
      device_snapshot_digest: baselineFingerprint.snapshotDigest
    });
    reencryptPreparedLogin(baseline);
    const first = await submitPreparedLogin(continuityGateway.url, baseline);
    assert.equal(first.response.status, 200);
    assert.equal(first.body.success, true);

    const drifted = await prepareLogin(
      continuityGateway.url,
      createClientMaterial()
    );
    drifted.loginPayload.components = baseline.loginPayload.components
      .map((component) =>
        component.kind === "smbios_system_uuid"
          ? {
              ...component,
              digest: componentDigest(
                "smbios_system_uuid",
                "FFEEDDCCBBAA99887766554433221100"
              )
            }
          : { ...component }
      )
      .sort((left, right) =>
        left.kind.localeCompare(right.kind) ||
        left.digest.localeCompare(right.digest)
      );
    const driftedFingerprint = deriveFingerprint(
      drifted.loginPayload.components
    );
    assert.notEqual(driftedFingerprint.hardwareId, baselineFingerprint.hardwareId);
    assert.equal(driftedFingerprint.gpuHardwareId, baselineFingerprint.gpuHardwareId);
    Object.assign(drifted.loginPayload, {
      hardware_id: driftedFingerprint.hardwareId,
      gpu_hardware_id: driftedFingerprint.gpuHardwareId,
      device_snapshot_digest: driftedFingerprint.snapshotDigest
    });
    reencryptPreparedLogin(drifted);
    const second = await submitPreparedLogin(continuityGateway.url, drifted);
    assert.equal(second.response.status, 200);
    assert.equal(second.body.success, true);
  });

  await context.test("the same protected key survives the recorded CPU and GPU firmware-drift pattern", async () => {
    const continuityGateway = await startGateway();
    const baseline = await prepareLogin(
      continuityGateway.url,
      createClientMaterial(deviceKeys)
    );
    baseline.loginPayload.components = [
      ...baseline.loginPayload.components,
      {
        kind: "baseboard_serial",
        digest: componentDigest("baseboard_serial", "RECORDED-BOARD-001"),
        stability: 95
      },
      {
        kind: "memory_serial",
        digest: componentDigest("memory_serial", "RECORDED-MEMORY-001"),
        stability: 35
      },
      {
        kind: "gpu_container_id",
        digest: componentDigest("gpu_container_id", "RECORDED-GPU-CONTAINER-001"),
        stability: 100
      }
    ].sort((left, right) =>
      left.kind.localeCompare(right.kind) ||
      left.digest.localeCompare(right.digest)
    );
    const baselineFingerprint = deriveFingerprint(
      baseline.loginPayload.components
    );
    Object.assign(baseline.loginPayload, {
      hardware_id: baselineFingerprint.hardwareId,
      gpu_hardware_id: baselineFingerprint.gpuHardwareId,
      device_snapshot_digest: baselineFingerprint.snapshotDigest
    });
    reencryptPreparedLogin(baseline);
    const first = await submitPreparedLogin(continuityGateway.url, baseline);
    assert.equal(first.response.status, 200);

    const augmented = await prepareLogin(
      continuityGateway.url,
      createClientMaterial(deviceKeys)
    );
    augmented.loginPayload.components = [
      ...baseline.loginPayload.components,
      {
        kind: "processor_id",
        digest: componentDigest("processor_id", "RECORDED-PROCESSOR-001"),
        stability: 45
      }
    ].sort((left, right) =>
      left.kind.localeCompare(right.kind) ||
      left.digest.localeCompare(right.digest)
    );
    const augmentedFingerprint = deriveFingerprint(
      augmented.loginPayload.components
    );
    assert.equal(
      augmentedFingerprint.hardwareId,
      baselineFingerprint.hardwareId
    );
    Object.assign(augmented.loginPayload, {
      hardware_id: augmentedFingerprint.hardwareId,
      gpu_hardware_id: augmentedFingerprint.gpuHardwareId,
      device_snapshot_digest: augmentedFingerprint.snapshotDigest
    });
    reencryptPreparedLogin(augmented);
    const augmentedLogin = await submitPreparedLogin(
      continuityGateway.url,
      augmented
    );
    assert.equal(augmentedLogin.response.status, 200);

    const drifted = await prepareLogin(
      continuityGateway.url,
      createClientMaterial(deviceKeys)
    );
    drifted.loginPayload.components = augmented.loginPayload.components
      .map((component) => {
        const replacement = {
          smbios_system_uuid: "RECORDED-SMBIOS-CHANGED",
          baseboard_serial: "RECORDED-BOARD-CHANGED",
          memory_serial: "RECORDED-MEMORY-CHANGED"
        }[component.kind];
        return replacement
          ? {
              ...component,
              digest: componentDigest(component.kind, replacement)
            }
          : { ...component };
      })
      .sort((left, right) =>
        left.kind.localeCompare(right.kind) ||
        left.digest.localeCompare(right.digest)
      );
    const driftedFingerprint = deriveFingerprint(
      drifted.loginPayload.components
    );
    assert.notEqual(
      driftedFingerprint.hardwareId,
      baselineFingerprint.hardwareId
    );
    assert.equal(
      driftedFingerprint.gpuHardwareId,
      baselineFingerprint.gpuHardwareId
    );
    Object.assign(drifted.loginPayload, {
      hardware_id: driftedFingerprint.hardwareId,
      gpu_hardware_id: driftedFingerprint.gpuHardwareId,
      device_snapshot_digest: driftedFingerprint.snapshotDigest
    });
    reencryptPreparedLogin(drifted);
    const accepted = await submitPreparedLogin(
      continuityGateway.url,
      drifted
    );
    assert.equal(accepted.response.status, 200);
    assert.equal(accepted.body.success, true);

    const replacementKeys = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1"
    });
    const replacementMaterial = createClientMaterial(replacementKeys);
    const replacement = await prepareLogin(
      continuityGateway.url,
      replacementMaterial
    );
    replacement.loginPayload.components = drifted.loginPayload.components
      .map((component) =>
        component.kind === "device_key_anchor"
          ? {
              ...component,
              digest: componentDigest(
                "device_key_anchor",
                replacementMaterial.deviceIdentity.key_id.toUpperCase()
              )
            }
          : { ...component }
      )
      .sort((left, right) =>
        left.kind.localeCompare(right.kind) ||
        left.digest.localeCompare(right.digest)
      );
    const replacementFingerprint = deriveFingerprint(
      replacement.loginPayload.components
    );
    Object.assign(replacement.loginPayload, {
      hardware_id: replacementFingerprint.hardwareId,
      gpu_hardware_id: replacementFingerprint.gpuHardwareId,
      device_snapshot_digest: replacementFingerprint.snapshotDigest
    });
    reencryptPreparedLogin(replacement);
    const rejected = await postJson(
      `${continuityGateway.url}/v2/auth/login`,
      replacement.loginBody
    );
    assert.equal(rejected.status, 403);
    assert.equal((await rejected.json()).code, "device_key_mismatch");

    await new Promise((resolve) => setTimeout(resolve, 50));
    const events = await adminGet(
      continuityGateway.url,
      "/admin/security-events?limit=100&minutes=60"
    );
    assert.equal(events.status, 200);
    const eventBody = await events.json();
    const continuityEvent = eventBody.events.find(
      (event) =>
        event.code === "v2_machine_identity_continuity_applied" &&
        event.metadata.continuity_evidence_mode ===
          "same_device_key_hardware_quorum"
    );
    assert.ok(continuityEvent);
    assert.match(continuityEvent.metadata.matched_anchor_kinds, /processor_id/);
    assert.match(
      continuityEvent.metadata.matched_anchor_kinds,
      /gpu_container_id/
    );
  });

  await context.test("reinstall requires an authorized reset and preserves the enrolled session", async () => {
    const recoveryGateway = await startGateway();
    const ownerMaterial = createClientMaterial();
    const owner = await prepareLogin(recoveryGateway.url, ownerMaterial);
    owner.loginPayload.components = [
      ...owner.loginPayload.components,
      {
        kind: "baseboard_serial",
        digest: componentDigest("baseboard_serial", "RECOVERY-BOARD-001"),
        stability: 95
      },
      {
        kind: "system_serial",
        digest: componentDigest("system_serial", "RECOVERY-SYSTEM-001"),
        stability: 90
      }
    ].sort((left, right) =>
      left.kind.localeCompare(right.kind) ||
      left.digest.localeCompare(right.digest)
    );
    const ownerFingerprint = deriveFingerprint(owner.loginPayload.components);
    Object.assign(owner.loginPayload, {
      hardware_id: ownerFingerprint.hardwareId,
      gpu_hardware_id: ownerFingerprint.gpuHardwareId,
      device_snapshot_digest: ownerFingerprint.snapshotDigest
    });
    reencryptPreparedLogin(owner);
    const first = await submitPreparedLogin(recoveryGateway.url, owner);
    assert.equal(first.response.status, 200);
    const firstGrant = validateCompactSignature(
      first.body.grant,
      signingKeys.publicKey
    );
    const ownerProof = deriveProofKey({
      payload: firstGrant,
      clientPrivateKey: ownerMaterial.clientPrivateKey,
      clientNonce: ownerMaterial.clientNonce
    });

    const replacementKeys = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1"
    });
    const replacementMaterial = createClientMaterial(replacementKeys);
    const replacement = await prepareLogin(
      recoveryGateway.url,
      replacementMaterial
    );
    replacement.loginPayload.components = owner.loginPayload.components
      .map((component) =>
        component.kind === "device_key_anchor"
          ? {
              ...component,
              digest: componentDigest(
                "device_key_anchor",
                replacementMaterial.deviceIdentity.key_id.toUpperCase()
              )
            }
          : { ...component }
      )
      .sort((left, right) =>
        left.kind.localeCompare(right.kind) ||
        left.digest.localeCompare(right.digest)
      );
    const replacementFingerprint = deriveFingerprint(
      replacement.loginPayload.components
    );
    assert.equal(
      replacementFingerprint.gpuHardwareId,
      ownerFingerprint.gpuHardwareId
    );
    Object.assign(replacement.loginPayload, {
      hardware_id: replacementFingerprint.hardwareId,
      gpu_hardware_id: replacementFingerprint.gpuHardwareId,
      device_snapshot_digest: replacementFingerprint.snapshotDigest
    });
    reencryptPreparedLogin(replacement);
    const denied = await postJson(
      `${recoveryGateway.url}/v2/auth/login`,
      replacement.loginBody
    );
    assert.equal(denied.status, 403);
    assert.equal((await denied.json()).code, "device_key_mismatch");

    const oldSession = await sendSecure(
      recoveryGateway.url,
      secureRequest(
        "/v2/auth/session",
        {
          hardware_id: ownerFingerprint.hardwareId,
          gpu_hardware_id: ownerFingerprint.gpuHardwareId,
          loader_version: LOADER_VERSION
        },
        firstGrant.session,
        ownerProof
      ),
      firstGrant.session,
      ownerProof
    );
    assert.equal(oldSession.status, 200);
  });

  await context.test("expired login challenges fail before upstream authentication", async () => {
    const expiringGateway = await startGateway({
      V2_LOGIN_CHALLENGE_TTL_SECONDS: "1"
    });
    const prepared = await prepareLogin(
      expiringGateway.url,
      createClientMaterial()
    );
    await new Promise((resolve) => setTimeout(resolve, 1_150));
    const rejected = await postJson(
      `${expiringGateway.url}/v2/auth/login`,
      prepared.loginBody
    );
    assert.equal(rejected.status, 401);
    assert.equal((await rejected.json()).code, "login_challenge_invalid");
  });

  await context.test("copied license and copied HWID cannot replace the bound device key", async () => {
    const owner = await loginV2(gateway.url);
    assert.equal(owner.response.status, 200);

    const attackerKeys = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1"
    });
    const attacker = await prepareLogin(
      gateway.url,
      createClientMaterial(attackerKeys)
    );
    const coreLoginsBeforeAttack = coreLicenseLoginCount;
    const rejected = await postJson(
      `${gateway.url}/v2/auth/login`,
      attacker.loginBody
    );
    assert.equal(rejected.status, 403);
    assert.equal((await rejected.json()).code, "device_key_mismatch");
    assert.equal(coreLicenseLoginCount, coreLoginsBeforeAttack);

    await new Promise((resolve) => setTimeout(resolve, 50));
    const events = await adminGet(
      gateway.url,
      "/admin/security-events?limit=100&minutes=60"
    );
    assert.equal(events.status, 200);
    const eventBody = await events.json();
    const preflightEvent = eventBody.events.find(
      (event) => event.code === "v2_device_key_preflight_rejected"
    );
    assert.ok(preflightEvent);
    assert.equal(
      preflightEvent.metadata.device_key_fingerprint,
      crypto
        .createHash("sha256")
        .update(
          `rageauth-v2/device-key-event/v1\n${attacker.loginPayload.device_key.key_id}`
        )
        .digest("hex")
        .slice(0, 16)
    );
    assert.ok(
      !JSON.stringify(preflightEvent).includes(
        attacker.loginPayload.device_key.key_id
      )
    );

    const ownerAgain = await loginV2(gateway.url);
    assert.equal(ownerAgain.response.status, 200);
  });

  await context.test("concurrent first enrollment permits exactly one device key", async () => {
    const freshGateway = await startGateway();
    const competingKeys = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1"
    });
    const [owner, competitor] = await Promise.all([
      prepareLogin(freshGateway.url, createClientMaterial()),
      prepareLogin(
        freshGateway.url,
        createClientMaterial(competingKeys)
      )
    ]);
    const attempts = await Promise.all([
      postJson(`${freshGateway.url}/v2/auth/login`, owner.loginBody),
      postJson(`${freshGateway.url}/v2/auth/login`, competitor.loginBody)
    ]);
    assert.deepEqual(
      attempts.map((response) => response.status).sort(),
      [200, 403]
    );
  });

  await context.test("signed admin reset revokes old sessions before re-enrollment", async () => {
    const recoveryGateway = await startGateway();
    const owner = await loginV2(recoveryGateway.url);
    const ownerProof = deriveProofKey(owner);

    const reset = await adminDelete(
      recoveryGateway.url,
      "/admin/v2/device-bindings/v2-test-user"
    );
    assert.equal(reset.status, 200);
    const resetBody = await reset.json();
    assert.equal(resetBody.removed, true);
    assert.equal(resetBody.revoked_sessions, 1);

    const oldSession = await sendSecure(
      recoveryGateway.url,
      secureRequest(
        "/v2/auth/session",
        deviceBody(),
        owner.payload.session,
        ownerProof
      ),
      owner.payload.session,
      ownerProof
    );
    assert.equal(oldSession.status, 401);
    assert.equal(oldSession.body.code, "session_invalid");

    const replacementKeys = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1"
    });
    const replacement = await prepareLogin(
      recoveryGateway.url,
      createClientMaterial(replacementKeys)
    );
    const replacementLogin = await postJson(
      `${recoveryGateway.url}/v2/auth/login`,
      replacement.loginBody
    );
    assert.equal(replacementLogin.status, 200);
  });

  await context.test("device reset serializes against an in-flight session rotation", async () => {
    const recoveryGateway = await startGateway();
    const owner = await loginV2(recoveryGateway.url);
    const ownerProof = deriveProofKey(owner);
    const rotationMaterial = createClientMaterial();
    const rotationBody = {
      ...deviceBody(),
      device_snapshot_digest: SNAPSHOT,
      components: FINGERPRINT_COMPONENTS,
      client_nonce: rotationMaterial.clientNonce,
      client_public_key: rotationMaterial.clientPublicJwk.x
    };

    let markEntered;
    let release;
    const entered = new Promise((resolve) => {
      markEntered = resolve;
    });
    const waitForRelease = new Promise((resolve) => {
      release = resolve;
    });
    coreRotationBarrier = {
      markEntered,
      waitForRelease
    };

    const rotatePromise = sendSecure(
      recoveryGateway.url,
      secureRequest(
        "/v2/auth/rotate",
        rotationBody,
        owner.payload.session,
        ownerProof
      ),
      owner.payload.session,
      ownerProof
    );
    await entered;

    let resetSettled = false;
    const resetPromise = adminDelete(
      recoveryGateway.url,
      "/admin/v2/device-bindings/v2-test-user"
    ).finally(() => {
      resetSettled = true;
    });
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(resetSettled, false);

    release();
    const [rotation, reset] = await Promise.all([
      rotatePromise,
      resetPromise
    ]);
    assert.equal(rotation.status, 200);
    assert.equal(reset.status, 200);
    const resetBody = await reset.json();
    assert.equal(resetBody.removed, true);
    assert.equal(resetBody.revoked_sessions, 2);

    const rotatedPayload = validateCompactSignature(
      rotation.body.grant,
      signingKeys.publicKey
    );
    const rotatedProof = deriveProofKey({
      payload: rotatedPayload,
      clientPrivateKey: rotationMaterial.clientPrivateKey,
      clientNonce: rotationMaterial.clientNonce
    });
    const rejected = await sendSecure(
      recoveryGateway.url,
      secureRequest(
        "/v2/auth/session",
        deviceBody(),
        rotatedPayload.session,
        rotatedProof
      ),
      rotatedPayload.session,
      rotatedProof
    );
    assert.equal(rejected.status, 401);
    assert.equal(rejected.body.code, "session_invalid");
  });

  await context.test(
    "session rotation accepts benign diagnostic drift without changing stable anchors",
    async () => {
      const rotationGateway = await startGateway();
      const owner = await loginV2(rotationGateway.url);
      const ownerProof = deriveProofKey(owner);
      const driftedComponents = [
        ...FINGERPRINT_COMPONENTS.map((component) => ({ ...component })),
        {
          kind: "machine_guid",
          digest: componentDigest(
            "machine_guid",
            "BENIGN-DIAGNOSTIC-CHANGE"
          ),
          stability: 60
        }
      ].sort((left, right) =>
        left.kind.localeCompare(right.kind) ||
        left.digest.localeCompare(right.digest)
      );
      const drifted = deriveFingerprint(driftedComponents);
      assert.equal(drifted.hardwareId, MACHINE_ID);
      assert.equal(drifted.gpuHardwareId, GPU_ID);
      assert.notEqual(drifted.snapshotDigest, SNAPSHOT);

      const rotationMaterial = createClientMaterial();
      const rotation = await sendSecure(
        rotationGateway.url,
        secureRequest(
          "/v2/auth/rotate",
          {
            ...deviceBody(),
            device_snapshot_digest: drifted.snapshotDigest,
            components: driftedComponents,
            client_nonce: rotationMaterial.clientNonce,
            client_public_key: rotationMaterial.clientPublicJwk.x
          },
          owner.payload.session,
          ownerProof
        ),
        owner.payload.session,
        ownerProof
      );
      assert.equal(rotation.status, 200);

      const rotatedPayload = validateCompactSignature(
        rotation.body.grant,
        signingKeys.publicKey
      );
      assert.equal(rotatedPayload.challenge_id, "rotation");
      assert.equal(rotatedPayload.hardware_id, MACHINE_ID);
      assert.equal(rotatedPayload.gpu_hardware_id, GPU_ID);
      assert.equal(
        rotatedPayload.device_snapshot_digest,
        drifted.snapshotDigest
      );
      const recoveredRotation = await sendSecure(
        rotationGateway.url,
        secureRequest(
          "/v2/auth/rotate",
          {
            ...deviceBody(),
            device_snapshot_digest: drifted.snapshotDigest,
            components: driftedComponents,
            client_nonce: rotationMaterial.clientNonce,
            client_public_key: rotationMaterial.clientPublicJwk.x
          },
          owner.payload.session,
          ownerProof
        ),
        owner.payload.session,
        ownerProof
      );
      assert.equal(recoveredRotation.status, 200);
      assert.equal(recoveredRotation.body.grant, rotation.body.grant);

      const differentRotationMaterial = createClientMaterial();
      const substitutedRecovery = await sendSecure(
        rotationGateway.url,
        secureRequest(
          "/v2/auth/rotate",
          {
            ...deviceBody(),
            device_snapshot_digest: drifted.snapshotDigest,
            components: driftedComponents,
            client_nonce: differentRotationMaterial.clientNonce,
            client_public_key:
              differentRotationMaterial.clientPublicJwk.x
          },
          owner.payload.session,
          ownerProof
        ),
        owner.payload.session,
        ownerProof
      );
      assert.equal(substitutedRecovery.status, 401);
      assert.equal(
        substitutedRecovery.body.code,
        "session_rotation_recovery_invalid"
      );
      const rotatedProof = deriveProofKey({
        payload: rotatedPayload,
        clientPrivateKey: rotationMaterial.clientPrivateKey,
        clientNonce: rotationMaterial.clientNonce
      });
      const accepted = await sendSecure(
        rotationGateway.url,
        secureRequest(
          "/v2/auth/session",
          deviceBody(),
          rotatedPayload.session,
          rotatedProof
        ),
        rotatedPayload.session,
        rotatedProof
      );
      assert.equal(accepted.status, 200);
      assert.equal(accepted.body.success, true);

      const oldSession = await sendSecure(
        rotationGateway.url,
        secureRequest(
          "/v2/auth/session",
          deviceBody(),
          owner.payload.session,
          ownerProof
        ),
        owner.payload.session,
        ownerProof
      );
      assert.equal(oldSession.status, 401);
      assert.equal(oldSession.body.code, "session_revoked");
    }
  );

  await context.test("logout wins against an in-flight session rotation", async () => {
    const lifecycleGateway = await startGateway();
    const owner = await loginV2(lifecycleGateway.url);
    const ownerProof = deriveProofKey(owner);
    const rotationMaterial = createClientMaterial();
    const rotationBody = {
      ...deviceBody(),
      device_snapshot_digest: SNAPSHOT,
      components: FINGERPRINT_COMPONENTS,
      client_nonce: rotationMaterial.clientNonce,
      client_public_key: rotationMaterial.clientPublicJwk.x
    };

    let markEntered;
    let release;
    const entered = new Promise((resolve) => {
      markEntered = resolve;
    });
    const waitForRelease = new Promise((resolve) => {
      release = resolve;
    });
    coreRotationBarrier = {
      markEntered,
      waitForRelease
    };

    const rotatePromise = sendSecure(
      lifecycleGateway.url,
      secureRequest(
        "/v2/auth/rotate",
        rotationBody,
        owner.payload.session,
        ownerProof
      ),
      owner.payload.session,
      ownerProof
    );
    await entered;

    let logoutSettled = false;
    const logoutPromise = sendSecure(
      lifecycleGateway.url,
      secureRequest(
        "/v2/auth/logout",
        deviceBody(),
        owner.payload.session,
        ownerProof
      ),
      owner.payload.session,
      ownerProof
    ).finally(() => {
      logoutSettled = true;
    });
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(logoutSettled, false);

    release();
    const [rotation, logout] = await Promise.all([
      rotatePromise,
      logoutPromise
    ]);
    assert.equal(rotation.status, 200);
    assert.equal(logout.status, 200);
    assert.equal(logout.body.success, true);

    const rotatedPayload = validateCompactSignature(
      rotation.body.grant,
      signingKeys.publicKey
    );
    const rotatedProof = deriveProofKey({
      payload: rotatedPayload,
      clientPrivateKey: rotationMaterial.clientPrivateKey,
      clientNonce: rotationMaterial.clientNonce
    });
    const rejected = await sendSecure(
      lifecycleGateway.url,
      secureRequest(
        "/v2/auth/session",
        deviceBody(),
        rotatedPayload.session,
        rotatedProof
      ),
      rotatedPayload.session,
      rotatedProof
    );
    assert.equal(rejected.status, 401);
    assert.equal(rejected.body.code, "session_invalid");
  });

  await context.test("artifact authorization is server issued and retry idempotent", async () => {
    const login = await loginV2(gateway.url);
    const proofKey = deriveProofKey(login);
    const ticketRequest = secureRequest(
      "/v2/protected/action",
      deviceBody(),
      login.payload.session,
      proofKey
    );
    const ticketResponse = await sendSecure(
      gateway.url,
      ticketRequest,
      login.payload.session,
      proofKey
    );
    assert.equal(ticketResponse.status, 200);
    assert.match(ticketResponse.body.artifact_ticket, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(ticketResponse.body.artifact_id, ARTIFACT_ID);
    assert.equal(ticketResponse.body.artifact_sha256, ARTIFACT_SHA256);

    const stolenTicket = await postJson(`${gateway.url}/v2/artifact/redeem`, {
      ticket: ticketResponse.body.artifact_ticket,
      ...deviceBody()
    });
    assert.equal(stolenTicket.status, 401);
    assert.equal((await stolenTicket.json()).code, "session_missing");

    const redeemed = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/artifact/redeem",
        redeemBody(ticketResponse.body.artifact_ticket),
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey
    );
    assert.equal(redeemed.status, 200);
    const redeemedBody = redeemed.body;
    assert.equal(redeemedBody.authorization_consumed, true);
    assert.equal(redeemedBody.artifact_sha256, ARTIFACT_SHA256);
    assert.match(redeemedBody.download_token, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(redeemedBody.artifact_size, ARTIFACT_BYTES.length);
    assert.equal(redeemedBody.chunk_size, 8192);
    const manifest = validateCompactSignature(
      redeemedBody.manifest,
      signingKeys.publicKey
    );
    assert.equal(manifest.session_binding, login.payload.session_binding);
    assert.equal(manifest.artifact_size, ARTIFACT_BYTES.length);
    assert.equal(manifest.chunk_size, redeemedBody.chunk_size);
    assert.equal(
      manifest.download_token_hash,
      crypto
        .createHash("sha256")
        .update(redeemedBody.download_token, "utf8")
        .digest("hex")
    );
    const redemptionRetry = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/artifact/redeem",
        redeemBody(ticketResponse.body.artifact_ticket),
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey
    );
    assert.equal(redemptionRetry.status, 200);
    assert.equal(
      redemptionRetry.body.download_token,
      redeemedBody.download_token
    );
    assert.equal(redemptionRetry.body.manifest, redeemedBody.manifest);

    const outOfOrder = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/artifact/chunk",
        {
          ...deviceBody(),
          download_token: redeemedBody.download_token,
          offset: redeemedBody.chunk_size
        },
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey
    );
    assert.equal(outOfOrder.status, 401);
    assert.equal(outOfOrder.body.code, "artifact_download_invalid");

    const heartbeatBaseline = coreHeartbeatCount;
    const firstChunkAttempts = await Promise.all([
      sendSecure(
        gateway.url,
        secureRequest(
          "/v2/artifact/chunk",
          {
            ...deviceBody(),
            download_token: redeemedBody.download_token,
            offset: 0
          },
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      ),
      sendSecure(
        gateway.url,
        secureRequest(
          "/v2/artifact/chunk",
          {
            ...deviceBody(),
            download_token: redeemedBody.download_token,
            offset: 0
          },
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      )
    ]);
    assert.deepEqual(
      firstChunkAttempts.map((response) => response.status).sort(),
      [200, 200]
    );
    assert.deepEqual(
      firstChunkAttempts[0].body,
      firstChunkAttempts[1].body
    );
    const firstChunkResponse = firstChunkAttempts[0];
    assert.ok(firstChunkResponse);
    const downloaded = [
      Buffer.from(firstChunkResponse.body.data, "base64url")
    ];
    let finalChunkResponse = null;
    let finalChunkOffset = -1;
    for (
      let offset = redeemedBody.chunk_size;
      offset < redeemedBody.artifact_size;
      offset += redeemedBody.chunk_size
    ) {
      const response = await sendSecure(
        gateway.url,
        secureRequest(
          "/v2/artifact/chunk",
          {
            ...deviceBody(),
            download_token: redeemedBody.download_token,
            offset
          },
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      );
      assert.equal(response.status, 200);
      assert.equal(response.body.offset, offset);
      const chunk = Buffer.from(response.body.data, "base64url");
      assert.equal(chunk.length, response.body.length);
      assert.equal(
        crypto.createHash("sha256").update(chunk).digest("hex"),
        response.body.chunk_sha256
      );
      downloaded.push(chunk);
      assert.equal(
        response.body.final,
        offset + chunk.length === redeemedBody.artifact_size
      );
      if (response.body.final) {
        finalChunkResponse = response;
        finalChunkOffset = offset;
      }
    }
    assert.deepEqual(Buffer.concat(downloaded), ARTIFACT_BYTES);
    assert.ok(finalChunkResponse);
    assert.ok(
      coreHeartbeatCount - heartbeatBaseline >= 1 &&
        coreHeartbeatCount - heartbeatBaseline <= 2,
      "only the simultaneous first-chunk checks should duplicate a presence heartbeat"
    );

    const retriedFinalChunk = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/artifact/chunk",
        {
          ...deviceBody(),
          download_token: redeemedBody.download_token,
          offset: finalChunkOffset
        },
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey
    );
    assert.equal(retriedFinalChunk.status, 200);
    assert.deepEqual(retriedFinalChunk.body, finalChunkResponse.body);

    const completedDownload = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/artifact/chunk",
        {
          ...deviceBody(),
          download_token: redeemedBody.download_token,
          offset: 0
        },
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey
    );
    assert.equal(completedDownload.status, 401);
    assert.equal(completedDownload.body.code, "artifact_download_invalid");

    const replay = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/artifact/redeem",
        redeemBody(ticketResponse.body.artifact_ticket),
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey
    );
    assert.equal(replay.status, 200);
    assert.equal(replay.body.download_token, redeemedBody.download_token);
    const replayedCompletedDownload = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/artifact/chunk",
        {
          ...deviceBody(),
          download_token: replay.body.download_token,
          offset: 0
        },
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey
    );
    assert.equal(replayedCompletedDownload.status, 401);
    assert.equal(
      replayedCompletedDownload.body.code,
      "artifact_download_invalid"
    );

    const fabricated = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/artifact/redeem",
        redeemBody(random32()),
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey
    );
    assert.equal(fabricated.status, 401);
    assert.equal(fabricated.body.code, "artifact_ticket_invalid");
  });

  await context.test("concurrent artifact redemption creates one shared authorization", async () => {
    const login = await loginV2(gateway.url);
    const proofKey = deriveProofKey(login);
    const issued = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/protected/action",
        deviceBody(),
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey
    );
    assert.equal(issued.status, 200);

    const attempts = await Promise.all([
      sendSecure(
        gateway.url,
        secureRequest(
          "/v2/artifact/redeem",
          redeemBody(issued.body.artifact_ticket),
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      ),
      sendSecure(
        gateway.url,
        secureRequest(
          "/v2/artifact/redeem",
          redeemBody(issued.body.artifact_ticket),
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      )
    ]);
    assert.deepEqual(
      attempts.map((response) => response.status).sort(),
      [200, 200]
    );
    assert.equal(
      attempts[0].body.download_token,
      attempts[1].body.download_token
    );
    assert.equal(attempts[0].body.manifest, attempts[1].body.manifest);
  });

  await context.test("transient core failure does not burn an artifact ticket", async () => {
    const login = await loginV2(gateway.url);
    const proofKey = deriveProofKey(login);
    const issued = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/protected/action",
        deviceBody(),
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey
    );
    assert.equal(issued.status, 200);

    failNextAppContext = true;
    const failed = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/artifact/redeem",
        redeemBody(issued.body.artifact_ticket),
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey
    );
    assert.ok(failed.status >= 500);

    const retried = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/artifact/redeem",
        redeemBody(issued.body.artifact_ticket),
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey
    );
    assert.equal(retried.status, 200);
    assert.match(retried.body.download_token, /^[A-Za-z0-9_-]{43}$/);
  });

  await context.test("a failed artifact membership refresh never creates a fail-open cache window", async () => {
    const login = await loginV2(gateway.url);
    const proofKey = deriveProofKey(login);
    const issued = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/protected/action",
        deviceBody(),
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey
    );
    assert.equal(issued.status, 200);
    const redeemed = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/artifact/redeem",
        redeemBody(issued.body.artifact_ticket),
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey
    );
    assert.equal(redeemed.status, 200);

    for (const offset of [0, redeemed.body.chunk_size]) {
      const chunk = await sendSecure(
        gateway.url,
        secureRequest(
          "/v2/artifact/chunk",
          {
            ...deviceBody(),
            download_token: redeemed.body.download_token,
            offset
          },
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      );
      assert.equal(chunk.status, 200);
    }

    await new Promise((resolve) => setTimeout(resolve, 5_100));
    const appContextBaseline = coreAppContextCount;
    forceInactiveAppContext = true;
    try {
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const blocked = await sendSecure(
          gateway.url,
          secureRequest(
            "/v2/artifact/chunk",
            {
              ...deviceBody(),
              download_token: redeemed.body.download_token,
              offset: redeemed.body.chunk_size * 2
            },
            login.payload.session,
            proofKey
          ),
          login.payload.session,
          proofKey
        );
        assert.equal(blocked.status, 403);
        assert.equal(blocked.body.code, "auth_failed");
      }
      assert.equal(
        coreAppContextCount - appContextBaseline,
        2,
        "each retry must recheck membership until a check succeeds"
      );
    } finally {
      forceInactiveAppContext = false;
    }
  });

  await context.test("default 128 KiB artifact chunks cross the full encrypted transport", async () => {
    const directory = mkdtempSync(path.join(os.tmpdir(), "rageauth-v2-artifact-"));
    const artifactPath = path.join(directory, "artifact.bin");
    const artifactBytes = crypto.randomBytes(300_123);
    writeFileSync(artifactPath, artifactBytes, { mode: 0o600 });
    const artifactSha256 = crypto
      .createHash("sha256")
      .update(artifactBytes)
      .digest("hex");
    const largeGateway = await startGateway({
      V2_ARTIFACT_PATH: artifactPath,
      V2_ARTIFACT_SHA256: artifactSha256,
      V2_ARTIFACT_CHUNK_BYTES: String(128 * 1024)
    });

    try {
      const login = await loginV2(largeGateway.url);
      const proofKey = deriveProofKey(login);
      const issued = await sendSecure(
        largeGateway.url,
        secureRequest(
          "/v2/protected/action",
          deviceBody(),
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      );
      assert.equal(issued.status, 200);
      const redeemed = await sendSecure(
        largeGateway.url,
        secureRequest(
          "/v2/artifact/redeem",
          {
            ...deviceBody(),
            ticket: issued.body.artifact_ticket
          },
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      );
      assert.equal(redeemed.status, 200);
      assert.equal(redeemed.body.chunk_size, 128 * 1024);
      assert.equal(redeemed.body.artifact_size, artifactBytes.length);

      const chunks = [];
      for (
        let offset = 0;
        offset < redeemed.body.artifact_size;
        offset += redeemed.body.chunk_size
      ) {
        const response = await sendSecure(
          largeGateway.url,
          secureRequest(
            "/v2/artifact/chunk",
            {
              ...deviceBody(),
              download_token: redeemed.body.download_token,
              offset
            },
            login.payload.session,
            proofKey
          ),
          login.payload.session,
          proofKey
        );
        assert.equal(response.status, 200);
        const chunk = Buffer.from(response.body.data, "base64url");
        assert.equal(chunk.length, response.body.length);
        chunks.push(chunk);
      }
      assert.deepEqual(Buffer.concat(chunks), artifactBytes);
    } finally {
      largeGateway.child.kill();
      if (largeGateway.child.exitCode === null) {
        await new Promise((resolve) => largeGateway.child.once("exit", resolve));
      }
      rmSync(directory, { recursive: true, force: true });
      artifactBytes.fill(0);
    }
  });

  await context.test("a wrong-context redemption cannot burn the owner's ticket", async () => {
    const login = await loginV2(gateway.url);
    const proofKey = deriveProofKey(login);
    const issued = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/protected/action",
        deviceBody(),
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey,
      { "x-forwarded-for": "198.51.100.10" }
    );
    assert.equal(issued.status, 200);

    const wrongIp = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/artifact/redeem",
        redeemBody(issued.body.artifact_ticket),
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey,
      { "x-forwarded-for": "203.0.113.20" }
    );
    assert.equal(wrongIp.status, 401);

    const originalIpAfterTheft = await sendSecure(
      gateway.url,
      secureRequest(
        "/v2/artifact/redeem",
        redeemBody(issued.body.artifact_ticket),
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey,
      { "x-forwarded-for": "198.51.100.10" }
    );
    assert.equal(originalIpAfterTheft.status, 200);
    assert.equal(originalIpAfterTheft.body.authorization_consumed, true);
  });

  await context.test("forwarded IP spoofing is ignored from an untrusted peer", async () => {
    const directGateway = await startGateway({
      TRUSTED_PROXY_CIDRS: "10.0.0.0/8"
    });
    const login = await loginV2(directGateway.url);
    const proofKey = deriveProofKey(login);
    const issued = await sendSecure(
      directGateway.url,
      secureRequest(
        "/v2/protected/action",
        deviceBody(),
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey,
      { "x-forwarded-for": "198.51.100.10" }
    );
    assert.equal(issued.status, 200);

    const redeemed = await sendSecure(
      directGateway.url,
      secureRequest(
        "/v2/artifact/redeem",
        redeemBody(issued.body.artifact_ticket),
        login.payload.session,
        proofKey
      ),
      login.payload.session,
      proofKey,
      { "x-forwarded-for": "203.0.113.20" }
    );
    assert.equal(redeemed.status, 200);
    assert.equal(redeemed.body.authorization_consumed, true);
  });

  await context.test(
    "maintenance restart commands are signed, capability gated, device claimed, and user decided",
    async () => {
      const restartGateway = await startGateway();
      const login = await loginV2(restartGateway.url);
      const proofKey = deriveProofKey(login);
      const created = await adminPost(
        restartGateway.url,
        "/admin/v2/maintenance-restarts",
        {
          user_id: "v2-test-user",
          title: "Maintenance restart",
          message: "Install the approved security update.",
          countdown_seconds: 60,
          expires_in_seconds: 300
        }
      );
      assert.equal(created.status, 201);
      const createdBody = await created.json();
      assert.equal(createdBody.command.state, "pending");

      const unsupported = await sendSecure(
        restartGateway.url,
        secureRequest(
          "/v2/presence/heartbeat",
          {
            ...deviceBody(),
            maintenance_restart_capability: false
          },
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      );
      assert.equal(unsupported.status, 200);
      assert.equal(unsupported.body.maintenance_restart, null);
      const onlineSessions = await adminGet(
        restartGateway.url,
        "/admin/v2/sessions?limit=10"
      );
      assert.equal(onlineSessions.status, 200);
      const onlineSessionsBody = await onlineSessions.json();
      assert.equal(onlineSessionsBody.sessions.length, 1);
      assert.equal(onlineSessionsBody.sessions[0].online, true);
      assert.match(
        onlineSessionsBody.sessions[0].last_seen_at,
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
      );

      const delivered = await sendSecure(
        restartGateway.url,
        secureRequest(
          "/v2/presence/heartbeat",
          {
            ...deviceBody(),
            maintenance_restart_capability: true
          },
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      );
      assert.equal(delivered.status, 200);
      assert.deepEqual(
        Object.keys(delivered.body).sort(),
        [
          "maintenance_restart",
          "next_heartbeat_seconds",
          "presence_status",
          "server_time",
          "success"
        ]
      );
      assert.deepEqual(
        Object.keys(delivered.body.maintenance_restart),
        ["manifest"]
      );
      const manifest = validateCompactSignature(
        delivered.body.maintenance_restart.manifest,
        signingKeys.publicKey
      );
      assert.deepEqual(
        Object.keys(manifest).sort(),
        [
          "action",
          "application_id",
          "command_expires_at",
          "command_id",
          "countdown_seconds",
          "device_key_id",
          "expires_at",
          "force_apps_closed",
          "gpu_hardware_id",
          "hardware_id",
          "issued_at",
          "key_id",
          "loader_version",
          "message",
          "requires_user_confirmation",
          "session_binding",
          "title",
          "type",
          "user_id",
          "version"
        ]
      );
      assert.equal(manifest.type, "maintenance_restart");
      assert.equal(manifest.application_id, APP_ID);
      assert.equal(manifest.command_id, createdBody.command.command_id);
      assert.equal(manifest.user_id, "v2-test-user");
      assert.equal(manifest.session_binding, login.payload.session_binding);
      assert.equal(manifest.device_key_id, login.deviceIdentity.key_id);
      assert.equal(manifest.hardware_id, MACHINE_ID);
      assert.equal(manifest.gpu_hardware_id, GPU_ID);
      assert.equal(manifest.loader_version, LOADER_VERSION);
      assert.equal(manifest.action, "restart");
      assert.equal(manifest.requires_user_confirmation, true);
      assert.equal(manifest.force_apps_closed, false);
      assert.equal(manifest.countdown_seconds, 60);
      assert.ok(manifest.expires_at <= manifest.command_expires_at);

      const wrongCommand = await sendSecure(
        restartGateway.url,
        secureRequest(
          "/v2/maintenance/restart/decision",
          {
            ...deviceBody(),
            command_id: crypto.randomBytes(24).toString("base64url"),
            decision: "accepted"
          },
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      );
      assert.equal(wrongCommand.status, 409);
      assert.equal(
        wrongCommand.body.code,
        "maintenance_restart_unavailable"
      );

      const declined = await sendSecure(
        restartGateway.url,
        secureRequest(
          "/v2/maintenance/restart/decision",
          {
            ...deviceBody(),
            command_id: manifest.command_id,
            decision: "declined"
          },
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      );
      assert.equal(declined.status, 200);
      assert.equal(declined.body.state, "declined");

      const afterDecision = await sendSecure(
        restartGateway.url,
        secureRequest(
          "/v2/presence/heartbeat",
          {
            ...deviceBody(),
            maintenance_restart_capability: true
          },
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      );
      assert.equal(afterDecision.status, 200);
      assert.equal(afterDecision.body.maintenance_restart, null);

      const inspected = await adminGet(
        restartGateway.url,
        `/admin/v2/maintenance-restarts/${manifest.command_id}`
      );
      assert.equal(inspected.status, 200);
      const inspectedBody = await inspected.json();
      assert.equal(inspectedBody.command.state, "declined");
      assert.ok(inspectedBody.command.delivered_at);
      assert.ok(inspectedBody.command.decided_at);

      const secondCreated = await adminPost(
        restartGateway.url,
        "/admin/v2/maintenance-restarts",
        {
          user_id: "v2-test-user",
          title: "Second maintenance restart",
          message: "Validate the accepted state without restarting.",
          countdown_seconds: 90,
          expires_in_seconds: 300
        }
      );
      assert.equal(secondCreated.status, 201);
      const secondBody = await secondCreated.json();
      const duplicate = await adminPost(
        restartGateway.url,
        "/admin/v2/maintenance-restarts",
        {
          user_id: "v2-test-user",
          title: "Duplicate",
          message: "This command must not replace the pending command.",
          countdown_seconds: 60,
          expires_in_seconds: 300
        }
      );
      assert.equal(duplicate.status, 409);

      const secondDelivery = await sendSecure(
        restartGateway.url,
        secureRequest(
          "/v2/presence/heartbeat",
          {
            ...deviceBody(),
            maintenance_restart_capability: true
          },
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      );
      const secondManifest = validateCompactSignature(
        secondDelivery.body.maintenance_restart.manifest,
        signingKeys.publicKey
      );
      assert.equal(
        secondManifest.command_id,
        secondBody.command.command_id
      );
      const accepted = await sendSecure(
        restartGateway.url,
        secureRequest(
          "/v2/maintenance/restart/decision",
          {
            ...deviceBody(),
            command_id: secondManifest.command_id,
            decision: "accepted"
          },
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      );
      assert.equal(accepted.status, 200);
      assert.equal(accepted.body.state, "accepted");
      const failedSchedule = await sendSecure(
        restartGateway.url,
        secureRequest(
          "/v2/maintenance/restart/result",
          {
            ...deviceBody(),
            command_id: secondManifest.command_id,
            result: "failed"
          },
          login.payload.session,
          proofKey
        ),
        login.payload.session,
        proofKey
      );
      assert.equal(failedSchedule.status, 200);
      assert.equal(failedSchedule.body.state, "failed");

      const thirdCreated = await adminPost(
        restartGateway.url,
        "/admin/v2/maintenance-restarts",
        {
          user_id: "v2-test-user",
          title: "Cancelled maintenance restart",
          message: "This command will be cancelled before delivery.",
          countdown_seconds: 60,
          expires_in_seconds: 300
        }
      );
      assert.equal(thirdCreated.status, 201);
      const thirdBody = await thirdCreated.json();
      const cancelled = await adminDelete(
        restartGateway.url,
        `/admin/v2/maintenance-restarts/${
          thirdBody.command.command_id
        }`
      );
      assert.equal(cancelled.status, 200);
      const cancelledBody = await cancelled.json();
      assert.equal(cancelledBody.command.state, "cancelled");

      const unsafeShape = await adminPost(
        restartGateway.url,
        "/admin/v2/maintenance-restarts",
        {
          user_id: "v2-test-user",
          title: "Unsafe shape",
          message: "The schema must reject executable controls.",
          countdown_seconds: 60,
          expires_in_seconds: 300,
          action: "shell",
          force_apps_closed: true
        }
      );
      assert.equal(unsafeShape.status, 400);
    }
  );

  await context.test(
    "the compiled C++ SDK interoperates with the Node v2 gateway",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const cppGateway = await startGateway();
      const result = await execFile(
        process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
        [
          cppGateway.url,
          APP_ID,
          KEY_ID,
          signingPublicJwk.x,
          LICENSE
        ],
        {
          timeout: 30_000,
          windowsHide: true
        }
      );
      assert.match(result.stdout, /V2_CPP_INTEROP_OK/);
      assert.equal(result.stderr, "");
    }
  );

  await context.test(
    "the compiled C++ SDK reads and writes encrypted user variables",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const cppGateway = await startGateway();
      const result = await execFile(
        process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
        [
          cppGateway.url,
          APP_ID,
          KEY_ID,
          signingPublicJwk.x,
          LICENSE,
          "user-variables"
        ],
        {
          timeout: 30_000,
          windowsHide: true
        }
      );
      assert.match(result.stdout, /V2_CPP_USER_VARIABLES_OK/);
      assert.equal(result.stderr, "");
    }
  );

  await context.test(
    "the compiled C++ SDK downloads a dashboard file by verified File ID",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const cppGateway = await startGateway();
      const result = await execFile(
        process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
        [
          cppGateway.url,
          APP_ID,
          KEY_ID,
          signingPublicJwk.x,
          LICENSE,
          "file-download",
          CONTEXT_FILE_ID
        ],
        {
          timeout: 30_000,
          windowsHide: true,
          maxBuffer: 2 * 1024 * 1024
        }
      );
      assert.match(result.stdout, /V2_CPP_FILE_DOWNLOAD_OK/);
      assert.match(result.stdout, new RegExp(CONTEXT_FILE_ID));
      assert.match(
        result.stdout,
        new RegExp(`bytes=${CONTEXT_FILE_BYTES.length}`)
      );
      assert.equal(result.stderr, "");
    }
  );

  await context.test(
    "the compiled C++ SDK verifies and safely declines a maintenance restart",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const cppGateway = await startGateway();
      const created = await adminPost(
        cppGateway.url,
        "/admin/v2/maintenance-restarts",
        {
          user_id: "v2-test-user",
          title: "Maintenance restart",
          message: "Install the approved security update.",
          countdown_seconds: 60,
          expires_in_seconds: 300
        }
      );
      assert.equal(created.status, 201);
      const createdBody = await created.json();
      const result = await execFile(
        process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
        [
          cppGateway.url,
          APP_ID,
          KEY_ID,
          signingPublicJwk.x,
          LICENSE,
          "maintenance-restart-decline"
        ],
        {
          timeout: 30_000,
          windowsHide: true
        }
      );
      assert.match(
        result.stdout,
        /V2_CPP_MAINTENANCE_RESTART_DECLINED/
      );
      assert.equal(result.stderr, "");

      const inspected = await adminGet(
        cppGateway.url,
        `/admin/v2/maintenance-restarts/${
          createdBody.command.command_id
        }`
      );
      assert.equal(inspected.status, 200);
      const inspectedBody = await inspected.json();
      assert.equal(inspectedBody.command.state, "declined");
    }
  );

  await context.test(
    "the compiled C++ SDK retries a fresh challenge after a signed transient dependency failure",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const fixture = await startCppEncryptedFailureGateway(
        "transient_network_error"
      );
      try {
        const result = await execFile(
          process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
          [
            fixture.url,
            APP_ID,
            KEY_ID,
            signingPublicJwk.x,
            LICENSE,
            "login"
          ],
          {
            timeout: 15_000,
            windowsHide: true
          }
        );
        assert.match(result.stdout, /V2_CPP_LOGIN_OK/);
        assert.equal(result.stderr, "");
        assert.equal(fixture.stats.challengeAttempts, 2);
        assert.equal(fixture.stats.loginAttempts, 2);
      } finally {
        await close(fixture.server);
      }
    }
  );

  await context.test(
    "the compiled C++ SDK rejects a signed force-close restart command",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const fixture = await startCppEncryptedFailureGateway(
        "maintenance_force_apps"
      );
      try {
        await assert.rejects(
          execFile(
            process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
            [
              fixture.url,
              APP_ID,
              KEY_ID,
              signingPublicJwk.x,
              LICENSE,
              "maintenance-restart-decline"
            ],
            {
              timeout: 15_000,
              windowsHide: true
            }
          ),
          (error) => {
            assert.match(
              error.stderr,
              /maintenance_restart_manifest_invalid/
            );
            return true;
          }
        );
      } finally {
        await close(fixture.server);
      }
    }
  );

  await context.test(
    "the compiled C++ SDK submits consented inventory only inside encrypted login",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const cppGateway = await startGateway({
        V2_HARDWARE_INVENTORY_MODE: "optional",
        V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64:
          crypto.randomBytes(32).toString("base64")
      });
      const result = await execFile(
        process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
        [
          cppGateway.url,
          APP_ID,
          KEY_ID,
          signingPublicJwk.x,
          LICENSE,
          "inventory"
        ],
        {
          timeout: 15_000,
          windowsHide: true
        }
      );
      assert.match(result.stdout, /V2_CPP_INVENTORY_OK/);
      assert.ok(!result.stdout.includes("CPP-INVENTORY-SERIAL-42"));
      const revealed = await adminGet(
        cppGateway.url,
        "/admin/v2/hardware-inventory/v2-test-user"
      );
      assert.equal(revealed.status, 200);
      const body = await revealed.json();
      assert.equal(
        body.inventory.items[0].value,
        "CPP-INVENTORY-SERIAL-42"
      );
    }
  );

  await context.test(
    "the compiled C++ SDK interoperates with the bounded extended telemetry envelope",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const cppGateway = await startGateway({
        V2_HARDWARE_INVENTORY_MODE: "optional",
        V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64:
          crypto.randomBytes(32).toString("base64")
      });
      const result = await execFile(
        process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
        [
          cppGateway.url,
          APP_ID,
          KEY_ID,
          signingPublicJwk.x,
          LICENSE,
          "extended-inventory"
        ],
        {
          timeout: 30_000,
          windowsHide: true
        }
      );
      assert.match(result.stdout, /V2_CPP_EXTENDED_INVENTORY_OK/);
      assert.ok(!result.stdout.includes("CPP Diagnostic Application"));
      assert.ok(!result.stdout.includes("192.0.2.53"));

      const revealed = await adminGet(
        cppGateway.url,
        "/admin/v2/hardware-inventory/v2-test-user"
      );
      assert.equal(revealed.status, 200);
      const body = await revealed.json();
      assert.equal(body.inventory.item_count, 516);
      assert.equal(body.inventory.consent_version, "interop-privacy-v2");
      assert.ok(
        body.inventory.items.some(
          (item) =>
            item.category === "network" &&
            item.value === "192.0.2.53,2001:db8::53"
        )
      );
    }
  );

  await context.test(
    "the compiled C++ SDK rejects client reentry from an artifact sink",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const cppGateway = await startGateway();
      const result = await execFile(
        process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
        [
          cppGateway.url,
          APP_ID,
          KEY_ID,
          signingPublicJwk.x,
          LICENSE,
          "sink-reentry"
        ],
        {
          timeout: 30_000,
          windowsHide: true
        }
      );
      assert.match(result.stdout, /V2_CPP_SINK_REENTRY_OK/);
      assert.equal(result.stderr, "");
    }
  );

  await context.test(
    "the compiled C++ SDK never exposes an artifact before final digest verification",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const fixture = await startCppEncryptedFailureGateway(
        "artifact_hash_mismatch"
      );
      try {
        const result = await execFile(
          process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
          [
            fixture.url,
            APP_ID,
            KEY_ID,
            signingPublicJwk.x,
            LICENSE,
            "artifact-callback"
          ],
          {
            timeout: 15_000,
            windowsHide: true
          }
        );
        assert.match(
          result.stdout,
          /V2_CPP_UNVERIFIED_SINK_BLOCKED/
        );
      } finally {
        await close(fixture.server);
      }
    }
  );

  await context.test(
    "the compiled C++ SDK recovers a committed session rotation response",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const cppGateway = await startGateway();
      const proxy = await startResponseDroppingProxy(
        cppGateway.url,
        "/v2/auth/rotate"
      );
      try {
        const result = await execFile(
          process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
          [
            proxy.url,
            APP_ID,
            KEY_ID,
            signingPublicJwk.x,
            LICENSE
          ],
          {
            timeout: 30_000,
            windowsHide: true
          }
        );
        assert.match(result.stdout, /V2_CPP_INTEROP_OK/);
        assert.equal(result.stderr, "");
        assert.equal(proxy.stats.droppedResponses, 1);
        assert.ok(proxy.stats.matchedRequests >= 2);
      } finally {
        await close(proxy.server);
      }
    }
  );

  await context.test(
    "the compiled C++ SDK recovers a committed artifact redemption response",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const cppGateway = await startGateway();
      const proxy = await startResponseDroppingProxy(
        cppGateway.url,
        "/v2/artifact/redeem"
      );
      try {
        const result = await execFile(
          process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
          [
            proxy.url,
            APP_ID,
            KEY_ID,
            signingPublicJwk.x,
            LICENSE
          ],
          {
            timeout: 30_000,
            windowsHide: true
          }
        );
        assert.match(result.stdout, /V2_CPP_INTEROP_OK/);
        assert.equal(result.stderr, "");
        assert.equal(proxy.stats.droppedResponses, 1);
        assert.ok(proxy.stats.matchedRequests >= 2);
      } finally {
        await close(proxy.server);
      }
    }
  );

  await context.test(
    "the compiled C++ SDK retries a chunk after a committed response is lost",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const cppGateway = await startGateway();
      const proxy = await startResponseDroppingProxy(
        cppGateway.url,
        "/v2/artifact/chunk"
      );
      try {
        const result = await execFile(
          process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
          [
            proxy.url,
            APP_ID,
            KEY_ID,
            signingPublicJwk.x,
            LICENSE
          ],
          {
            timeout: 30_000,
            windowsHide: true
          }
        );
        assert.match(result.stdout, /V2_CPP_INTEROP_OK/);
        assert.equal(result.stderr, "");
        assert.equal(proxy.stats.droppedResponses, 1);
        assert.ok(proxy.stats.matchedRequests >= 2);
      } finally {
        await close(proxy.server);
      }
    }
  );

  await context.test(
    "the compiled C++ SDK rejects a tampered signed loader status",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const now = Math.floor(Date.now() / 1000);
      const manifest = signCompact({
        version: 2,
        type: "loader_status",
        key_id: KEY_ID,
        application_id: APP_ID,
        status: "online",
        title: "Service online",
        message: "Trusted message",
        revision: "AQEBAQEBAQEBAQEB",
        updated_at: new Date().toISOString(),
        issued_at: now,
        expires_at: now + 30
      });
      const server = http.createServer((_req, res) => {
        sendJson(res, 200, {
          success: true,
          status: "online",
          title: "Service online",
          message: "Tampered message",
          revision: "AQEBAQEBAQEBAQEB",
          updated_at: JSON.parse(
            Buffer.from(manifest.split(".")[2], "base64url").toString("utf8")
          ).updated_at,
          manifest
        });
      });
      await listen(server, 0);
      const url = `http://127.0.0.1:${server.address().port}`;
      try {
        await assert.rejects(
          execFile(
            process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
            [url, APP_ID, KEY_ID, signingPublicJwk.x, LICENSE],
            {
              timeout: 10_000,
              windowsHide: true
            }
          ),
          (error) => {
            assert.match(
              error.stderr,
              /loader_manifest_signature_invalid/
            );
            return true;
          }
        );
      } finally {
        await close(server);
      }
    }
  );

  await context.test(
    "the compiled C++ SDK enforces bounded canonical loader status metadata",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const now = Math.floor(Date.now() / 1000);
      const valid = {
        status: "online",
        title: "Service online",
        message: "Trusted message",
        revision: "AQEBAQEBAQEBAQEB",
        updated_at: new Date().toISOString()
      };
      for (const testCase of [
        { payload: { ...valid, title: "x".repeat(121) } },
        { payload: { ...valid, message: "unsafe\u000bmessage" } },
        { payload: { ...valid, revision: "invalid" } },
        {
          payload: {
            ...valid,
            updated_at: `${valid.updated_at.slice(0, 19)}Z`
          }
        },
        { payload: valid, success: false },
        { payload: valid, unexpectedBodyField: true }
      ]) {
        const manifest = signCompact({
          version: 2,
          type: "loader_status",
          key_id: KEY_ID,
          application_id: APP_ID,
          ...testCase.payload,
          issued_at: now,
          expires_at: now + 30
        });
        const body = {
          success: testCase.success ?? true,
          ...testCase.payload,
          manifest
        };
        if (testCase.unexpectedBodyField) {
          body.unexpected = "must-not-be-ignored";
        }
        const server = http.createServer((_req, res) => {
          sendJson(res, 200, body);
        });
        await listen(server, 0);
        const url = `http://127.0.0.1:${server.address().port}`;
        try {
          await assert.rejects(
            execFile(
              process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
              [
                url,
                APP_ID,
                KEY_ID,
                signingPublicJwk.x,
                LICENSE,
                "status"
              ],
              {
                timeout: 10_000,
                windowsHide: true
              }
            ),
            (error) => {
              assert.match(
                error.stderr,
                /loader_manifest_signature_invalid/
              );
              return true;
            }
          );
        } finally {
          await close(server);
        }
      }
    }
  );

  await context.test(
    "the compiled C++ SDK rejects signed tokens with schema-confusion fields",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const now = Math.floor(Date.now() / 1000);
      const updatedAt = new Date().toISOString();
      const manifest = signCompact({
        version: 2,
        type: "loader_status",
        key_id: KEY_ID,
        application_id: APP_ID,
        status: "online",
        title: "Service online",
        message: "Trusted message",
        revision: "AQEBAQEBAQEBAQEB",
        updated_at: updatedAt,
        issued_at: now,
        expires_at: now + 30,
        unexpected_authorization: "must-not-be-ignored"
      });
      const server = http.createServer((_req, res) => {
        sendJson(res, 200, {
          success: true,
          status: "online",
          title: "Service online",
          message: "Trusted message",
          revision: "AQEBAQEBAQEBAQEB",
          updated_at: updatedAt,
          manifest
        });
      });
      await listen(server, 0);
      const url = `http://127.0.0.1:${server.address().port}`;
      try {
        await assert.rejects(
          execFile(
            process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
            [
              url,
              APP_ID,
              KEY_ID,
              signingPublicJwk.x,
              LICENSE,
              "status"
            ],
            {
              timeout: 10_000,
              windowsHide: true
            }
          ),
          (error) => {
            assert.match(error.stderr, /server_payload_invalid/);
            return true;
          }
        );
      } finally {
        await close(server);
      }
    }
  );

  await context.test(
    "the compiled C++ SDK fails closed on type-confused server JSON",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const now = Math.floor(Date.now() / 1000);
      const updatedAt = new Date().toISOString();
      const statusManifest = signCompact({
        version: 2,
        type: "loader_status",
        key_id: KEY_ID,
        application_id: APP_ID,
        status: "online",
        title: "Service online",
        message: "Trusted message",
        revision: "AQEBAQEBAQEBAQEB",
        updated_at: updatedAt,
        issued_at: now,
        expires_at: now + 30
      });
      const validStatus = {
        success: true,
        status: "online",
        title: "Service online",
        message: "Trusted message",
        revision: "AQEBAQEBAQEBAQEB",
        updated_at: updatedAt,
        manifest: statusManifest
      };

      for (const testCase of [
        {
          body: [],
          expected: "loader_manifest_signature_invalid"
        },
        {
          body: {
            ...validStatus,
            success: { nested: true },
            revision: ["AQEBAQEBAQEBAQEB"]
          },
          expected: "loader_manifest_signature_invalid"
        },
        {
          body: {
            ...validStatus,
            manifest: { signed: false }
          },
          expected: "loader_manifest_signature_missing"
        }
      ]) {
        const server = http.createServer((_req, res) => {
          sendJson(res, 200, testCase.body);
        });
        await listen(server, 0);
        const url = `http://127.0.0.1:${server.address().port}`;
        try {
          await assert.rejects(
            execFile(
              process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
              [
                url,
                APP_ID,
                KEY_ID,
                signingPublicJwk.x,
                LICENSE,
                "status"
              ],
              {
                timeout: 10_000,
                windowsHide: true
              }
            ),
            (error) => {
              assert.match(error.stderr, new RegExp(testCase.expected));
              assert.doesNotMatch(error.stderr, /json\.exception|type_error/i);
              return true;
            }
          );
        } finally {
          await close(server);
        }
      }

      for (const invalidVersion of [
        null,
        true,
        "2",
        [],
        {},
        -1
      ]) {
        const challenge = signCompact({
          version: invalidVersion,
          type: "login_challenge",
          key_id: KEY_ID,
          issued_at: now,
          expires_at: now + 30
        });
        const server = http.createServer((req, res) => {
          if (req.url === "/v2/loader/status") {
            sendJson(res, 200, validStatus);
            return;
          }
          sendJson(res, 200, {
            success: true,
            challenge,
            expires_at: now + 30
          });
        });
        await listen(server, 0);
        const url = `http://127.0.0.1:${server.address().port}`;
        try {
          await assert.rejects(
            execFile(
              process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
              [
                url,
                APP_ID,
                KEY_ID,
                signingPublicJwk.x,
                LICENSE,
                "login"
              ],
              {
                timeout: 10_000,
                windowsHide: true
              }
            ),
            (error) => {
              assert.match(error.stderr, /server_payload_invalid/);
              assert.doesNotMatch(error.stderr, /json\.exception|type_error/i);
              return true;
            }
          );
        } finally {
          await close(server);
        }
      }

      let grantChallengeRequest;
      let grantChallengePayload;
      let grantChallenge;
      let grantPreAuthKey;
      const grantServer = http.createServer(async (req, res) => {
        if (req.url === "/v2/loader/status") {
          sendJson(res, 200, validStatus);
          return;
        }
        if (req.url === "/v2/auth/challenge") {
          grantChallengeRequest = JSON.parse(await readBody(req));
          const preAuthKeys = crypto.generateKeyPairSync("x25519");
          const preAuthPublicJwk = preAuthKeys.publicKey.export({
            format: "jwk"
          });
          grantChallengePayload = {
            version: 2,
            type: "login_challenge",
            key_id: KEY_ID,
            application_id: grantChallengeRequest.application_id,
            challenge_id: crypto.randomBytes(24).toString("base64url"),
            loader_version: grantChallengeRequest.loader_version,
            client_nonce: grantChallengeRequest.client_nonce,
            client_public_key: grantChallengeRequest.client_public_key,
            preauth_server_public_key: preAuthPublicJwk.x,
            device_key_id: grantChallengeRequest.device_key.key_id,
            issued_at: now,
            expires_at: now + 30
          };
          grantPreAuthKey = derivePreAuthServerTestKey(
            grantChallengeRequest,
            grantChallengePayload,
            preAuthKeys.privateKey
          );
          grantChallenge = signCompact(grantChallengePayload);
          sendJson(res, 200, {
            success: true,
            challenge: grantChallenge,
            expires_at: grantChallengePayload.expires_at
          });
          return;
        }
        if (
          !grantChallenge ||
          !grantChallengePayload ||
          !grantPreAuthKey
        ) {
          sendJson(res, 500, { success: false });
          return;
        }
        sendJson(
          res,
          200,
          encryptPreAuthTestPayload({
            payload: {
              success: true,
              grant: ["not", "a", "token"]
            },
            key: grantPreAuthKey,
            challenge: grantChallenge,
            challengeId: grantChallengePayload.challenge_id,
            direction: "response"
          })
        );
      });
      await listen(grantServer, 0);
      const grantUrl =
        `http://127.0.0.1:${grantServer.address().port}`;
      try {
        await assert.rejects(
          execFile(
            process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
            [
              grantUrl,
              APP_ID,
              KEY_ID,
              signingPublicJwk.x,
              LICENSE,
              "login"
            ],
            {
              timeout: 10_000,
              windowsHide: true
            }
          ),
          (error) => {
            assert.match(error.stderr, /preauth_payload_invalid/);
            assert.doesNotMatch(error.stderr, /json\.exception|type_error/i);
            return true;
          }
        );
      } finally {
        await close(grantServer);
      }
    }
  );

  await context.test(
    "the compiled C++ SDK accepts the exact legacy V2 login payload",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const fixture = await startCppEncryptedFailureGateway(
        "legacy_login_payload"
      );
      try {
        const result = await execFile(
          process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
          [
            fixture.url,
            APP_ID,
            KEY_ID,
            signingPublicJwk.x,
            LICENSE,
            "login"
          ],
          {
            timeout: 10_000,
            windowsHide: true
          }
        );
        assert.match(result.stdout, /V2_CPP_LOGIN_OK/);
      } finally {
        await close(fixture.server);
      }
    }
  );

  await context.test(
    "the compiled C++ SDK accepts the prior V2 membership schema",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const fixture = await startCppEncryptedFailureGateway(
        "legacy_membership"
      );
      try {
        const result = await execFile(
          process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
          [
            fixture.url,
            APP_ID,
            KEY_ID,
            signingPublicJwk.x,
            LICENSE,
            "session"
          ],
          {
            timeout: 10_000,
            windowsHide: true
          }
        );
        assert.match(result.stdout, /V2_CPP_SESSION_OK/);
      } finally {
        await close(fixture.server);
      }
    }
  );

  await context.test(
    "the compiled C++ SDK preserves encrypted response failure classes",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      for (const testCase of [
        {
          mode: "invalid_json",
          expected: "invalid_gateway_json"
        },
        {
          mode: "wrong_nonce",
          expected: "session_payload_invalid"
        },
        {
          mode: "invalid_auth_tag",
          expected: "session_payload_invalid"
        },
        {
          mode: "session_status_mismatch",
          expected: "session_payload_invalid"
        },
        {
          mode: "preauth_status_mismatch",
          expected: "preauth_payload_invalid"
        },
        {
          mode: "challenge_extra_field",
          expected: "login_challenge_response_invalid"
        },
        {
          mode: "preauth_extra_field",
          expected: "preauth_payload_invalid"
        },
        {
          mode: "session_extra_field",
          expected: "session_response_invalid"
        },
        {
          mode: "membership_inconsistent",
          expected: "session_response_invalid"
        }
      ]) {
        const fixture = await startCppEncryptedFailureGateway(
          testCase.mode
        );
        try {
          await assert.rejects(
            execFile(
              process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
              [
                fixture.url,
                APP_ID,
                KEY_ID,
                signingPublicJwk.x,
                LICENSE,
                "session"
              ],
              {
                timeout: 10_000,
                windowsHide: true
              }
            ),
            (error) => {
              assert.match(
                error.stderr,
                new RegExp(testCase.expected)
              );
              assert.doesNotMatch(
                error.stderr,
                /json\.exception|type_error|crypto_failed/i
              );
              return true;
            }
          );
        } finally {
          await close(fixture.server);
        }
      }
    }
  );

  await context.test(
    "the compiled C++ SDK rejects unsigned and replay-bound plaintext errors",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      for (const mode of [
        "unsigned",
        "wrong_request_binding",
        "unsigned_extra_field",
        "success_type_confusion"
      ]) {
        const now = Math.floor(Date.now() / 1000);
        const updatedAt = new Date().toISOString();
        const statusManifest = signCompact({
          version: 2,
          type: "loader_status",
          key_id: KEY_ID,
          application_id: APP_ID,
          status: "online",
          title: "Service online",
          message: "Trusted message",
          revision: "AQEBAQEBAQEBAQEB",
          updated_at: updatedAt,
          issued_at: now,
          expires_at: now + 30
        });
        const server = http.createServer(async (req, res) => {
          if (req.url === "/v2/loader/status") {
            sendJson(res, 200, {
              success: true,
              status: "online",
              title: "Service online",
              message: "Trusted message",
              revision: "AQEBAQEBAQEBAQEB",
              updated_at: updatedAt,
              manifest: statusManifest
            });
            return;
          }
          const requestBody = await readBody(req);
          const body = {
            success: false,
            error: "Invalid request.",
            code: "invalid_request"
          };
          if (mode === "unsigned_extra_field") {
            body.unexpected = "not-covered-by-the-error-proof";
          }
          if (mode === "success_type_confusion") {
            body.success = "false";
          }
          if (mode !== "unsigned") {
            body.error_proof = signCompact({
              version: 2,
              type: "error_response",
              key_id: KEY_ID,
              application_id: APP_ID,
              method: "POST",
              path: "/v2/auth/challenge",
              status_code: 400,
              request_body_sha256:
                mode === "wrong_request_binding"
                  ? "0".repeat(64)
                  : crypto
                      .createHash("sha256")
                      .update(requestBody, "utf8")
                      .digest("hex"),
              request_nonce: "",
              code: body.code,
              error: body.error,
              title: "",
              message: "",
              issued_at: now,
              expires_at: now + 30
            });
          }
          sendJson(res, 400, body);
        });
        await listen(server, 0);
        const url = `http://127.0.0.1:${server.address().port}`;
        try {
          await assert.rejects(
            execFile(
              process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
              [url, APP_ID, KEY_ID, signingPublicJwk.x, LICENSE],
              {
                timeout: 10_000,
                windowsHide: true
              }
            ),
            (error) => {
              const expected =
                mode === "unsigned"
                  ? "error_response_signature_missing"
                  : mode === "wrong_request_binding"
                    ? "error_response_signature_invalid"
                    : "error_response_schema_invalid";
              assert.match(
                error.stderr,
                new RegExp(expected)
              );
              return true;
            }
          );
        } finally {
          await close(server);
        }
      }
    }
  );

  await context.test(
    "the compiled C++ SDK accepts an exactly shaped signed loader update error",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      const now = Math.floor(Date.now() / 1000);
      const updatedAt = new Date().toISOString();
      const revision = "AQEBAQEBAQEBAQEB";
      const title = "Loader maintenance";
      const message = "Install the approved loader update.";
      const statusManifest = signCompact({
        version: 2,
        type: "loader_status",
        key_id: KEY_ID,
        application_id: APP_ID,
        status: "online",
        title: "Service online",
        message: "Trusted message",
        revision,
        updated_at: updatedAt,
        issued_at: now,
        expires_at: now + 30
      });
      const manifest = {
        schema: "rageauth.loader.manifest.v1",
        status: "update",
        title,
        message,
        revision,
        updated_at: updatedAt
      };
      const server = http.createServer(async (req, res) => {
        if (req.url === "/v2/loader/status") {
          sendJson(res, 200, {
            success: true,
            status: "online",
            title: "Service online",
            message: "Trusted message",
            revision,
            updated_at: updatedAt,
            manifest: statusManifest
          });
          return;
        }

        const requestBody = await readBody(req);
        sendJson(res, 423, {
          success: false,
          error: message,
          code: "loader_update_required",
          status: "update",
          title,
          message,
          revision,
          updated_at: updatedAt,
          manifest,
          manifest_signature:
            "v1,hmac-sha256," + Buffer.alloc(32, 1).toString("base64url"),
          error_proof: signCompact({
            version: 2,
            type: "error_response",
            key_id: KEY_ID,
            application_id: APP_ID,
            method: "POST",
            path: "/v2/auth/challenge",
            status_code: 423,
            request_body_sha256: crypto
              .createHash("sha256")
              .update(requestBody, "utf8")
              .digest("hex"),
            request_nonce: "",
            code: "loader_update_required",
            error: message,
            title,
            message,
            issued_at: now,
            expires_at: now + 30
          })
        });
      });
      await listen(server, 0);
      const url = `http://127.0.0.1:${server.address().port}`;
      try {
        await assert.rejects(
          execFile(
            process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
            [url, APP_ID, KEY_ID, signingPublicJwk.x, LICENSE],
            {
              timeout: 10_000,
              windowsHide: true
            }
          ),
          (error) => {
            assert.match(
              error.stderr,
              /loader_update_required: Install the approved loader update\./
            );
            assert.doesNotMatch(
              error.stderr,
              /error_response_(?:schema|signature)_(?:invalid|missing)/
            );
            return true;
          }
        );
      } finally {
        await close(server);
      }
    }
  );

  await context.test(
    "the compiled C++ SDK rejects signed loader update display spoofing",
    {
      skip: !process.env.RAGEAUTH_V2_CPP_INTEROP_EXE
    },
    async () => {
      for (const title of [
        "Trusted\u202Eexe.txt",
        "Trusted\u2028maintenance"
      ]) {
        const now = Math.floor(Date.now() / 1000);
        const updatedAt = new Date().toISOString();
        const revision = "AQEBAQEBAQEBAQEB";
        const message = "Install the approved loader update.";
        const statusManifest = signCompact({
          version: 2,
          type: "loader_status",
          key_id: KEY_ID,
          application_id: APP_ID,
          status: "online",
          title: "Service online",
          message: "Trusted message",
          revision,
          updated_at: updatedAt,
          issued_at: now,
          expires_at: now + 30
        });
        const server = http.createServer(async (req, res) => {
          if (req.url === "/v2/loader/status") {
            sendJson(res, 200, {
              success: true,
              status: "online",
              title: "Service online",
              message: "Trusted message",
              revision,
              updated_at: updatedAt,
              manifest: statusManifest
            });
            return;
          }

          const requestBody = await readBody(req);
          sendJson(res, 423, {
            success: false,
            error: message,
            code: "loader_update_required",
            status: "update",
            title,
            message,
            revision,
            updated_at: updatedAt,
            manifest: {
              schema: "rageauth.loader.manifest.v1",
              status: "update",
              title,
              message,
              revision,
              updated_at: updatedAt
            },
            manifest_signature:
              "v1,hmac-sha256," + Buffer.alloc(32, 1).toString("base64url"),
            error_proof: signCompact({
              version: 2,
              type: "error_response",
              key_id: KEY_ID,
              application_id: APP_ID,
              method: "POST",
              path: "/v2/auth/challenge",
              status_code: 423,
              request_body_sha256: crypto
                .createHash("sha256")
                .update(requestBody, "utf8")
                .digest("hex"),
              request_nonce: "",
              code: "loader_update_required",
              error: message,
              title,
              message,
              issued_at: now,
              expires_at: now + 30
            })
          });
        });
        await listen(server, 0);
        const url = `http://127.0.0.1:${server.address().port}`;
        try {
          await assert.rejects(
            execFile(
              process.env.RAGEAUTH_V2_CPP_INTEROP_EXE,
              [url, APP_ID, KEY_ID, signingPublicJwk.x, LICENSE],
              {
                timeout: 10_000,
                windowsHide: true
              }
            ),
            (error) => {
              assert.match(error.stderr, /error_response_schema_invalid/);
              return true;
            }
          );
        } finally {
          await close(server);
        }
      }
    }
  );
});

test("global IP ceiling covers unknown routes while health probes remain exempt", async () => {
  const gateway = await startGateway({
    GLOBAL_IP_RATE_LIMIT: "100"
  });

  for (let index = 0; index < 100; index += 1) {
    const response = await postJson(
      `${gateway.url}/unregistered-route`,
      { attempt: index }
    );
    assert.equal(response.status, 404, `unknown request ${index + 1}`);
    assert.equal(response.headers.get("ratelimit-limit"), "100");
  }

  const limited = await postJson(
    `${gateway.url}/another-unregistered-route`,
    { attempt: 101 }
  );
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get("ratelimit-limit"), "100");
  assert.equal(limited.headers.get("ratelimit-remaining"), "0");
  assert.deepEqual(await limited.json(), {
    success: false,
    error: "Too many requests.",
    code: "rate_limited"
  });

  for (const path of ["/health/live", "/health", "/health/ready"]) {
    const response = await fetch(`${gateway.url}${path}`);
    assert.equal(response.status, 200, path);
  }
});

async function loginV2(baseUrl) {
  const material = createClientMaterial();
  const prepared = await prepareLogin(baseUrl, material);
  const response = await postJson(
    `${baseUrl}/v2/auth/login`,
    prepared.loginBody
  );
  const encryptedBody = await response.json();
  const body = decryptPreAuthTestPayload({
    envelope: encryptedBody,
    key: prepared.preAuthKey,
    challenge: prepared.challenge,
    challengeId: prepared.challengePayload.challenge_id,
    direction: "response"
  });
  prepared.preAuthKey.fill(0);
  assert.equal(body.success, true);
  const {
    preAuthKey: _preAuthKey,
    loginPayload: _loginPayload,
    ...preparedContext
  } = prepared;
  const context = {
    ...material,
    ...preparedContext,
    grant: body.grant,
    expectedApplicationId: APP_ID
  };
  const payload = validateGrant(body.grant, context);
  return {
    ...context,
    response,
    payload
  };
}

async function submitPreparedLogin(baseUrl, prepared) {
  const response = await postJson(
    `${baseUrl}/v2/auth/login`,
    prepared.loginBody
  );
  const encryptedBody = await response.json();
  const body = decryptPreAuthTestPayload({
    envelope: encryptedBody,
    key: prepared.preAuthKey,
    challenge: prepared.challenge,
    challengeId: prepared.challengePayload.challenge_id,
    direction: "response",
    statusCode: response.status
  });
  prepared.preAuthKey.fill(0);
  return { response, body };
}

function createClientMaterial(keys = deviceKeys) {
  const ephemeral = crypto.generateKeyPairSync("x25519");
  const devicePublicJwk = keys.publicKey.export({ format: "jwk" });
  const x = Buffer.from(devicePublicJwk.x, "base64url");
  const y = Buffer.from(devicePublicJwk.y, "base64url");
  return {
    clientPrivateKey: ephemeral.privateKey,
    clientPublicJwk: ephemeral.publicKey.export({ format: "jwk" }),
    clientNonce: random32(),
    devicePrivateKey: keys.privateKey,
    deviceIdentity: {
      algorithm: "ecdsa-p256-sha256",
      key_id: crypto
        .createHash("sha256")
        .update(Buffer.concat([Buffer.from([0x04]), x, y]))
        .digest("hex"),
      x: devicePublicJwk.x,
      y: devicePublicJwk.y,
      storage: "software"
    }
  };
}

function challengeBody(material) {
  return {
    application_id: APP_ID,
    loader_version: LOADER_VERSION,
    client_nonce: material.clientNonce,
    client_public_key: material.clientPublicJwk.x,
    device_key: material.deviceIdentity
  };
}

async function prepareLogin(baseUrl, material) {
  const challengeRequest = challengeBody(material);
  const challengeResponse = await postJson(
    `${baseUrl}/v2/auth/challenge`,
    challengeRequest
  );
  assert.equal(challengeResponse.status, 200);
  const challengeBodyResponse = await challengeResponse.json();
  const challengePayload = validateCompactSignature(
    challengeBodyResponse.challenge,
    signingKeys.publicKey
  );
  assert.equal(challengePayload.type, "login_challenge");
  assert.equal(challengePayload.application_id, APP_ID);
  assert.equal(challengePayload.client_nonce, material.clientNonce);
  assert.equal(challengePayload.client_public_key, material.clientPublicJwk.x);
  assert.equal(challengePayload.device_key_id, material.deviceIdentity.key_id);
  assert.match(challengePayload.preauth_server_public_key, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(challengePayload.loader_version, LOADER_VERSION);

  const preAuthKey = derivePreAuthTestKey(material, challengePayload);
  const signature = crypto
    .sign(
      "sha256",
      Buffer.from(
        `rageauth-v2-device-proof/v1\n${challengeBodyResponse.challenge}`,
        "utf8"
      ),
      {
        key: material.devicePrivateKey,
        dsaEncoding: "ieee-p1363"
      }
    )
    .toString("base64url");
  const fingerprintComponents = FINGERPRINT_COMPONENTS
    .map((component) => component.kind === "device_key_anchor"
      ? {
          ...component,
          digest: componentDigest(
            "device_key_anchor",
            material.deviceIdentity.key_id.toUpperCase()
          )
        }
      : { ...component })
    .sort((left, right) =>
      left.kind.localeCompare(right.kind) ||
      left.digest.localeCompare(right.digest)
    );
  const fingerprint = deriveFingerprint(fingerprintComponents);
  const loginPayload = {
    license: LICENSE,
    ...challengeRequest,
    hardware_id: fingerprint.hardwareId,
    gpu_hardware_id: fingerprint.gpuHardwareId,
    device_snapshot_digest: fingerprint.snapshotDigest,
    components: fingerprintComponents,
    challenge: challengeBodyResponse.challenge,
    device_key: {
      ...material.deviceIdentity,
      signature
    }
  };
  return {
    challengePayload,
    challenge: challengeBodyResponse.challenge,
    preAuthKey,
    loginPayload,
    loginBody: encryptPreparedLogin({
      loginPayload,
      preAuthKey,
      challenge: challengeBodyResponse.challenge,
      challengeId: challengePayload.challenge_id
    })
  };
}

function derivePreAuthTestKey(material, challengePayload) {
  const serverPublic = crypto.createPublicKey({
    key: {
      kty: "OKP",
      crv: "X25519",
      x: challengePayload.preauth_server_public_key
    },
    format: "jwk"
  });
  const shared = crypto.diffieHellman({
    privateKey: material.clientPrivateKey,
    publicKey: serverPublic
  });
  try {
    return derivePreAuthTestKeyFromShared(shared, challengePayload);
  } finally {
    shared.fill(0);
  }
}

function derivePreAuthServerTestKey(
  challengeRequest,
  challengePayload,
  serverPrivateKey
) {
  const clientPublic = crypto.createPublicKey({
    key: {
      kty: "OKP",
      crv: "X25519",
      x: challengeRequest.client_public_key
    },
    format: "jwk"
  });
  const shared = crypto.diffieHellman({
    privateKey: serverPrivateKey,
    publicKey: clientPublic
  });
  try {
    return derivePreAuthTestKeyFromShared(shared, challengePayload);
  } finally {
    shared.fill(0);
  }
}

function derivePreAuthTestKeyFromShared(shared, challengePayload) {
  const saltMaterial = Buffer.from(
    [
      "rageauth-v2/preauth-salt/v1",
      challengePayload.application_id,
      challengePayload.challenge_id,
      challengePayload.client_nonce,
      challengePayload.client_public_key,
      challengePayload.preauth_server_public_key,
      challengePayload.device_key_id,
      challengePayload.loader_version
    ].join("\n"),
    "utf8"
  );
  const salt = crypto.createHash("sha256").update(saltMaterial).digest();
  const context = Buffer.from(
    "rageauth-v2/preauth-envelope/aes-256-gcm/v1",
    "utf8"
  );
  try {
    return Buffer.from(
      crypto.hkdfSync("sha256", shared, salt, context, 32)
    );
  } finally {
    saltMaterial.fill(0);
    salt.fill(0);
    context.fill(0);
  }
}

function encryptPreparedLogin(input) {
  return {
    challenge: input.challenge,
    envelope: encryptPreAuthTestPayload({
      payload: input.loginPayload,
      key: input.preAuthKey,
      challenge: input.challenge,
      challengeId: input.challengeId,
      direction: "request"
    })
  };
}

function reencryptPreparedLogin(prepared) {
  prepared.loginBody = encryptPreparedLogin({
    loginPayload: prepared.loginPayload,
    preAuthKey: prepared.preAuthKey,
    challenge: prepared.challenge,
    challengeId: prepared.challengePayload.challenge_id
  });
  return prepared.loginBody;
}

function encryptPreAuthTestPayload(input) {
  const wrapped = paddedPreAuthTestPayload(
    input.payload,
    input.challengeId
  );
  const plaintext = Buffer.from(JSON.stringify(wrapped), "utf8");
  const iv = crypto.randomBytes(12);
  const aad = Buffer.from(
    preAuthTestAad(
      input.direction,
      input.challenge,
      input.statusCode ?? 200
    ),
    "utf8"
  );
  let ciphertext;
  let tag;
  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", input.key, iv);
    cipher.setAAD(aad);
    ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    tag = cipher.getAuthTag();
    return {
      enc: "v2-preauth",
      alg: "aes-256-gcm",
      iv: iv.toString("base64url"),
      ciphertext: ciphertext.toString("base64url"),
      tag: tag.toString("base64url")
    };
  } finally {
    plaintext.fill(0);
    iv.fill(0);
    aad.fill(0);
    ciphertext?.fill(0);
    tag?.fill(0);
  }
}

function decryptPreAuthTestPayload(input) {
  assert.deepEqual(
    Object.keys(input.envelope).sort(),
    ["alg", "ciphertext", "enc", "iv", "tag"]
  );
  assert.equal(input.envelope.enc, "v2-preauth");
  assert.equal(input.envelope.alg, "aes-256-gcm");
  const iv = Buffer.from(input.envelope.iv, "base64url");
  const ciphertext = Buffer.from(input.envelope.ciphertext, "base64url");
  const tag = Buffer.from(input.envelope.tag, "base64url");
  const aad = Buffer.from(
    preAuthTestAad(
      input.direction,
      input.challenge,
      input.statusCode ?? 200
    ),
    "utf8"
  );
  let plaintext;
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", input.key, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    plaintext = Buffer.concat([
      decipher.update(ciphertext),
      decipher.final()
    ]);
    const wrapped = JSON.parse(plaintext.toString("utf8"));
    assert.deepEqual(
      Object.keys(wrapped).sort(),
      ["challenge_id", "padding", "payload", "version"]
    );
    assert.equal(wrapped.version, 2);
    assert.equal(wrapped.challenge_id, input.challengeId);
    assert.match(wrapped.padding, /^[A-Za-z0-9_-]{32,786432}$/);
    return wrapped.payload;
  } finally {
    iv.fill(0);
    ciphertext.fill(0);
    tag.fill(0);
    aad.fill(0);
    plaintext?.fill(0);
  }
}

function paddedPreAuthTestPayload(payload, challengeId) {
  const base = JSON.stringify({
    version: 2,
    challenge_id: challengeId,
    payload,
    padding: ""
  });
  const buckets = [
    4096,
    8192,
    16384,
    32768,
    65536,
    131072,
    262144,
    524288,
    786432
  ];
  const eligible = buckets.filter(
    (bucket) => bucket >= Buffer.byteLength(base, "utf8") + 32
  );
  assert.ok(eligible.length > 0);
  const bucket = eligible[crypto.randomInt(Math.min(2, eligible.length))];
  const targetLength = Math.min(786432, bucket + crypto.randomInt(0, 65));
  const paddingLength = Math.max(
    32,
    targetLength - Buffer.byteLength(base, "utf8")
  );
  const random = crypto.randomBytes(Math.ceil(paddingLength * 0.75) + 1);
  try {
    return {
      version: 2,
      challenge_id: challengeId,
      payload,
      padding: random.toString("base64url").slice(0, paddingLength)
    };
  } finally {
    random.fill(0);
  }
}

function preAuthTestAad(direction, challenge, statusCode = 200) {
  const fields = [
    "rageauth-v2/preauth-envelope/v1",
    direction,
    "POST",
    "/v2/auth/login",
    challenge
  ];
  if (direction === "response") {
    fields.push(String(statusCode));
  }
  return fields.join("\n");
}

function fingerprintComponentsDigest(components) {
  const canonical = components
    .map((component) => ({ ...component }))
    .sort((left, right) =>
      left.kind.localeCompare(right.kind) ||
      left.digest.localeCompare(right.digest)
    )
    .map((component) =>
      `${component.kind}\n${component.digest}\n${component.stability}`
    )
    .join("\n--\n");
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

function componentDigest(kind, normalizedValue) {
  return crypto
    .createHash("sha256")
    .update(
      `rageauth-device-v2|component|${kind}|${normalizedValue}`,
      "utf8"
    )
    .digest("hex");
}

function deriveFingerprint(components) {
  const machineRanks = new Map([
    ["tpm_device_key", 110],
    ["smbios_system_uuid", 100],
    ["baseboard_serial", 95],
    ["system_serial", 90],
    ["device_key_anchor", 85],
    ["machine_guid", 60],
    ["processor_id", 45]
  ]);
  const gpuRanks = new Map([
    ["gpu_vendor_uuid", 130],
    ["gpu_container_id", 120],
    ["gpu_hardware", 110],
    ["gpu_instance", 90],
    ["gpu_fallback", 30]
  ]);
  const frame = (values) => values
    .map((value) => `${Buffer.byteLength(value, "utf8")}:${value};`)
    .join("");
  const anchor = (ranks) => {
    const best = Math.max(
      ...components.map((component) => ranks.get(component.kind) ?? 0)
    );
    return frame(
      components
        .filter((component) => ranks.get(component.kind) === best)
        .map((component) => `${component.kind}=${component.digest}`)
        .sort()
    );
  };
  const digest = (value) =>
    crypto.createHash("sha256").update(value, "utf8").digest("hex");
  const snapshot = frame(
    components
      .map((component) => `${component.kind}=${component.digest}`)
      .sort()
  );
  return {
    hardwareId: `hw2_${digest(
      `rageauth-device-v2|machine-components|${anchor(machineRanks)}`
    )}`,
    gpuHardwareId: `gpu2_${digest(
      `rageauth-device-v2|gpu-components|${anchor(gpuRanks)}`
    )}`,
    snapshotDigest: `dev2_${digest(
      `rageauth-device-v2|snapshot|${snapshot}`
    )}`
  };
}

function validateGrant(token, context) {
  const payload = validateCompactSignature(token, signingKeys.publicKey);
  assert.equal(payload.version, 2);
  assert.equal(payload.type, "login_grant");
  assert.equal(payload.key_id, KEY_ID);
  if (payload.application_id !== context.expectedApplicationId) {
    throw new Error("grant application does not match");
  }
  if (payload.client_nonce !== context.clientNonce) {
    throw new Error("grant client nonce does not match");
  }
  if (payload.client_public_key !== context.clientPublicJwk.x) {
    throw new Error("grant client key does not match");
  }
  const expectedSessionBinding = crypto
    .createHash("sha256")
    .update(
      `rageauth-v2/session-binding/v1\n${payload.session}`,
      "utf8"
    )
    .digest("hex");
  if (payload.session_binding !== expectedSessionBinding) {
    throw new Error("grant session binding does not match");
  }
  if (
    payload.hardware_id !== MACHINE_ID ||
    payload.gpu_hardware_id !== GPU_ID ||
    payload.device_snapshot_digest !== SNAPSHOT ||
    payload.device_key_id !== context.deviceIdentity.key_id ||
    payload.challenge_id !== context.challengePayload.challenge_id ||
    payload.loader_version !== LOADER_VERSION
  ) {
    throw new Error("grant device or loader binding does not match");
  }
  const now = Math.floor(Date.now() / 1000);
  if (payload.issued_at > now + 30 || payload.expires_at <= now) {
    throw new Error("grant time window is invalid");
  }
  return payload;
}

function validateCompactSignature(token, publicKey) {
  const parts = token.split(".");
  assert.equal(parts.length, 4);
  assert.equal(parts[0], "rageauth-v2");
  assert.equal(parts[1], KEY_ID);
  const valid = crypto.verify(
    null,
    Buffer.from(`rageauth-v2\n${parts[1]}\n${parts[2]}`, "utf8"),
    publicKey,
    Buffer.from(parts[3], "base64url")
  );
  if (!valid) {
    throw new Error("compact token signature is invalid");
  }
  return JSON.parse(Buffer.from(parts[2], "base64url").toString("utf8"));
}

function signCompact(payload) {
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const signature = crypto
    .sign(
      null,
      Buffer.from(`rageauth-v2\n${KEY_ID}\n${encoded}`, "utf8"),
      signingKeys.privateKey
    )
    .toString("base64url");
  return `rageauth-v2.${KEY_ID}.${encoded}.${signature}`;
}

async function startCppEncryptedFailureGateway(mode) {
  const now = Math.floor(Date.now() / 1000);
  const updatedAt = new Date().toISOString();
  const statusManifest = signCompact({
    version: 2,
    type: "loader_status",
    key_id: KEY_ID,
    application_id: APP_ID,
    status: "online",
    title: "Service online",
    message: "Trusted message",
    revision: "AQEBAQEBAQEBAQEB",
    updated_at: updatedAt,
    issued_at: now,
    expires_at: now + 30
  });
  let challengeRequest;
  let challengeId;
  let challengePayload;
  let challengeToken;
  let preAuthKey;
  let sessionToken;
  let proofKey;
  let loginDeviceKeyId;
  let loginHardwareId;
  let loginGpuHardwareId;
  let loginLoaderVersion;
  const stats = { challengeAttempts: 0, loginAttempts: 0 };
  const artifactTicket = crypto.randomBytes(32).toString("base64url");
  const downloadToken = crypto.randomBytes(32).toString("base64url");
  const artifactBytes = Buffer.from(
    "authenticated-but-wrong-artifact",
    "utf8"
  );
  const artifactId = "v2-adversarial-artifact";
  const expectedArtifactSha256 = crypto
    .createHash("sha256")
    .update("different-expected-artifact", "utf8")
    .digest("hex");

  const sendEncryptedSessionPayload = (req, res, payload) => {
    if (!sessionToken || !proofKey) {
      throw new Error("session response arrived before login");
    }
    const requestNonce = String(
      req.headers["x-session-nonce"] ?? ""
    );
    const wrapped = JSON.stringify({
      version: 2,
      request_nonce: requestNonce,
      payload,
      padding: crypto.randomBytes(32).toString("base64url")
    });
    const envelope = encryptEnvelope(
      req.url,
      wrapped,
      sessionToken,
      proofKey,
      requestNonce,
      "response"
    );
    res.setHeader("x-session-payload", "encrypted-v2");
    sendJson(res, 200, envelope);
  };

  const server = http.createServer(async (req, res) => {
    try {
      if (req.url === "/v2/loader/status") {
        sendJson(res, 200, {
          success: true,
          status: "online",
          title: "Service online",
          message: "Trusted message",
          revision: "AQEBAQEBAQEBAQEB",
          updated_at: updatedAt,
          manifest: statusManifest
        });
        return;
      }

      if (req.url === "/v2/auth/challenge") {
        stats.challengeAttempts += 1;
        challengeRequest = JSON.parse(await readBody(req));
        challengeId = crypto.randomBytes(24).toString("base64url");
        const preAuthKeys = crypto.generateKeyPairSync("x25519");
        const preAuthPublicJwk = preAuthKeys.publicKey.export({
          format: "jwk"
        });
        challengePayload = {
          version: 2,
          type: "login_challenge",
          key_id: KEY_ID,
          application_id: challengeRequest.application_id,
          challenge_id: challengeId,
          loader_version: challengeRequest.loader_version,
          client_nonce: challengeRequest.client_nonce,
          client_public_key: challengeRequest.client_public_key,
          preauth_server_public_key: preAuthPublicJwk.x,
          device_key_id: challengeRequest.device_key.key_id,
          issued_at: now,
          expires_at: now + 30
        };
        preAuthKey = derivePreAuthServerTestKey(
          challengeRequest,
          challengePayload,
          preAuthKeys.privateKey
        );
        challengeToken = signCompact(challengePayload);
        const challengeResponse = {
          success: true,
          challenge: challengeToken,
          expires_at: challengePayload.expires_at
        };
        if (mode === "challenge_extra_field") {
          challengeResponse.unexpected_authorization = true;
        }
        sendJson(res, 200, challengeResponse);
        return;
      }

      if (req.url === "/v2/auth/login") {
        stats.loginAttempts += 1;
        const loginRequestBody = await readBody(req);
        const wireRequest = JSON.parse(loginRequestBody);
        if (
          !challengeRequest ||
          !challengeId ||
          !challengePayload ||
          !challengeToken ||
          !preAuthKey
        ) {
          throw new Error("login arrived before challenge");
        }
        const loginRequest = decryptPreAuthTestPayload({
          envelope: wireRequest.envelope,
          key: preAuthKey,
          challenge: challengeToken,
          challengeId,
          direction: "request"
        });
        if (
          mode === "transient_network_error" &&
          stats.loginAttempts === 1
        ) {
          const error = "RageAuth validation failed.";
          const code = "network_error";
          const issuedAt = Math.floor(Date.now() / 1000);
          sendJson(res, 502, {
            success: false,
            error,
            code,
            error_proof: signCompact({
              version: 2,
              type: "error_response",
              key_id: KEY_ID,
              application_id: APP_ID,
              method: "POST",
              path: "/v2/auth/login",
              status_code: 502,
              request_body_sha256: crypto
                .createHash("sha256")
                .update(loginRequestBody, "utf8")
                .digest("hex"),
              request_nonce: "",
              code,
              error,
              title: "",
              message: "",
              issued_at: issuedAt,
              expires_at: issuedAt + 30
            })
          });
          return;
        }
        const serverKeys = crypto.generateKeyPairSync("x25519");
        const clientPublicKey = crypto.createPublicKey({
          key: {
            kty: "OKP",
            crv: "X25519",
            x: challengeRequest.client_public_key
          },
          format: "jwk"
        });
        const shared = crypto.diffieHellman({
          privateKey: serverKeys.privateKey,
          publicKey: clientPublicKey
        });
        const salt = crypto
          .createHash("sha256")
          .update(
            [
              "rageauth-v2",
              APP_ID,
              challengeRequest.client_nonce,
              loginRequest.device_snapshot_digest
            ].join("\n"),
            "utf8"
          )
          .digest();
        const proof = Buffer.from(
          crypto.hkdfSync(
            "sha256",
            shared,
            salt,
            Buffer.from("rageauth-v2/session-proof/v1", "utf8"),
            48
          )
        );
        proofKey = proof.toString("base64url");
        shared.fill(0);
        salt.fill(0);
        proof.fill(0);
        sessionToken = crypto.randomBytes(48).toString("base64url");
        loginDeviceKeyId = loginRequest.device_key.key_id;
        loginHardwareId = loginRequest.hardware_id;
        loginGpuHardwareId = loginRequest.gpu_hardware_id;
        loginLoaderVersion = loginRequest.loader_version;
        const serverPublicJwk = serverKeys.publicKey.export({
          format: "jwk"
        });
        const grant = signCompact({
          version: 2,
          type: "login_grant",
          key_id: KEY_ID,
          application_id: APP_ID,
          session: sessionToken,
          session_binding: crypto
            .createHash("sha256")
            .update(
              `rageauth-v2/session-binding/v1\n${sessionToken}`,
              "utf8"
            )
            .digest("hex"),
          client_nonce: challengeRequest.client_nonce,
          client_public_key: challengeRequest.client_public_key,
          server_public_key: serverPublicJwk.x,
          hardware_id: loginRequest.hardware_id,
          gpu_hardware_id: loginRequest.gpu_hardware_id,
          device_snapshot_digest:
            loginRequest.device_snapshot_digest,
          device_key_id: loginRequest.device_key.key_id,
          challenge_id: challengeId,
          loader_version: loginRequest.loader_version,
          issued_at: now,
          expires_at: now + 300
        });
        const loginPayload = {
          success: true,
          grant,
          membership: {
            is_active: true,
            is_lifetime: true,
            active_until: null,
            remaining_seconds: null
          }
        };
        if (mode === "legacy_membership") {
          delete loginPayload.membership.remaining_seconds;
        } else if (mode === "legacy_login_payload") {
          delete loginPayload.membership;
        }
        if (mode === "preauth_extra_field") {
          loginPayload.unexpected_authorization = true;
        }
        const loginResponse = encryptPreAuthTestPayload({
            payload: loginPayload,
            key: preAuthKey,
            challenge: challengeToken,
            challengeId,
            direction: "response"
          });
        sendJson(
          res,
          mode === "preauth_status_mismatch" ? 201 : 200,
          loginResponse
        );
        return;
      }

      if (
        mode === "maintenance_force_apps" &&
        req.url === "/v2/presence/heartbeat"
      ) {
        if (
          !sessionToken ||
          !proofKey ||
          !loginDeviceKeyId ||
          !loginHardwareId ||
          !loginGpuHardwareId ||
          !loginLoaderVersion
        ) {
          throw new Error("maintenance heartbeat arrived before login");
        }
        const issuedAt = Math.floor(Date.now() / 1000);
        const manifest = signCompact({
          version: 2,
          type: "maintenance_restart",
          key_id: KEY_ID,
          application_id: APP_ID,
          command_id: crypto.randomBytes(24).toString("base64url"),
          user_id: "v2-test-user",
          session_binding: crypto
            .createHash("sha256")
            .update(
              `rageauth-v2/session-binding/v1\n${sessionToken}`,
              "utf8"
            )
            .digest("hex"),
          device_key_id: loginDeviceKeyId,
          hardware_id: loginHardwareId,
          gpu_hardware_id: loginGpuHardwareId,
          loader_version: loginLoaderVersion,
          action: "restart",
          requires_user_confirmation: true,
          force_apps_closed: true,
          title: "Unsafe restart",
          message: "This signed command must still be rejected.",
          countdown_seconds: 60,
          command_expires_at: issuedAt + 300,
          issued_at: issuedAt,
          expires_at: issuedAt + 60
        });
        sendEncryptedSessionPayload(req, res, {
          success: true,
          presence_status: "online",
          server_time: new Date().toISOString(),
          next_heartbeat_seconds: 20,
          maintenance_restart: { manifest }
        });
        return;
      }

      if (req.url === "/v2/auth/session") {
        if (!sessionToken || !proofKey) {
          throw new Error("session check arrived before login");
        }
        const requestNonce = String(
          req.headers["x-session-nonce"] ?? ""
        );
        const membership = {
          is_active: true,
          is_lifetime: true,
          active_until:
            mode === "membership_inconsistent"
              ? new Date((now + 300) * 1000).toISOString()
              : null,
          remaining_seconds: null
        };
        if (mode === "legacy_membership") {
          delete membership.remaining_seconds;
        }
        const sessionPayload = {
          success: true,
          user_id: "v2-test-user",
          expires_at: new Date((now + 300) * 1000).toISOString(),
          membership
        };
        if (mode === "session_extra_field") {
          sessionPayload.unexpected_authorization = true;
        }
        const validPayload = JSON.stringify({
          version: 2,
          request_nonce:
            mode === "wrong_nonce"
              ? crypto.randomBytes(24).toString("base64url")
              : requestNonce,
          payload: sessionPayload,
          padding: crypto.randomBytes(32).toString("base64url")
        });
        const envelope = encryptEnvelope(
          "/v2/auth/session",
          mode === "invalid_json" ? "{" : validPayload,
          sessionToken,
          proofKey,
          requestNonce,
          "response"
        );
        if (mode === "invalid_auth_tag") {
          envelope.tag =
            `${envelope.tag[0] === "A" ? "B" : "A"}${envelope.tag.slice(1)}`;
        }
        res.setHeader("x-session-payload", "encrypted-v2");
        sendJson(
          res,
          mode === "session_status_mismatch" ? 201 : 200,
          envelope
        );
        return;
      }

      if (req.url === "/v2/protected/context") {
        sendEncryptedSessionPayload(req, res, {
          success: true,
          application: {
            id: APP_ID,
            name: "RageAuth V2 Test",
            variables: [],
            files: []
          },
          user: {
            id: "v2-test-user",
            username: "v2-license-user",
            membership: {
              is_active: true,
              is_lifetime: true,
              active_until: null,
              remaining_seconds: null
            }
          },
          server_time: new Date().toISOString()
        });
        return;
      }

      if (
        mode === "artifact_hash_mismatch" &&
        req.url === "/v2/protected/action"
      ) {
        sendEncryptedSessionPayload(req, res, {
          success: true,
          artifact_ticket: artifactTicket,
          expires_in: 60,
          artifact_id: artifactId,
          artifact_sha256: expectedArtifactSha256
        });
        return;
      }

      if (
        mode === "artifact_hash_mismatch" &&
        req.url === "/v2/artifact/redeem"
      ) {
        const manifest = signCompact({
          version: 2,
          type: "artifact_manifest",
          key_id: KEY_ID,
          application_id: APP_ID,
          artifact_id: artifactId,
          artifact_sha256: expectedArtifactSha256,
          artifact_size: artifactBytes.length,
          chunk_size: 1024,
          download_token_hash: crypto
            .createHash("sha256")
            .update(downloadToken, "utf8")
            .digest("hex"),
          session_binding: crypto
            .createHash("sha256")
            .update(
              `rageauth-v2/session-binding/v1\n${sessionToken}`,
              "utf8"
            )
            .digest("hex"),
          issued_at: now,
          expires_at: now + 60
        });
        sendEncryptedSessionPayload(req, res, {
          success: true,
          authorization_consumed: true,
          artifact_id: artifactId,
          artifact_sha256: expectedArtifactSha256,
          artifact_size: artifactBytes.length,
          chunk_size: 1024,
          download_token: downloadToken,
          expires_in: 60,
          manifest
        });
        return;
      }

      if (
        mode === "artifact_hash_mismatch" &&
        req.url === "/v2/artifact/chunk"
      ) {
        sendEncryptedSessionPayload(req, res, {
          success: true,
          artifact_id: artifactId,
          artifact_sha256: expectedArtifactSha256,
          offset: 0,
          length: artifactBytes.length,
          final: true,
          chunk_sha256: crypto
            .createHash("sha256")
            .update(artifactBytes)
            .digest("hex"),
          data: artifactBytes.toString("base64url")
        });
        return;
      }

      sendJson(res, 404, { success: false });
    } catch (error) {
      if (!res.headersSent) {
        sendJson(res, 500, {
          success: false,
          error: error instanceof Error ? error.message : "fixture error"
        });
      } else {
        res.destroy();
      }
    }
  });
  await listen(server, 0);
  return {
    server,
    url: `http://127.0.0.1:${server.address().port}`,
    stats
  };
}

function deriveProofKey(login) {
  const serverPublicKey = crypto.createPublicKey({
    key: {
      kty: "OKP",
      crv: "X25519",
      x: login.payload.server_public_key
    },
    format: "jwk"
  });
  const shared = crypto.diffieHellman({
    privateKey: login.clientPrivateKey,
    publicKey: serverPublicKey
  });
  const salt = crypto
    .createHash("sha256")
    .update(
      [
        "rageauth-v2",
        APP_ID,
        login.clientNonce,
        login.payload.device_snapshot_digest
      ].join("\n"),
      "utf8"
    )
    .digest();
  const proof = Buffer.from(
    crypto.hkdfSync(
      "sha256",
      shared,
      salt,
      Buffer.from("rageauth-v2/session-proof/v1", "utf8"),
      48
    )
  ).toString("base64url");
  shared.fill(0);
  salt.fill(0);
  return proof;
}

function deviceBody() {
  return {
    hardware_id: MACHINE_ID,
    gpu_hardware_id: GPU_ID,
    loader_version: LOADER_VERSION
  };
}

function redeemBody(ticket) {
  return {
    ...deviceBody(),
    ticket
  };
}

function secureRequest(path, body, token, proofKey) {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(24).toString("base64url");
  const padded = {
    version: 2,
    request_nonce: nonce,
    payload: body,
    padding: crypto.randomBytes(32).toString("base64url")
  };
  const envelope = encryptEnvelope(
    path,
    JSON.stringify(padded),
    token,
    proofKey,
    nonce,
    "request"
  );
  const serialized = JSON.stringify(envelope);
  return {
    path,
    body: serialized,
    nonce,
    headers: {
      "content-type": "application/json",
      "x-session-payload": "encrypted-v2",
      ...signedHeaders(path, serialized, token, proofKey, timestamp, nonce)
    }
  };
}

function signedHeaders(path, body, token, proofKey, timestamp, nonce) {
  const canonical = [
    "POST",
    path,
    crypto.createHash("sha256").update(body).digest("hex"),
    timestamp,
    nonce,
    token
  ].join("\n");
  const signature = crypto
    .createHmac("sha256", proofKey)
    .update(canonical)
    .digest("base64url");
  return {
    "x-session-timestamp": timestamp,
    "x-session-nonce": nonce,
    "x-session-signature": `v1,hmac-sha256,${signature}`
  };
}

async function sendSecure(baseUrl, request, token, proofKey, extraHeaders = {}) {
  const response = await fetch(`${baseUrl}${request.path}`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      ...request.headers,
      ...extraHeaders
    },
    body: request.body
  });
  const raw = await response.text();
  let body = raw ? JSON.parse(raw) : {};
  const encrypted = response.headers.get("x-session-payload") === "encrypted-v2";
  if (encrypted) {
    const wrapped = JSON.parse(
      decryptEnvelope(
        request.path,
        body,
        token,
        proofKey,
        request.nonce,
        "response",
        response.status
      )
    );
    assert.equal(wrapped.version, 2);
    assert.equal(wrapped.request_nonce, request.nonce);
    assert.equal(typeof wrapped.padding, "string");
    assert.ok(wrapped.padding.length >= 16);
    body = wrapped.payload;
  }
  return { status: response.status, body, encrypted, raw };
}

function encryptEnvelope(
  path,
  plaintext,
  token,
  proofKey,
  nonce,
  direction,
  responseStatus = 200
) {
  const key = deriveEnvelopeKey(
    token,
    proofKey,
    `rageauth-loader-gateway/${direction}/v2`
  );
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const aad = `${direction}\nPOST\n${path}\n${token}\n${nonce}` +
    (direction === "response" ? `\n${responseStatus}` : "");
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const ciphertext = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final()
  ]);
  return {
    enc: "v2",
    alg: "aes-256-gcm",
    iv: iv.toString("base64url"),
    ciphertext: ciphertext.toString("base64url"),
    tag: cipher.getAuthTag().toString("base64url")
  };
}

function decryptEnvelope(
  path,
  envelope,
  token,
  proofKey,
  nonce,
  direction,
  responseStatus = 200
) {
  const key = deriveEnvelopeKey(
    token,
    proofKey,
    `rageauth-loader-gateway/${direction}/v2`
  );
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(envelope.iv, "base64url")
  );
  const aad = `${direction}\nPOST\n${path}\n${token}\n${nonce}` +
    (direction === "response" ? `\n${responseStatus}` : "");
  decipher.setAAD(Buffer.from(aad, "utf8"));
  decipher.setAuthTag(Buffer.from(envelope.tag, "base64url"));
  return Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, "base64url")),
    decipher.final()
  ]).toString("utf8");
}

function deriveEnvelopeKey(token, proofKey, info) {
  return Buffer.from(
    crypto.hkdfSync(
      "sha256",
      Buffer.from(proofKey, "utf8"),
      Buffer.from(token, "utf8"),
      Buffer.from(info, "utf8"),
      32
    )
  );
}

async function startResponseDroppingProxy(targetUrl, dropPath) {
  const target = new URL(targetUrl);
  const stats = {
    matchedRequests: 0,
    droppedResponses: 0
  };
  const server = http.createServer((clientRequest, clientResponse) => {
    if (clientRequest.url === dropPath) {
      stats.matchedRequests += 1;
    }
    const requestHeaders = {
      ...clientRequest.headers,
      host: target.host
    };
    delete requestHeaders.connection;
    delete requestHeaders["proxy-connection"];

    const upstreamRequest = http.request(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port,
        method: clientRequest.method,
        path: clientRequest.url,
        headers: requestHeaders
      },
      (upstreamResponse) => {
        const chunks = [];
        upstreamResponse.on("data", (chunk) => {
          chunks.push(Buffer.from(chunk));
        });
        upstreamResponse.on("end", () => {
          const body = Buffer.concat(chunks);
          for (const chunk of chunks) {
            chunk.fill(0);
          }
          if (
            clientRequest.url === dropPath &&
            stats.droppedResponses === 0
          ) {
            stats.droppedResponses += 1;
            body.fill(0);
            clientRequest.socket.destroy();
            return;
          }
          const responseHeaders = {
            ...upstreamResponse.headers,
            "content-length": String(body.length)
          };
          delete responseHeaders.connection;
          delete responseHeaders["keep-alive"];
          delete responseHeaders["transfer-encoding"];
          clientResponse.writeHead(
            upstreamResponse.statusCode ?? 502,
            responseHeaders
          );
          clientResponse.end(body, () => body.fill(0));
        });
      }
    );
    upstreamRequest.on("error", () => {
      if (!clientResponse.headersSent) {
        clientResponse.writeHead(502, {
          "content-type": "application/json"
        });
        clientResponse.end(
          JSON.stringify({
            success: false,
            error: "Proxy upstream failure."
          })
        );
      } else {
        clientResponse.destroy();
      }
    });
    clientRequest.pipe(upstreamRequest);
  });
  await listen(server, 0);
  return {
    server,
    stats,
    url: `http://127.0.0.1:${server.address().port}`
  };
}

async function startGateway(overrides = {}) {
  const port = await reservePort();
  const env = {
    ...process.env,
    NODE_ENV: "test",
    PORT: String(port),
    RAGEAUTH_BASE_URL: `http://127.0.0.1:${upstreamPort}/api/integration`,
    RAGEAUTH_API_KEY: "test-api-key",
    RAGEAUTH_API_SECRET: "test-api-secret",
    RAGEAUTH_APPLICATION_ID: APP_ID,
    RAGEAUTH_REQUEST_SIGNING_KEY:
      CORE_REQUEST_SIGNING_KEY.toString("base64"),
    RAGEAUTH_RESPONSE_SIGNING_KEY:
      CORE_RESPONSE_SIGNING_KEY.toString("base64"),
    RAGEAUTH_HOST_HEADER: "",
    BACKEND_SESSION_SECRET: "b".repeat(64),
    SESSION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("base64"),
    LOADER_GATEWAY_ADMIN_KEY: ADMIN_KEY,
    ALLOWED_LOADER_VERSIONS: LOADER_VERSION,
    SESSION_TTL_SECONDS: "300",
    SESSION_PROOF_WINDOW_SECONDS: "30",
    PRESENCE_HEARTBEAT_SECONDS: "10",
    REQUIRE_ENCRYPTED_SESSION_PAYLOADS: "true",
    RECHECK_RAGEAUTH_ON_PROTECTED_ACTION: "true",
    LOGIN_IP_RATE_LIMIT: "1000",
    LOGIN_HWID_RATE_LIMIT: "1000",
    V2_LOGIN_CHALLENGE_RATE_LIMIT: "1000",
    LOADER_STATUS_RATE_LIMIT: "1000",
    SESSION_RATE_LIMIT: "1000",
    ARTIFACT_RATE_LIMIT: "5000",
    ADMIN_RATE_LIMIT: "1000",
    TRUSTED_CLIENT_MODE: "off",
    V2_ENABLED: "true",
    LEGACY_PROTOCOL_ENABLED: "false",
    V2_APPLICATION_ID: APP_ID,
    V2_SIGNING_KEY_ID: KEY_ID,
    V2_SIGNING_PRIVATE_KEY_B64: signingPrivateDer,
    V2_ARTIFACT_ID: ARTIFACT_ID,
    V2_ARTIFACT_SHA256: ARTIFACT_SHA256,
    V2_ARTIFACT_PATH: ARTIFACT_PATH,
    V2_ARTIFACT_CHUNK_BYTES: "8192",
    V2_ARTIFACT_TICKET_TTL_SECONDS: "20",
    V2_REQUIRE_FIRMWARE_ANCHOR: "false",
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
  const startupDeadline = Date.now() + 30_000;
  while (Date.now() < startupDeadline) {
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

async function postJson(url, body, headers = {}) {
  return fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...headers
    },
    body: JSON.stringify(body)
  });
}

function mutateChallengeBody(seed, index) {
  const body = JSON.parse(JSON.stringify(seed));
  const fuzzValues = [
    null,
    true,
    false,
    -1,
    0,
    Number.MAX_SAFE_INTEGER,
    "",
    "x".repeat(4096),
    [],
    [null, { nested: ["value"] }],
    {},
    { __proto_marker__: "rejected", constructor: "rejected" }
  ];
  const value = fuzzValues[index % fuzzValues.length];
  switch (index % 12) {
    case 0:
      body.application_id = value;
      break;
    case 1:
      delete body.loader_version;
      break;
    case 2:
      body.loader_version = value;
      break;
    case 3:
      body.client_nonce = value;
      break;
    case 4:
      body.client_public_key = value;
      break;
    case 5:
      body.device_key = value;
      break;
    case 6:
      body.device_key.algorithm = value;
      break;
    case 7:
      body.device_key.key_id = value;
      break;
    case 8:
      body.device_key.x = value;
      break;
    case 9:
      body.device_key.y = value;
      break;
    case 10:
      body.device_key.storage = value;
      break;
    default:
      body[`unexpected_${index}`] = value;
      break;
  }
  return index % 31 === 0 ? value : body;
}

async function runWithConcurrency(values, concurrency, operation) {
  const output = new Array(values.length);
  let cursor = 0;
  const workers = Array.from(
    { length: Math.min(concurrency, values.length) },
    async () => {
      while (true) {
        const index = cursor;
        cursor += 1;
        if (index >= values.length) {
          return;
        }
        output[index] = await operation(values[index], index);
      }
    }
  );
  await Promise.all(workers);
  return output;
}

async function adminDelete(baseUrl, path) {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = random32();
  const canonical = [
    "DELETE",
    path,
    crypto.createHash("sha256").update("").digest("hex"),
    timestamp,
    nonce
  ].join("\n");
  const signature = crypto
    .createHmac("sha256", ADMIN_KEY)
    .update(canonical, "utf8")
    .digest("base64url");
  return fetch(`${baseUrl}${path}`, {
    method: "DELETE",
    headers: {
      "x-admin-api-key": ADMIN_KEY,
      "x-admin-timestamp": timestamp,
      "x-admin-nonce": nonce,
      "x-admin-signature": `v1,hmac-sha256,${signature}`
    }
  });
}

async function adminPost(baseUrl, path, body) {
  const serialized = JSON.stringify(body);
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = random32();
  const canonical = [
    "POST",
    path,
    crypto.createHash("sha256").update(serialized).digest("hex"),
    timestamp,
    nonce
  ].join("\n");
  const signature = crypto
    .createHmac("sha256", ADMIN_KEY)
    .update(canonical, "utf8")
    .digest("base64url");
  return fetch(`${baseUrl}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-admin-api-key": ADMIN_KEY,
      "x-admin-timestamp": timestamp,
      "x-admin-nonce": nonce,
      "x-admin-signature": `v1,hmac-sha256,${signature}`
    },
    body: serialized
  });
}

async function adminGet(baseUrl, path) {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = random32();
  const canonical = [
    "GET",
    path,
    crypto.createHash("sha256").update("").digest("hex"),
    timestamp,
    nonce
  ].join("\n");
  const signature = crypto
    .createHmac("sha256", ADMIN_KEY)
    .update(canonical, "utf8")
    .digest("base64url");
  return fetch(`${baseUrl}${path}`, {
    headers: {
      "x-admin-api-key": ADMIN_KEY,
      "x-admin-timestamp": timestamp,
      "x-admin-nonce": nonce,
      "x-admin-signature": `v1,hmac-sha256,${signature}`
    }
  });
}

function random32() {
  return crypto.randomBytes(32).toString("base64url");
}

function sendJson(res, status, body) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

function sendCoreJson(req, res, status, body) {
  const serialized = JSON.stringify(body);
  const bodyHash = crypto
    .createHash("sha256")
    .update(serialized, "utf8")
    .digest("hex");
  const responseTimestamp = String(Math.floor(Date.now() / 1000));
  const requestSignature = String(req.headers["x-signature"] ?? "");
  const requestTimestamp = String(req.headers["x-timestamp"] ?? "");
  const requestNonce = String(req.headers["x-nonce"] ?? "");
  const canonical = requestSignature && requestTimestamp && requestNonce
    ? [
        String(status),
        bodyHash,
        requestSignature,
        requestTimestamp,
        requestNonce,
        responseTimestamp
      ].join("\n")
    : [String(status), bodyHash, responseTimestamp].join("\n");
  let signature = `v1,hmac-sha256,${crypto
    .createHmac("sha256", CORE_RESPONSE_SIGNING_KEY)
    .update(canonical, "utf8")
    .digest("base64url")}`;
  if (tamperNextCoreResponseSignature) {
    tamperNextCoreResponseSignature = false;
    signature = `${signature.slice(0, -1)}${
      signature.endsWith("A") ? "B" : "A"
    }`;
  }
  res.writeHead(status, {
    "content-type": "application/json",
    "x-signature": signature,
    "x-timestamp": responseTimestamp
  });
  res.end(serialized);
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
    server.close((error) => {
      if (error) {
        reject(error);
      } else {
        resolve();
      }
    });
  });
}
