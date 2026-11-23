import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { after, before, test } from "node:test";
import { gzipSync } from "node:zlib";

let coreServer;
let redirectSink;
let corePort;
let sinkRequests = 0;
let offlineCalls = 0;
let mode = "redirect";
let lastAcceptEncoding = "";
let RageAuthService;

before(async () => {
  redirectSink = http.createServer((_req, res) => {
    sinkRequests += 1;
    sendJson(res, 200, { session_token: "stolen" });
  });
  await listen(redirectSink);
  const sinkPort = redirectSink.address().port;

  coreServer = http.createServer(async (req, res) => {
    await readBody(req);
    lastAcceptEncoding = req.headers["accept-encoding"] ?? "";
    if (req.url === "/api/integration/auth/login") {
      if (mode === "redirect") {
        res.writeHead(302, {
          location: `http://127.0.0.1:${sinkPort}/capture`
        });
        res.end();
        return;
      }
      if (mode === "oversized") {
        sendJson(res, 200, {
          session_token: "x".repeat(2048)
        });
        return;
      }
      if (mode === "malformed_login") {
        sendJson(res, 200, { session_token: { nested: true } });
        return;
      }
      if (mode === "unknown_failure_code") {
        sendJson(res, 401, { code: "loader_update_required" });
        return;
      }
      if (mode === "known_failure_code") {
        sendJson(res, 401, { code: "GPU_HWID_MISMATCH" });
        return;
      }
      if (mode === "compressed") {
        const body = gzipSync(
          Buffer.from(
            JSON.stringify({ session_token: "compressed-session" }),
            "utf8"
          )
        );
        res.writeHead(200, {
          "content-type": "application/json",
          "content-encoding": "gzip",
          "content-length": body.length
        });
        res.end(body);
        return;
      }
      if (mode === "invalid_utf8") {
        const body = Buffer.from([
          0x7b,
          0x22,
          0x73,
          0x65,
          0x73,
          0x73,
          0x69,
          0x6f,
          0x6e,
          0x5f,
          0x74,
          0x6f,
          0x6b,
          0x65,
          0x6e,
          0x22,
          0x3a,
          0x22,
          0xc0,
          0xaf,
          0x22,
          0x7d
        ]);
        res.writeHead(200, {
          "content-type": "application/json",
          "content-length": body.length
        });
        res.end(body);
        return;
      }
      sendJson(res, 200, { session_token: "partial-core-session" });
      return;
    }
    if (req.url === "/api/integration/app_context") {
      if (mode === "malformed_membership") {
        sendJson(res, 200, {
          user: {
            id: "malformed-user",
            membership: {
              is_active: true,
              is_lifetime: false,
              active_until: "not-a-date"
            }
          }
        });
        return;
      }
      if (mode === "missing_expiry") {
        sendJson(res, 200, {
          user: {
            id: "missing-expiry-user",
            membership: {
              is_active: true,
              is_lifetime: false,
              active_until: null
            }
          }
        });
        return;
      }
      if (mode === "noncanonical_expiry") {
        sendJson(res, 200, {
          user: {
            id: "noncanonical-expiry-user",
            membership: {
              is_active: true,
              is_lifetime: false,
              active_until: "July 29, 2027 12:00:00 GMT"
            }
          }
        });
        return;
      }
      if (mode === "expired_active") {
        sendJson(res, 200, {
          user: {
            id: "expired-user",
            membership: {
              is_active: true,
              is_lifetime: false,
              active_until: new Date(Date.now() - 60_000).toISOString()
            }
          }
        });
        return;
      }
      sendJson(res, 200, {
        user: {
          id: "inactive-user",
          membership: { is_active: false }
        }
      });
      return;
    }
    if (req.url === "/api/integration/auth/session") {
      sendJson(
        res,
        200,
        mode === "malformed_heartbeat"
          ? { valid: "true", server_time: 123 }
          : { valid: true, server_time: new Date().toISOString() }
      );
      return;
    }
    if (req.url === "/api/integration/auth/presence/offline") {
      offlineCalls += 1;
      sendJson(res, 200, { success: true });
      return;
    }
    sendJson(res, 404, { code: "not_found" });
  });
  await listen(coreServer);
  corePort = coreServer.address().port;

  process.env.NODE_ENV = "test";
  process.env.RAGEAUTH_BASE_URL =
    `http://127.0.0.1:${corePort}/api/integration`;
  process.env.RAGEAUTH_API_KEY = "test-api-key";
  process.env.RAGEAUTH_API_SECRET = "test-api-secret";
  process.env.RAGEAUTH_MAX_RESPONSE_BYTES = "1024";
  process.env.BACKEND_SESSION_SECRET = "b".repeat(64);
  process.env.SESSION_ENCRYPTION_KEY =
    crypto.randomBytes(32).toString("base64");
  ({ RageAuthService } = await import("../dist/services/rageauth.service.js"));
});

after(async () => {
  await Promise.all([
    close(coreServer),
    close(redirectSink)
  ]);
});

test("core redirects are rejected without forwarding API secrets", async () => {
  mode = "redirect";
  sinkRequests = 0;
  const service = new RageAuthService();
  await assert.rejects(
    () => service.loginWithLicense({
      license: "redirect-license",
      hardwareId: "hw2_" + "1".repeat(64),
      gpuHardwareId: "gpu2_" + "2".repeat(64)
    }),
    (error) => error?.publicCode === "network_error"
  );
  assert.equal(sinkRequests, 0);
});

test("oversized core responses are rejected before JSON allocation", async () => {
  mode = "oversized";
  const service = new RageAuthService();
  await assert.rejects(
    () => service.loginWithLicense({
      license: "oversized-license",
      hardwareId: "hw2_" + "1".repeat(64),
      gpuHardwareId: "gpu2_" + "2".repeat(64)
    }),
    (error) => error?.publicCode === "upstream_response_too_large"
  );
});

test("core requests require identity encoding and compressed responses fail closed", async () => {
  mode = "compressed";
  lastAcceptEncoding = "";
  const service = new RageAuthService();
  await assert.rejects(
    () => service.loginWithLicense({
      license: "compressed-license",
      hardwareId: "hw2_" + "1".repeat(64),
      gpuHardwareId: "gpu2_" + "2".repeat(64)
    }),
    (error) =>
      error?.publicCode === "upstream_invalid_response" &&
      error?.auditMetadata?.upstream_response_error === "content_encoding"
  );
  assert.equal(lastAcceptEncoding, "identity");
});

test("core responses reject malformed UTF-8 before schema validation", async () => {
  mode = "invalid_utf8";
  const service = new RageAuthService();
  await assert.rejects(
    () => service.loginWithLicense({
      license: "invalid-utf8-license",
      hardwareId: "hw2_" + "1".repeat(64),
      gpuHardwareId: "gpu2_" + "2".repeat(64)
    }),
    (error) =>
      error?.publicCode === "upstream_invalid_response" &&
      error?.auditMetadata?.upstream_response_error === "json"
  );
});

test("a partially created core session is closed when membership validation fails", async () => {
  mode = "inactive";
  offlineCalls = 0;
  const service = new RageAuthService();
  await assert.rejects(
    () => service.loginWithLicense({
      license: "inactive-license",
      hardwareId: "hw2_" + "1".repeat(64),
      gpuHardwareId: "gpu2_" + "2".repeat(64)
    }),
    (error) => error?.publicCode === "auth_failed"
  );
  assert.equal(offlineCalls, 1);
});

test("signed-but-malformed core login tokens are rejected as dependency failures", async () => {
  mode = "malformed_login";
  const service = new RageAuthService();
  await assert.rejects(
    () => service.loginWithLicense({
      license: "malformed-login",
      hardwareId: "hw2_" + "1".repeat(64),
      gpuHardwareId: "gpu2_" + "2".repeat(64)
    }),
    (error) => error?.publicCode === "upstream_invalid_response"
  );
});

test("only allowlisted core authentication failures become public protocol codes", async () => {
  mode = "unknown_failure_code";
  const service = new RageAuthService();
  await assert.rejects(
    () => service.loginWithLicense({
      license: "unknown-failure-code",
      hardwareId: "hw2_" + "1".repeat(64),
      gpuHardwareId: "gpu2_" + "2".repeat(64)
    }),
    (error) => error?.publicCode === "auth_failed"
  );

  mode = "known_failure_code";
  await assert.rejects(
    () => service.loginWithLicense({
      license: "known-failure-code",
      hardwareId: "hw2_" + "1".repeat(64),
      gpuHardwareId: "gpu2_" + "2".repeat(64)
    }),
    (error) => error?.publicCode === "gpu_hwid_mismatch"
  );
});

test("malformed or incomplete active memberships are rejected and cleaned up", async () => {
  for (const invalidMode of [
    "malformed_membership",
    "missing_expiry",
    "noncanonical_expiry"
  ]) {
    mode = invalidMode;
    offlineCalls = 0;
    const service = new RageAuthService();
    await assert.rejects(
      () => service.loginWithLicense({
        license: invalidMode,
        hardwareId: "hw2_" + "1".repeat(64),
        gpuHardwareId: "gpu2_" + "2".repeat(64)
      }),
      (error) => error?.publicCode === "upstream_invalid_response"
    );
    assert.equal(offlineCalls, 1);
  }
});

test("an expired membership cannot be made active by an inconsistent core flag", async () => {
  mode = "expired_active";
  offlineCalls = 0;
  const service = new RageAuthService();
  await assert.rejects(
    () => service.loginWithLicense({
      license: "expired-active",
      hardwareId: "hw2_" + "1".repeat(64),
      gpuHardwareId: "gpu2_" + "2".repeat(64)
    }),
    (error) => error?.publicCode === "inactive_membership"
  );
  assert.equal(offlineCalls, 1);
});

test("malformed core heartbeat response types fail closed", async () => {
  mode = "malformed_heartbeat";
  const service = new RageAuthService();
  await assert.rejects(
    () => service.heartbeat("partial-core-session"),
    (error) => error?.publicCode === "upstream_invalid_response"
  );
});

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
}

function close(server) {
  return new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
}

function sendJson(res, status, body) {
  const serialized = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(serialized)
  });
  res.end(serialized);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => resolve(body));
    req.on("error", reject);
  });
}
