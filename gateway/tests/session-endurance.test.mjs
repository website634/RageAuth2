import assert from "node:assert/strict";
import crypto from "node:crypto";
import { mock, test } from "node:test";

process.env.RAGEAUTH_BASE_URL = "https://auth.example.invalid/api/integration";
process.env.RAGEAUTH_API_KEY = "test-api-key";
process.env.RAGEAUTH_API_SECRET = "test-api-secret";
process.env.BACKEND_SESSION_SECRET = "b".repeat(64);
process.env.SESSION_ENCRYPTION_KEY = Buffer.alloc(32, 11).toString("base64");
process.env.SESSION_TTL_SECONDS = "300";
process.env.V2_SESSION_ROTATION_RECOVERY_TTL_SECONDS = "90";
process.env.MAX_CONCURRENT_SESSIONS_PER_USER = "5";
process.env.V2_DEVICE_ATTESTATION_MODE = "off";

const { SessionService } = await import("../dist/services/session.service.js");
const { requireAuthorizedDeviceBinding } = await import("../dist/routes/v2Auth.routes.js");

test("enrolled-key logins remain valid but key replacements require an authorized reset", () => {
  for (const status of ["matched", "current", "none", "bound", "verified"]) {
    assert.doesNotThrow(() => requireAuthorizedDeviceBinding(status));
  }
  for (const status of ["device_key_recovery", "mismatch", "recovered"]) {
    assert.throws(() => requireAuthorizedDeviceBinding(status), {
      publicCode: "device_key_mismatch",
      statusCode: 403
    });
  }
});

const APPLICATION_ID = "00000000-0000-4000-8000-000000000006";
const HARDWARE_ID = "machine-" + "a".repeat(64);
const GPU_HARDWARE_ID = "gpu-" + "b".repeat(64);
const LOADER_VERSION = "2.0.0";

function sessionInput(userId, coreSession) {
  return {
    rageAuthUserId: userId,
    hardwareId: HARDWARE_ID,
    gpuHardwareId: GPU_HARDWARE_ID,
    rageAuthSessionToken: coreSession,
    loaderVersion: LOADER_VERSION,
    ipAddress: "192.0.2.10",
    protocolVersion: 2,
    applicationId: APPLICATION_ID,
    deviceSnapshotDigest: "c".repeat(64),
    deviceKeyId: "d".repeat(64),
    deviceAttestationAssurance: "disabled"
  };
}

function rotationId(index) {
  return crypto
    .createHash("sha256")
    .update(`rageauth-session-endurance-rotation:${index}`, "utf8")
    .digest("base64url");
}

function requestDigest(index) {
  return crypto
    .createHash("sha256")
    .update(`rageauth-session-endurance-request:${index}`, "utf8")
    .digest("hex");
}

test("rotations preserve strict bindings and end at the original absolute deadline", async () => {
  mock.timers.enable({
    apis: ["Date"],
    now: new Date("2026-08-02T00:00:00.000Z")
  });
  const service = new SessionService();

  try {
    const expiring = await service.createSession(
      sessionInput("expiry-boundary-user", "core-expiry-session")
    );
    assert.equal(expiring.expiresIn, 300);

    mock.timers.tick(299_999);
    assert.equal(
      (await service.validateSessionDetailed({
        rawToken: expiring.rawToken,
        hardwareId: HARDWARE_ID,
        gpuHardwareId: GPU_HARDWARE_ID,
        loaderVersion: LOADER_VERSION
      })).failure,
      null
    );
    mock.timers.tick(1);
    assert.equal(
      (await service.validateSessionTokenDetailed(expiring.rawToken)).failure,
      "session_expired"
    );

    let active = await service.createSession(
      sessionInput("week-long-user", "core-session-0")
    );
    const absoluteExpiresAt = service.rotationDeadline(active.session);
    const rotationsBeforeDeadline = 24 * 15 - 1;

    for (let index = 1; index <= rotationsBeforeDeadline; index += 1) {
      mock.timers.tick(240_000);

      const beforeRotation = await service.validateSessionDetailed({
        rawToken: active.rawToken,
        hardwareId: HARDWARE_ID,
        gpuHardwareId: GPU_HARDWARE_ID,
        loaderVersion: LOADER_VERSION
      });
      assert.equal(beforeRotation.failure, null);

      const previousToken = active.rawToken;
      const prepared = service.prepareSession({
        ...sessionInput("week-long-user", `core-session-${index}`),
        absoluteExpiresAt: service.rotationDeadline(active.session)
      });
      active = await service.replaceSession(active.session, prepared, {
        rotationId: rotationId(index),
        requestDigest: requestDigest(index),
        grant: `signed-test-grant-${index}:` + "g".repeat(64)
      });

      assert.equal(
        (await service.validateSessionTokenDetailed(previousToken)).failure,
        "session_revoked"
      );
      assert.equal(
        (await service.validateSessionDetailed({
          rawToken: active.rawToken,
          hardwareId: HARDWARE_ID,
          gpuHardwareId: GPU_HARDWARE_ID,
          loaderVersion: LOADER_VERSION
        })).failure,
        null
      );

      if (index % 100 === 0 || index === rotationsBeforeDeadline) {
        assert.equal(
          (await service.validateSessionDetailed({
            rawToken: active.rawToken,
            hardwareId: `${HARDWARE_ID}-substituted`,
            gpuHardwareId: GPU_HARDWARE_ID,
            loaderVersion: LOADER_VERSION
          })).failure,
          "hwid_mismatch"
        );
        assert.equal(
          (await service.validateSessionDetailed({
            rawToken: active.rawToken,
            hardwareId: HARDWARE_ID,
            gpuHardwareId: `${GPU_HARDWARE_ID}-substituted`,
            loaderVersion: LOADER_VERSION
          })).failure,
          "gpu_hwid_mismatch"
        );
        const visible = await service.listAdminSessions({
          applicationId: APPLICATION_ID,
          limit: 10
        });
        assert.equal(visible.length, 1);
        assert.equal(visible[0]?.user_id, "week-long-user");
      }
    }
    assert.equal(active.session.expiresAt.getTime(), absoluteExpiresAt.getTime());
    mock.timers.tick(239_999);
    assert.equal((await service.validateSessionTokenDetailed(active.rawToken)).failure, null);
    mock.timers.tick(1);
    assert.equal((await service.validateSessionTokenDetailed(active.rawToken)).failure, "session_expired");
    assert.throws(
      () => service.prepareSession({ ...sessionInput("week-long-user", "core-late"), absoluteExpiresAt }),
      { publicCode: "session_expired", statusCode: 401 }
    );
  } finally {
    await service.disconnect();
    mock.timers.reset();
  }
});
