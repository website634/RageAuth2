import assert from "node:assert/strict";
import crypto from "node:crypto";
import { test } from "node:test";

Object.assign(process.env, {
  NODE_ENV: "test",
  RAGEAUTH_BASE_URL: "https://auth.example.invalid/api/integration",
  RAGEAUTH_API_KEY: "test-api-key",
  RAGEAUTH_API_SECRET: "test-api-secret",
  BACKEND_SESSION_SECRET: "b".repeat(64),
  SESSION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("base64")
});

const { assertAuthenticationDependenciesAvailable } = await import(
  "../dist/services/authenticationDependencies.service.js"
);
const { createErrorHandler } = await import("../dist/utils/errors.js");
const { V2SigningUnavailableError } = await import(
  "../dist/utils/dependencyErrors.js"
);

test("authentication dependencies accept only a healthy core and audit path", async () => {
  await assert.doesNotReject(
    assertAuthenticationDependenciesAvailable(
      healthService(true),
      healthService(true)
    )
  );

  for (const [coreHealthy, auditHealthy, failedDependencies] of [
    [false, true, "core"],
    [true, false, "audit"],
    [false, false, "core,audit"]
  ]) {
    await assert.rejects(
      assertAuthenticationDependenciesAvailable(
        healthService(coreHealthy),
        healthService(auditHealthy)
      ),
      (error) => {
        assert.equal(error?.statusCode, 503);
        assert.equal(error?.publicCode, "network_error");
        assert.equal(error?.publicMessage, "Service temporarily unavailable.");
        assert.deepEqual(error?.auditMetadata, {
          failed_dependencies: failedDependencies
        });
        return true;
      }
    );
  }
});

test("authentication dependencies fail closed when a probe throws", async () => {
  await assert.rejects(
    assertAuthenticationDependenciesAvailable(
      { healthCheck: async () => { throw new Error("core probe failed"); } },
      healthService(true)
    ),
    (error) => error?.publicCode === "network_error"
  );
});

test("transient V2 signer failures become a stable retryable gateway error", () => {
  const recorded = [];
  const response = responseRecorder();
  createErrorHandler({
    recordFromRequest: (_request, event) => recorded.push(event)
  })(
    new V2SigningUnavailableError(),
    { body: {} },
    response,
    () => undefined
  );
  assert.equal(response.statusCode, 503);
  assert.deepEqual(response.payload, {
    success: false,
    error: "Service temporarily unavailable.",
    code: "network_error"
  });
  assert.equal(recorded.length, 1);
  assert.equal(recorded[0].code, "v2_signing_unavailable");
  assert.equal(recorded[0].severity, "critical");
});

function healthService(healthy) {
  return { healthCheck: async () => healthy };
}

function responseRecorder() {
  return {
    statusCode: 200,
    payload: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(payload) {
      this.payload = payload;
      return this;
    }
  };
}
