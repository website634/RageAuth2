import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";

import {
  RageAuthIntegrationError,
  RageAuthResellerIntegrationClient,
} from "./rageauth-reseller-integration.mjs";

const POLICY_DENIAL =
  "This reseller API operation is disabled by application policy";

const requiredEnvironment = [
  "RAGEAUTH_RESELLER_ENDPOINT_URL",
  "RAGEAUTH_RESELLER_INTEGRATION_ID",
  "RAGEAUTH_RESELLER_REQUEST_PRIVATE_KEY",
  "RAGEAUTH_RESELLER_RESPONSE_PUBLIC_KEY",
];

for (const name of requiredEnvironment) {
  assert.ok(process.env[name], `${name} is required`);
}

const client = new RageAuthResellerIntegrationClient({
  endpointUrl: process.env.RAGEAUTH_RESELLER_ENDPOINT_URL,
  integrationId: process.env.RAGEAUTH_RESELLER_INTEGRATION_ID,
  requestPrivateKeyPkcs8B64url:
    process.env.RAGEAUTH_RESELLER_REQUEST_PRIVATE_KEY,
  responsePublicKeySpkiB64url:
    process.env.RAGEAUTH_RESELLER_RESPONSE_PUBLIC_KEY,
});

const report = {
  allowedReads: [],
  allowedResetRoutes: [],
  deniedMutations: [],
};

async function expectSuccess(label, operation, validate) {
  const value = await operation();
  validate(value);
  report.allowedReads.push({ label, status: 200, responseAuthenticated: true });
  return value;
}

async function captureIntegrationError(operation) {
  try {
    await operation();
  } catch (error) {
    assert.ok(
      error instanceof RageAuthIntegrationError,
      `Expected RageAuthIntegrationError, received ${error?.constructor?.name}`,
    );
    return error;
  }
  assert.fail("Expected the request to fail");
}

async function expectPermittedMissingRecord(label, operation) {
  const error = await captureIntegrationError(operation);
  assert.equal(error.status, 404, `${label} should reach record lookup`);
  assert.equal(
    error.responseAuthenticated,
    true,
    `${label} error response must be signed`,
  );
  report.allowedResetRoutes.push({
    label,
    status: 404,
    responseAuthenticated: true,
    result: "route permitted; random test record not found",
  });
}

async function expectPolicyDenied(label, operation) {
  const error = await captureIntegrationError(operation);
  assert.equal(error.status, 403, `${label} should be denied by policy`);
  assert.equal(
    error.responseAuthenticated,
    true,
    `${label} denial must be signed`,
  );
  assert.equal(error.payload?.detail, POLICY_DENIAL, `${label} denial changed`);
  report.deniedMutations.push({
    label,
    status: 403,
    responseAuthenticated: true,
  });
}

const missingLicenseId = randomUUID();
const missingUserId = randomUUID();

const me = await expectSuccess(
  "GET /me",
  () => client.me(),
  (value) => {
    assert.equal(typeof value, "object");
    assert.ok(Object.hasOwn(value, "remaining_keys"));
  },
);

await expectSuccess("GET /settings", () => client.settings(), (value) => {
  assert.equal(typeof value, "object");
});

const licenseTypes = await expectSuccess(
  "GET /license_types",
  () => client.licenseTypes(),
  (value) => assert.ok(Array.isArray(value)),
);

const licenses = await expectSuccess(
  "GET /licenses",
  () => client.listLicenses(),
  (value) => assert.ok(Array.isArray(value)),
);

const analytics = await expectSuccess(
  "GET /analytics",
  () => client.analytics(),
  (value) => {
    assert.equal(typeof value?.summary, "object");
    assert.ok(Object.hasOwn(value.summary, "remaining_keys"));
  },
);

const users = await expectSuccess(
  "GET /users",
  () => client.listUsers(),
  (value) => assert.ok(Array.isArray(value)),
);

await expectPermittedMissingRecord("GET /licenses/{license_id}", () =>
  client.getLicense(missingLicenseId),
);
await expectPermittedMissingRecord("GET /users/{user_id}", () =>
  client.getUser(missingUserId),
);
await expectPermittedMissingRecord(
  "POST /licenses/{license_id}/reset-hwid",
  () => client.licenseAction(missingLicenseId, "reset-hwid"),
);
await expectPermittedMissingRecord(
  "POST /licenses/{license_id}/reset-gpu-hwid",
  () => client.licenseAction(missingLicenseId, "reset-gpu-hwid"),
);
await expectPermittedMissingRecord("POST /users/{user_id}/reset_hwid", () =>
  client.resetUserHwid(missingUserId),
);
await expectPermittedMissingRecord(
  "POST /users/{user_id}/reset_gpu_hwid",
  () => client.resetUserGpuHwid(missingUserId),
);

await expectPolicyDenied("POST /licenses/generate", () =>
  client.generateLicenses({ count: 1, lifetime: true }),
);
await expectPolicyDenied("POST /licenses/{license_id}/freeze", () =>
  client.licenseAction(missingLicenseId, "freeze"),
);
await expectPolicyDenied("POST /licenses/{license_id}/unfreeze", () =>
  client.licenseAction(missingLicenseId, "unfreeze"),
);
await expectPolicyDenied("POST /licenses/{license_id}/ban", () =>
  client.licenseAction(missingLicenseId, "ban", { reason: "policy check" }),
);
await expectPolicyDenied("POST /licenses/{license_id}/unban", () =>
  client.licenseAction(missingLicenseId, "unban", { reason: "policy check" }),
);
await expectPolicyDenied("POST /licenses/{license_id}/add-time", () =>
  client.addLicenseTime(missingLicenseId, 60),
);
await expectPolicyDenied("DELETE /licenses/{license_id}", () =>
  client.deleteLicense(missingLicenseId),
);
await expectPolicyDenied("POST /users/{user_id}/add_time", () =>
  client.addUserTime(missingUserId, 60),
);

const readOnlySummary = {
  licenseTypeCount: licenseTypes.length,
  licenseCount: licenses.length,
  userCount: users.length,
  totalLicenses: analytics.summary.total_licenses,
  remainingKeys:
    me.remaining_keys === null ? "unlimited" : Number(me.remaining_keys),
};

console.log(
  JSON.stringify(
    {
      result: "PASS",
      responseSignaturesVerified: true,
      realRecordsModified: false,
      readOnlySummary,
      ...report,
    },
    null,
    2,
  ),
);
