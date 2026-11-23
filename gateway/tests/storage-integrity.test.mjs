import assert from "node:assert/strict";
import { test } from "node:test";

process.env.RAGEAUTH_BASE_URL = "https://auth.example.invalid/api/integration";
process.env.RAGEAUTH_API_KEY = "test-api-key";
process.env.RAGEAUTH_API_SECRET = "test-api-secret";
process.env.BACKEND_SESSION_SECRET = "b".repeat(64);
process.env.SESSION_ENCRYPTION_KEY = Buffer.alloc(32, 9).toString("base64");

const {
  decryptString,
  encodeBase64UrlBuffer,
  encryptString,
  openSealedJson,
  sealJson
} = await import("../dist/utils/crypto.js");
const {
  parseStoredLoaderStatus
} = await import("../dist/services/loaderStatus.service.js");
const {
  loginSchema,
  loaderStatusUpdateSchema
} = await import("../dist/validators/auth.validators.js");

test("license input is normalized before strict internal authentication", () => {
  const parsed = loginSchema.parse({
    license: "  rage-valid-license\r\n",
    hardware_id: "hardware-id",
    gpu_hardware_id: "gpu-hardware-id",
    loader_version: "2.0.0"
  });
  assert.equal(parsed.license, "rage-valid-license");
  assert.throws(() => loginSchema.parse({
    ...parsed,
    license: "rage invalid license"
  }));
});

test("encrypted session values are bound to their record and purpose", () => {
  const encrypted = encryptString(
    "sensitive-session-value",
    "session-a\nproof-key"
  );
  assert.equal(
    decryptString(encrypted, "session-a\nproof-key"),
    "sensitive-session-value"
  );
  assert.throws(
    () => decryptString(encrypted, "session-b\nproof-key")
  );
  assert.throws(
    () => decryptString(encrypted, "session-a\ncore-session")
  );
});

test("wipeable base64url encoding is canonical for every remainder length", () => {
  for (let length = 0; length <= 130; length += 1) {
    const input = Buffer.from(
      Array.from({ length }, (_, index) => (index * 131 + length) & 0xff)
    );
    const encoded = encodeBase64UrlBuffer(input);
    try {
      assert.equal(encoded.toString("ascii"), input.toString("base64url"));
    } finally {
      encoded.fill(0);
      input.fill(0);
    }
  }
});

test("sealed Redis metadata rejects field tampering and type substitution", () => {
  const sealed = sealJson("stored-session-v2", {
    tokenHash: "1".repeat(64),
    expiresAt: "2099-01-01T00:00:00.000Z"
  });
  assert.deepEqual(
    openSealedJson("stored-session-v2", sealed),
    {
      tokenHash: "1".repeat(64),
      expiresAt: "2099-01-01T00:00:00.000Z"
    }
  );

  const tampered = JSON.parse(sealed);
  tampered.payload.expiresAt = "2199-01-01T00:00:00.000Z";
  assert.equal(
    openSealedJson("stored-session-v2", JSON.stringify(tampered)),
    null
  );
  assert.equal(openSealedJson("v2-device-binding", sealed), null);

  const reordered = sealJson("canonical-order", {
    z: 1,
    nested: { second: 2, first: 1 },
    a: 2
  });
  assert.equal(
    reordered,
    sealJson("canonical-order", {
      a: 2,
      nested: { first: 1, second: 2 },
      z: 1
    })
  );
  const extraEnvelopeField = JSON.parse(reordered);
  extraEnvelopeField.unexpected = true;
  assert.equal(
    openSealedJson(
      "canonical-order",
      JSON.stringify(extraEnvelopeField)
    ),
    null
  );
});

test("signed loader status records still require an exact bounded schema", () => {
  const valid = {
    status: "update",
    title: "Scheduled maintenance",
    message: "Authentication is temporarily paused.",
    revision: Buffer.alloc(12, 7).toString("base64url"),
    updatedAt: "2026-07-29T12:34:56.789Z"
  };
  assert.deepEqual(
    parseStoredLoaderStatus(sealJson("loader-status-v2", valid)),
    {
      ...valid,
      updatedAt: new Date(valid.updatedAt)
    }
  );

  for (const invalid of [
    { ...valid, unexpected: true },
    { ...valid, title: "x".repeat(121) },
    { ...valid, title: "unsafe\nheading" },
    { ...valid, title: "unsafe\u202eheading" },
    { ...valid, title: "unsafe\u2028heading" },
    { ...valid, message: "x".repeat(2_001) },
    { ...valid, message: "unsafe\u0000message" },
    { ...valid, message: "unsafe\u2066message" },
    { ...valid, revision: "not a revision" },
    { ...valid, updatedAt: "2026-07-29T12:34:56Z" },
    { ...valid, updatedAt: "not-a-date" }
  ]) {
    assert.equal(
      parseStoredLoaderStatus(sealJson("loader-status-v2", invalid)),
      null
    );
  }
});

test("loader status updates reject display-control spoofing before storage", () => {
  for (const input of [
    {
      status: "update",
      title: "Maintenance\u202eonline",
      message: "Try later"
    },
    {
      status: "update",
      title: "Maintenance",
      message: "Try\u2066 later"
    },
    {
      status: "update",
      title: "Maintenance\u2028continued",
      message: "Try later"
    }
  ]) {
    assert.equal(loaderStatusUpdateSchema.safeParse(input).success, false);
  }
  assert.equal(
    loaderStatusUpdateSchema.safeParse({
      status: "update",
      title: "Scheduled maintenance",
      message: "Line one\nLine two"
    }).success,
    true
  );
});
