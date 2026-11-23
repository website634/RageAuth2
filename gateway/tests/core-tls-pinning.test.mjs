import assert from "node:assert/strict";
import crypto, { X509Certificate } from "node:crypto";
import fs from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

Object.assign(process.env, {
  NODE_ENV: "test",
  RAGEAUTH_BASE_URL: "https://auth.example.invalid/api/integration",
  RAGEAUTH_API_KEY: "core-tls-test-api-key",
  RAGEAUTH_API_SECRET: "core-tls-test-api-secret",
  BACKEND_SESSION_SECRET: "b".repeat(64),
  SESSION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("base64")
});

const { verifyCoreTlsIdentity } = await import(
  "../dist/services/rageauth.service.js"
);
const certificatePath = fileURLToPath(
  new URL("./fixtures/localhost-cert.pem", import.meta.url)
);
const certificate = new X509Certificate(
  fs.readFileSync(certificatePath, "utf8")
);
const peerCertificate = certificate.toLegacyObject();
const spki = certificate.publicKey.export({
  format: "der",
  type: "spki"
});
const validPin = crypto.createHash("sha256").update(spki).digest();
spki.fill(0);

test("core TLS identity accepts either configured rotation pin", () => {
  assert.equal(
    verifyCoreTlsIdentity(
      "localhost",
      peerCertificate,
      [Buffer.from(validPin)]
    ),
    undefined
  );
  assert.equal(
    verifyCoreTlsIdentity(
      "localhost",
      peerCertificate,
      [Buffer.alloc(32, 9), Buffer.from(validPin)]
    ),
    undefined
  );
});

test("core TLS identity rejects a wrong SPKI pin", () => {
  const error = verifyCoreTlsIdentity(
    "localhost",
    peerCertificate,
    [Buffer.alloc(32, 9)]
  );
  assert.match(error?.message ?? "", /public-key pin did not match/);
});

test("core TLS identity keeps normal hostname validation", () => {
  const error = verifyCoreTlsIdentity(
    "not-localhost.invalid",
    peerCertificate,
    [Buffer.from(validPin)]
  );
  assert.ok(error instanceof Error);
  assert.doesNotMatch(error.message, /public-key pin did not match/);
});
