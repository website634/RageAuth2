import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import test from "node:test";

import { canonicalRequest, signedHeaders } from "../dist/signing.js";

test("request signature covers timestamp, nonce, method, path, and body", () => {
  const input = {
    timestamp: "1783700000",
    nonce: "abcdefghijklmnopqrstuvwxyz123456",
    method: "POST",
    path: "/bot/licenses/info",
    body: JSON.stringify({ code: "rage-test" })
  };
  const canonical = canonicalRequest(input);
  const expected = createHmac("sha256", "s".repeat(32)).update(canonical, "utf8").digest("hex");
  const headers = signedHeaders({
    ...input,
    serviceToken: "t".repeat(32),
    signingKey: "s".repeat(32)
  });

  assert.equal(headers["x-rageauth-signature"], expected);
  assert.equal(expected, "6543528efef82aae1b41ac51989a6e56168caab532e38f13942c18981e23ed7e");
  assert.equal(headers["x-rageauth-timestamp"], input.timestamp);
  assert.equal(headers["x-rageauth-nonce"], input.nonce);
  assert.equal(headers.Authorization, `Bearer ${"t".repeat(32)}`);
});

test("changing the body changes the signature", () => {
  const base = {
    timestamp: "1783700000",
    nonce: "abcdefghijklmnopqrstuvwxyz123456",
    method: "POST",
    path: "/bot/licenses/info",
    serviceToken: "t".repeat(32),
    signingKey: "s".repeat(32)
  };
  const first = signedHeaders({ ...base, body: "{\"code\":\"one\"}" });
  const second = signedHeaders({ ...base, body: "{\"code\":\"two\"}" });
  assert.notEqual(first["x-rageauth-signature"], second["x-rageauth-signature"]);
});
