import assert from "node:assert/strict";
import { test } from "node:test";

const {
  createCoreRequestSignature,
  createCoreResponseSignature,
  sha256Hex,
  verifyCoreRequestSignature,
  verifyCoreResponseSignature
} = await import("../dist/utils/coreSigning.js");

const key = Buffer.from(Array.from({ length: 32 }, (_value, index) => index));
const url = new URL(
  "https://core.example/api/integration/auth/login?b=2&a=1"
);
const headers = {
  accept: "application/json",
  host: "core.example",
  "content-type": "application/json",
  "x-api-key": "api-key",
  "x-api-secret": "api-secret",
  "x-request-id": "request-id-00000001"
};
const body = '{"value":1}';
const timestamp = "1785499200";
const nonce = "AAAAAAAAAAAAAAAAAAAAAA";

test("core request signing has a stable compatibility vector", () => {
  const context = createCoreRequestSignature({
    method: "POST",
    url,
    headers,
    body,
    key,
    timestamp,
    nonce
  });
  assert.deepEqual(context, {
    signature:
      "v1,hmac-sha256,S3tC-Nmr_Uk_JNS5VxcYR_G20FA5xgqJLPHT_JBjwJ4",
    timestamp,
    nonce
  });
  assert.equal(
    verifyCoreRequestSignature({
      method: "POST",
      url,
      headers,
      body,
      key,
      ...context
    }),
    true
  );
});

test("request signatures bind method, path, query, headers, body, time, and nonce", () => {
  const context = createCoreRequestSignature({
    method: "POST",
    url,
    headers,
    body,
    key,
    timestamp,
    nonce
  });
  for (const mutation of [
    { method: "GET" },
    { url: new URL("https://core.example/api/integration/auth/session") },
    { headers: { ...headers, "x-api-key": "different" } },
    { headers: { ...headers, "x-request-id": "request-id-00000002" } },
    {
      headers: {
        ...headers,
        "x-rageauth-client-ip": "203.0.113.24"
      }
    },
    { body: '{"value":2}' },
    { timestamp: "1785499201" },
    { nonce: "BBBBBBBBBBBBBBBBBBBBBB" }
  ]) {
    assert.equal(
      verifyCoreRequestSignature({
        method: "POST",
        url,
        headers,
        body,
        key,
        ...context,
        ...mutation
      }),
      false
    );
  }
});

test("duplicate query parameters are canonicalized by key and value", () => {
  const first = createCoreRequestSignature({
    method: "POST",
    url: new URL(
      "https://core.example/api/integration/auth/login?b=2&a=z&a=a"
    ),
    headers,
    body,
    key,
    timestamp,
    nonce
  });
  const second = createCoreRequestSignature({
    method: "POST",
    url: new URL(
      "https://core.example/api/integration/auth/login?a=a&b=2&a=z"
    ),
    headers,
    body,
    key,
    timestamp,
    nonce
  });
  assert.equal(first.signature, second.signature);
});

test("response signatures bind the exact request transcript and response bytes", () => {
  const requestSignature = createCoreRequestSignature({
    method: "POST",
    url,
    headers,
    body,
    key,
    timestamp,
    nonce
  });
  const bodyHash = sha256Hex('{"ok":true}');
  const signature = createCoreResponseSignature({
    status: 200,
    bodyHash,
    requestSignature,
    responseTimestamp: "1785499201",
    key
  });
  assert.equal(
    signature,
    "v1,hmac-sha256,M3-L_PEQqa2mB0qUnmdSX14b2WVzgnNpvxZJyXSfImo"
  );
  assert.equal(
    verifyCoreResponseSignature({
      status: 200,
      bodyHash,
      requestSignature,
      responseTimestamp: "1785499201",
      signature,
      key
    }),
    true
  );
  assert.equal(
    verifyCoreResponseSignature({
      status: 200,
      bodyHash: sha256Hex('{"ok":false}'),
      requestSignature,
      responseTimestamp: "1785499201",
      signature,
      key
    }),
    false
  );
});
