import assert from "node:assert/strict";
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
} from "node:crypto";
import test from "node:test";

import { RageAuthResellerIntegrationClient } from "./rageauth-reseller-integration.mjs";

const endpointId = "bd527a74-5f2f-4ea6-bc88-df13f079d9ab";
const endpointUrl =
  `https://api.ragebyte.xyz/v2-control-api/reseller/instances/${endpointId}`;

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function requestCanonical({ method, authority, path, query, body, timestamp, nonce }) {
  return Buffer.from(
    [
      "rageauth-reseller-integration-v1",
      method,
      authority,
      path,
      sha256(Buffer.from(query)),
      sha256(body),
      timestamp,
      nonce,
    ].join("\n"),
  );
}

function responseCanonical({
  status,
  authority,
  path,
  body,
  requestHeaders,
  responseHeaders,
}) {
  return Buffer.from(
    [
      "rageauth-reseller-integration-response-v1",
      String(status),
      authority,
      path,
      sha256(body),
      requestHeaders.get("x-rageauth-timestamp"),
      requestHeaders.get("x-rageauth-nonce"),
      responseHeaders["x-rageauth-response-timestamp"],
      responseHeaders["x-rageauth-response-nonce"],
    ].join("\n"),
  );
}

test("client signs exact requests and rejects neither a valid signed response nor root profile", async () => {
  const requestKeys = generateKeyPairSync("ed25519");
  const responseKeys = generateKeyPairSync("ed25519");
  const responsePublicJwk = responseKeys.publicKey.export({ format: "jwk" });
  const responseKeyId = sha256(Buffer.from(responsePublicJwk.x, "base64url"));
  let calls = 0;

  const fetchImpl = async (input, init) => {
    calls += 1;
    const url = new URL(input);
    const headers = new Headers(init.headers);
    const body = init.body ? Buffer.from(init.body) : Buffer.alloc(0);
    const canonical = requestCanonical({
      method: init.method,
      authority: url.host,
      path: url.pathname,
      query: url.search.slice(1),
      body,
      timestamp: headers.get("x-rageauth-timestamp"),
      nonce: headers.get("x-rageauth-nonce"),
    });
    assert.equal(headers.get("x-rageauth-integration-id"), endpointId);
    assert.equal(
      verify(
        null,
        canonical,
        requestKeys.publicKey,
        Buffer.from(headers.get("x-rageauth-signature"), "base64url"),
      ),
      true,
    );

    const responseBody = Buffer.from(JSON.stringify({ ok: true, calls }));
    const responseHeaders = {
      "content-type": "application/json",
      "x-rageauth-response-timestamp": String(Math.floor(Date.now() / 1000)),
      "x-rageauth-response-nonce": randomBytes(24).toString("base64url"),
      "x-rageauth-response-key-id": responseKeyId,
    };
    responseHeaders["x-rageauth-response-signature"] = sign(
      null,
      responseCanonical({
        status: 200,
        authority: url.host,
        path: url.pathname,
        body: responseBody,
        requestHeaders: headers,
        responseHeaders,
      }),
      responseKeys.privateKey,
    ).toString("base64url");
    return new Response(responseBody, { status: 200, headers: responseHeaders });
  };

  const client = new RageAuthResellerIntegrationClient({
    endpointUrl,
    integrationId: endpointId,
    requestPrivateKeyPkcs8B64url: requestKeys.privateKey
      .export({ format: "der", type: "pkcs8" })
      .toString("base64url"),
    responsePublicKeySpkiB64url: responseKeys.publicKey
      .export({ format: "der", type: "spki" })
      .toString("base64url"),
    fetchImpl,
  });

  assert.deepEqual(await client.me(), { ok: true, calls: 1 });
  assert.deepEqual(
    await client.generateLicenses({ count: 1, duration_minutes: 60 }),
    { ok: true, calls: 2 },
  );
});

test("client rejects an unsigned success response", async () => {
  const requestKeys = generateKeyPairSync("ed25519");
  const responseKeys = generateKeyPairSync("ed25519");
  const client = new RageAuthResellerIntegrationClient({
    endpointUrl,
    integrationId: endpointId,
    requestPrivateKeyPkcs8B64url: requestKeys.privateKey
      .export({ format: "der", type: "pkcs8" })
      .toString("base64url"),
    responsePublicKeySpkiB64url: responseKeys.publicKey
      .export({ format: "der", type: "spki" })
      .toString("base64url"),
    fetchImpl: async () => Response.json({ ok: true }),
  });

  await assert.rejects(() => client.me(), /signature is incomplete/);
});
