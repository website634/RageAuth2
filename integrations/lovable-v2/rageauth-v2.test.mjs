import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import test from "node:test";

import {
  buildCanonicalRequest,
  RageAuthHttpError,
  RageAuthProtocolError,
  RageAuthV2AdminClient,
} from "./rageauth-v2.ts";

const ADMIN_KEY = `ak_${"a".repeat(29)}`;
const REQUEST_KEY = Buffer.from([...Array(32).keys()]);
const RESPONSE_KEY = Buffer.from([...Array(32).keys()].reverse());

function b64url(value) {
  return Buffer.from(value).toString("base64url");
}

function hash(value) {
  return createHash("sha256").update(value).digest("hex");
}

function canonicalQuery(url) {
  return [...url.searchParams.entries()]
    .sort(([ak, av], [bk, bv]) => ak.localeCompare(bk) || av.localeCompare(bv))
    .map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value)}`)
    .join("&");
}

function makeSignedFetch({
  tamperResponse = false,
  malleateEncoding = false,
  responsePayload = { count: 1, codes: ["test-1234"], lifetime: false },
  responseStatus = 201,
  onRequest,
} = {}) {
  return async (input, init) => {
    const url = new URL(input);
    const headers = new Headers(init.headers);
    const body = init.body ? Buffer.from(init.body) : Buffer.alloc(0);
    const signedHeaders = {
      accept: headers.get("accept"),
      authorization: headers.get("authorization"),
      host: url.host,
      "x-request-id": headers.get("x-request-id"),
      ...(headers.has("content-type")
        ? { "content-type": headers.get("content-type") }
        : {}),
    };
    const canonicalHeaders = Object.entries(signedHeaders)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([name, value]) => `${name}:${value}`)
      .join("\n");
    const canonical = [
      init.method,
      url.pathname,
      canonicalQuery(url),
      canonicalHeaders,
      hash(body),
      headers.get("x-timestamp"),
      headers.get("x-nonce"),
    ].join("\n");
    const expectedRequest = `v1,hmac-sha256,${b64url(
      createHmac("sha256", REQUEST_KEY).update(canonical).digest(),
    )}`;
    assert.equal(headers.get("x-signature"), expectedRequest);
    onRequest?.({
      url,
      method: init.method,
      body: body.length ? JSON.parse(body.toString("utf8")) : undefined,
    });

    const responseBody = Buffer.from(JSON.stringify(responsePayload));
    const responseTimestamp = String(Math.floor(Date.now() / 1000));
    const responseCanonical = [
      String(responseStatus),
      hash(responseBody),
      expectedRequest,
      headers.get("x-timestamp"),
      headers.get("x-nonce"),
      responseTimestamp,
    ].join("\n");
    let responseSignature = `v1,hmac-sha256,${b64url(
      createHmac("sha256", RESPONSE_KEY).update(responseCanonical).digest(),
    )}`;
    if (tamperResponse) {
      const index = "v1,hmac-sha256,".length;
      const replacement = responseSignature[index] === "A" ? "B" : "A";
      responseSignature = `${responseSignature.slice(0, index)}${replacement}${responseSignature.slice(index + 1)}`;
    }
    if (malleateEncoding) {
      const alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
      const last = responseSignature.at(-1);
      const index = alphabet.indexOf(last);
      assert.equal(index % 4, 0);
      responseSignature = `${responseSignature.slice(0, -1)}${alphabet[index + 1]}`;
    }
    return new Response(responseBody, {
      status: responseStatus,
      headers: {
        "content-type": "application/json",
        "x-timestamp": responseTimestamp,
        "x-signature": responseSignature,
      },
    });
  };
}

function client(fetchImpl, options = {}) {
  return new RageAuthV2AdminClient({
    adminApiKey: ADMIN_KEY,
    requestSigningKeyBase64: REQUEST_KEY.toString("base64"),
    responseSigningKeyBase64: RESPONSE_KEY.toString("base64"),
    fetchImpl,
    ...options,
  });
}

test("matches the Python server canonicalization vector", () => {
  const canonical = buildCanonicalRequest({
    method: "GET",
    url: new URL(
      "https://api.ragebyte.xyz/v2-control-api/admin/licenses?tag=b&search=%C3%A9+space&tag=a&status=all",
    ),
    headers: {
      accept: "application/json",
      authorization: `Bearer ${ADMIN_KEY}`,
      host: "api.ragebyte.xyz",
      "x-request-id": "fixed_request",
    },
    bodyHash: hash(Buffer.alloc(0)),
    timestamp: "1785744000",
    nonce: "fixed_nonce",
  });
  const signature = `v1,hmac-sha256,${b64url(
    createHmac("sha256", REQUEST_KEY).update(canonical).digest(),
  )}`;
  assert.equal(
    signature,
    "v1,hmac-sha256,SpaKXsBSaakkAnp8I5N7Mwkhn3P16Fq8-kRBLrw74_I",
  );
});

test("signs the exact request and authenticates the response", async () => {
  const result = await client(makeSignedFetch()).generateLicenses({
    count: 1,
    duration_minutes: 60,
    code_pattern: "xxxx-xxxx",
    code_character_set: "lower_alnum",
  });
  assert.deepEqual(result.codes, ["test-1234"]);
});

test("sends native reseller ownership on generation and supports atomic backfill", async () => {
  const resellerId = "11111111-1111-4111-8111-111111111111";
  const observed = [];
  const generated = await client(
    makeSignedFetch({
      responsePayload: {
        count: 1,
        codes: ["cod-native"],
        reseller_id: resellerId,
      },
      onRequest: (request) => observed.push(request),
    }),
  ).generateLicenses({
    count: 1,
    duration_minutes: 60,
    reseller_id: resellerId,
  });
  assert.equal(generated.reseller_id, resellerId);
  assert.equal(observed[0].url.pathname.endsWith("/licenses/generate"), true);
  assert.equal(observed[0].body.reseller_id, resellerId);

  const assigned = await client(
    makeSignedFetch({
      responseStatus: 200,
      responsePayload: {
        reseller_id: resellerId,
        requested_count: 1,
        matched_count: 1,
        assigned_count: 1,
        already_assigned_count: 0,
      },
      onRequest: (request) => observed.push(request),
    }),
  ).assignLicensesToReseller(resellerId, ["cod-native"]);
  assert.equal(assigned.assigned_count, 1);
  assert.equal(
    observed[1].url.pathname.endsWith("/licenses/assign-reseller"),
    true,
  );
  assert.deepEqual(observed[1].body, {
    reseller_id: resellerId,
    codes: ["cod-native"],
  });
});

test("rejects a tampered signed response", async () => {
  await assert.rejects(
    client(makeSignedFetch({ tamperResponse: true })).generateLicenses({
      count: 1,
      duration_minutes: 60,
    }),
    RageAuthProtocolError,
  );
});

test("rejects a noncanonical equivalent signature encoding", async () => {
  await assert.rejects(
    client(makeSignedFetch({ malleateEncoding: true })).generateLicenses({
      count: 1,
      duration_minutes: 60,
    }),
    /not canonical base64url/,
  );
});

test("keeps an unsigned authentication rejection as a failure", async () => {
  const rejectingFetch = async () =>
    new Response('{"detail":"Invalid Admin API Key"}', {
      status: 401,
      headers: { "content-type": "application/json" },
    });
  await assert.rejects(client(rejectingFetch).listLicenses(), (error) => {
    assert.ok(error instanceof RageAuthHttpError);
    assert.equal(error.status, 401);
    assert.equal(error.responseAuthenticated, false);
    assert.equal(error.payload, undefined);
    return true;
  });
});

test("rejects a response before reading beyond the configured limit", async () => {
  const oversizedFetch = async () =>
    new Response("x".repeat(2048), {
      status: 200,
      headers: { "content-type": "text/plain" },
    });
  await assert.rejects(
    client(oversizedFetch, { maxResponseBytes: 1024 }).listLicenses(),
    /response exceeds the size limit/,
  );
});
