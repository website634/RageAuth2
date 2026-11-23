import assert from "node:assert/strict";
import { test } from "node:test";
import {
  getClientIp, normalizeClientIp, resolveClientIp, sameClientIp
} from "../dist/utils/clientIp.js";

test("one client address has one spelling for audit and rate limits", () => {
  for (const address of ["192.0.2.25", "::FFFF:192.0.2.25", "0:0:0:0:0:FFFF:c000:0219"]) {
    assert.equal(normalizeClientIp(address), "192.0.2.25");
  }
  assert.equal(normalizeClientIp("2001:0DB8:0:0:0:0:0:1"), "2001:db8::1");
  assert.equal(normalizeClientIp("2001:db8::1"), "2001:db8::1");
  assert.equal(sameClientIp("::ffff:c000:219", "192.0.2.25"), true);
  assert.equal(sameClientIp("::ffff:c000:218", "192.0.2.25"), false);
});

test("a malformed resolved proxy address falls back to the socket, not a raw header", () => {
  const socket = { remoteAddress: "::ffff:c000:219" };
  const request = {
    ip: "not-an-address",
    socket,
    headers: { "x-forwarded-for": "198.51.100.99" }
  };
  assert.equal(resolveClientIp(request), "192.0.2.25");
  assert.equal(getClientIp({ ...request, socket: {} }), "unknown");
  for (const invalid of ["", "[::1]", "127.0.0.01", "fe80::1%3", "a".repeat(46)]) {
    assert.equal(normalizeClientIp(invalid), undefined);
    assert.equal(sameClientIp(invalid, invalid), false);
  }
});
