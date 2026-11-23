import assert from "node:assert/strict";
import { test } from "node:test";
import { signedRequestNonceTtlSeconds } from "../dist/utils/requestFreshness.js";

test("nonce retention covers both boundaries of accepted clock skew", () => {
  for (const window of [1, 30, 120, 300]) {
    const timestamp = 1_795_000_000;
    const earliestReceipt = timestamp - window;
    const finalAcceptedSecond = timestamp + window;
    const retention = signedRequestNonceTtlSeconds(window);
    assert.equal(earliestReceipt + retention, finalAcceptedSecond + 1);
    assert.equal(earliestReceipt + retention - 1, finalAcceptedSecond);
  }
});
