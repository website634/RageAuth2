import assert from "node:assert/strict";
import test from "node:test";

import { parseStrictUtf8Json } from "../dist/utils/strictJson.js";

test("strict JSON decoder accepts canonical UTF-8", () => {
  assert.deepEqual(
    parseStrictUtf8Json(Buffer.from('{"message":"RageAuth \u2713"}', "utf8")),
    { message: "RageAuth \u2713" }
  );
});

test("strict JSON decoder rejects malformed and non-canonical UTF-8", () => {
  const invalidDocuments = [
    Buffer.from([0xc0, 0xaf]),
    Buffer.from([0xed, 0xa0, 0x80]),
    Buffer.from([0xf4, 0x90, 0x80, 0x80]),
    Buffer.from([0xef, 0xbb, 0xbf, 0x7b, 0x7d])
  ];

  for (const document of invalidDocuments) {
    assert.throws(
      () => parseStrictUtf8Json(document),
      SyntaxError
    );
  }
});
