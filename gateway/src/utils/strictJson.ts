import { TextDecoder } from "node:util";

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);
const UTF8_DECODER = new TextDecoder("utf-8", {
  fatal: true,
  ignoreBOM: true
});

export function parseStrictUtf8Json(buffer: Buffer): unknown {
  if (
    buffer.length >= UTF8_BOM.length &&
    buffer.subarray(0, UTF8_BOM.length).equals(UTF8_BOM)
  ) {
    throw new SyntaxError("UTF-8 BOM is not accepted");
  }
  let decoded: string;
  try {
    decoded = UTF8_DECODER.decode(buffer);
  } catch {
    throw new SyntaxError("JSON payload is not canonical UTF-8");
  }
  return JSON.parse(decoded) as unknown;
}
