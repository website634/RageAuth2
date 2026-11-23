import assert from "node:assert/strict";
import crypto from "node:crypto";
import { test } from "node:test";

const { CoreAdapterSessionCodec } = await import(
  "../dist/coreAdapter/sessionCodec.js"
);

test("adapter session records encrypt V1 tokens and bind records to adapter tokens", () => {
  const codec = new CoreAdapterSessionCodec(
    crypto.randomBytes(32),
    crypto.randomBytes(32),
    crypto.randomBytes(32),
    3_600
  );
  const coreToken = "raw-v1-core-session-that-must-remain-private";
  const first = codec.createActive(coreToken);
  const second = codec.createActive("another-private-core-session");
  assert.doesNotMatch(first.serialized, /raw-v1-core-session/);
  assert.deepEqual(codec.decode(first.token, first.serialized), {
    state: "active",
    key: first.key,
    serialized: first.serialized,
    coreToken
  });
  assert.throws(
    () => codec.decode(second.token, first.serialized),
    /integrity|invalid/
  );
});

test("adapter session records reject ciphertext and record-MAC tampering", () => {
  const codec = new CoreAdapterSessionCodec(
    crypto.randomBytes(32),
    crypto.randomBytes(32),
    crypto.randomBytes(32),
    3_600
  );
  const active = codec.createActive("tamper-test-core-session");
  const envelope = JSON.parse(active.serialized);
  envelope.payload.encrypted_core_token = mutate(
    envelope.payload.encrypted_core_token
  );
  assert.throws(
    () => codec.decode(active.token, JSON.stringify(envelope)),
    /integrity|invalid/
  );

  const macTampered = JSON.parse(active.serialized);
  macTampered.mac = mutate(macTampered.mac);
  assert.throws(
    () => codec.decode(active.token, JSON.stringify(macTampered)),
    /integrity/
  );
});

test("rotation and closing records expose only the intended state value", () => {
  const codec = new CoreAdapterSessionCodec(
    crypto.randomBytes(32),
    crypto.randomBytes(32),
    crypto.randomBytes(32),
    3_600
  );
  const active = codec.createActive("state-test-core-session");
  const replacement = codec.createActive("state-test-core-session");
  const superseded = codec.createSuperseded(active.token, replacement.token);
  const closing = codec.createClosing(active.token, "state-test-core-session");

  const decodedSuperseded = codec.decode(active.token, superseded.serialized);
  assert.equal(decodedSuperseded.state, "superseded");
  assert.equal(decodedSuperseded.replacementToken, replacement.token);
  assert.equal("coreToken" in decodedSuperseded, false);

  const decodedClosing = codec.decode(active.token, closing.serialized);
  assert.equal(decodedClosing.state, "closing");
  assert.equal(decodedClosing.coreToken, "state-test-core-session");
  assert.equal("replacementToken" in decodedClosing, false);
});

function mutate(value) {
  const last = value.at(-1);
  return `${value.slice(0, -1)}${last === "A" ? "B" : "A"}`;
}
