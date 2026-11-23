import assert from "node:assert/strict";
import { test } from "node:test";
import {
  contextFileDownloadSchema,
  loginSchema,
  v2ChallengeSchema,
  v2PresenceHeartbeatSchema
} from "../dist/validators/auth.validators.js";

const binding = {
  hardware_id: `hw2_${"a".repeat(64)}`,
  gpu_hardware_id: `gpu2_${"b".repeat(64)}`,
  loader_version: "2.0.0"
};
const appId = "9f043da8-ad1e-4418-bff9-2e088d03e0a9";

test("request validators preserve the V2 challenge and legacy license formats", () => {
  const challenge = {
    application_id: appId,
    loader_version: binding.loader_version,
    client_nonce: "A".repeat(43),
    client_public_key: "B".repeat(43),
    device_key: {
      algorithm: "ecdsa-p256-sha256",
      key_id: "c".repeat(64),
      x: "D".repeat(43),
      y: "E".repeat(43),
      storage: "software"
    }
  };
  assert.deepEqual(v2ChallengeSchema.parse(challenge), challenge);
  assert.equal(loginSchema.parse({
    ...binding, license: "  example-license  "
  }).license, "example-license");
});

test("heartbeat and File ID requests keep their exact schemas", () => {
  const heartbeat = { ...binding, maintenance_restart_capability: false };
  assert.deepEqual(v2PresenceHeartbeatSchema.parse(heartbeat), heartbeat);
  assert.equal(v2PresenceHeartbeatSchema.safeParse({
    ...heartbeat, maintenance_restart_capability: "false"
  }).success, false);
  assert.equal(v2PresenceHeartbeatSchema.safeParse({
    ...heartbeat, unexpected: true
  }).success, false);
  const download = { ...binding, file_id: appId };
  assert.deepEqual(contextFileDownloadSchema.parse(download), download);
  assert.equal(contextFileDownloadSchema.safeParse({ ...binding }).success, false);
});
