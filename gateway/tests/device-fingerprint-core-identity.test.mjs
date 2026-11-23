import assert from "node:assert/strict";
import { before, test } from "node:test";

let deriveCpuSmbiosCoreHardwareId;

before(async () => {
  Object.assign(process.env, {
    NODE_ENV: "test",
    RAGEAUTH_BASE_URL: "http://127.0.0.1:1/api/integration",
    RAGEAUTH_API_KEY: "test-api-key",
    RAGEAUTH_API_SECRET: "test-api-secret",
    BACKEND_SESSION_SECRET: "b".repeat(64),
    SESSION_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString("base64")
  });
  ({ deriveCpuSmbiosCoreHardwareId } = await import(
    "../dist/utils/deviceFingerprint.js"
  ));
});

const UUID_COMPONENT = {
  kind: "smbios_system_uuid",
  digest: "1".repeat(64),
  stability: 100
};
const CPU_COMPONENT = {
  kind: "processor_id",
  digest: "2".repeat(64),
  stability: 45
};

test("CPU and SMBIOS identity is deterministic and order independent", () => {
  const forward = deriveCpuSmbiosCoreHardwareId([
    UUID_COMPONENT,
    CPU_COMPONENT
  ]);
  const reverse = deriveCpuSmbiosCoreHardwareId([
    CPU_COMPONENT,
    UUID_COMPONENT
  ]);

  assert.match(forward, /^hw2_[0-9a-f]{64}$/);
  assert.equal(reverse, forward);
});

test("CPU or SMBIOS replacement changes the canonical identity", () => {
  const original = deriveCpuSmbiosCoreHardwareId([
    UUID_COMPONENT,
    CPU_COMPONENT
  ]);
  const changedCpu = deriveCpuSmbiosCoreHardwareId([
    UUID_COMPONENT,
    { ...CPU_COMPONENT, digest: "3".repeat(64) }
  ]);
  const changedSmbios = deriveCpuSmbiosCoreHardwareId([
    { ...UUID_COMPONENT, digest: "4".repeat(64) },
    CPU_COMPONENT
  ]);

  assert.notEqual(changedCpu, original);
  assert.notEqual(changedSmbios, original);
});

test("missing or downgraded anchors use the existing SDK identity fallback", () => {
  assert.equal(deriveCpuSmbiosCoreHardwareId([UUID_COMPONENT]), null);
  assert.equal(deriveCpuSmbiosCoreHardwareId([CPU_COMPONENT]), null);
  assert.equal(
    deriveCpuSmbiosCoreHardwareId([
      { ...UUID_COMPONENT, stability: 99 },
      CPU_COMPONENT
    ]),
    null
  );
  assert.equal(
    deriveCpuSmbiosCoreHardwareId([
      UUID_COMPONENT,
      { ...CPU_COMPONENT, stability: 44 }
    ]),
    null
  );
});
