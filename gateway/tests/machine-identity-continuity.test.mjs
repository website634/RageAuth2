import assert from "node:assert/strict";
import crypto from "node:crypto";
import { before, test } from "node:test";

const APP_ID = "11111111-2222-4333-8444-555555555555";
const USER_ID = "machine-continuity-user";
const LICENSE = "continuity-test-license";
const DEVICE_KEY_ID = "1".repeat(64);
const CORE_HWID = `hw2_${"2".repeat(64)}`;
const CHANGED_HWID = `hw2_${"3".repeat(64)}`;
const GPU_HWID = `gpu2_${"4".repeat(64)}`;

let DeviceBindingService;

before(async () => {
  Object.assign(process.env, {
    NODE_ENV: "test",
    RAGEAUTH_BASE_URL: "http://127.0.0.1:1/api/integration",
    RAGEAUTH_API_KEY: "test-api-key",
    RAGEAUTH_API_SECRET: "test-api-secret",
    BACKEND_SESSION_SECRET: "b".repeat(64),
    SESSION_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString("base64")
  });
  ({ DeviceBindingService } = await import(
    "../dist/services/deviceBinding.service.js"
  ));
});

test("verified device continuity survives one changed firmware anchor", async () => {
  const service = await enrolledService();
  const result = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    candidateCoreHardwareId: CHANGED_HWID,
    components: driftedSmbiosComponents()
  });

  assert.equal(result.status, "matched");
  assert.equal(result.coreHardwareId, CORE_HWID);
  assert.deepEqual(result.matchedAnchorKinds, [
    "baseboard_serial",
    "processor_id",
    "system_serial"
  ]);
  assert.deepEqual(result.changedAnchorKinds, ["smbios_system_uuid"]);
});

test("strict same-machine continuity can recover one stale device key but never a changed GPU", async () => {
  const service = await enrolledService();
  const changedDeviceKeyWithCopiedHwid =
    await service.resolveCoreHardwareIdentity({
      ...requestContext(),
      deviceKeyId: "8".repeat(64),
      candidateCoreHardwareId: CORE_HWID,
      components: baselineComponents()
    });
  const changedDeviceKey = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    deviceKeyId: "9".repeat(64),
    candidateCoreHardwareId: CHANGED_HWID,
    components: driftedSmbiosComponents()
  });
  const changedCanonicalMachine =
    await service.resolveCoreHardwareIdentity({
      ...requestContext(),
      deviceKeyId: "7".repeat(64),
      candidateCoreHardwareId: CHANGED_HWID,
      components: baselineComponents()
    });
  const changedGpu = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    gpuHardwareId: `gpu2_${"9".repeat(64)}`,
    candidateCoreHardwareId: CHANGED_HWID,
    components: driftedSmbiosComponents()
  });

  assert.equal(changedDeviceKeyWithCopiedHwid.status, "device_key_recovery");
  assert.equal(changedDeviceKeyWithCopiedHwid.rageAuthUserId, USER_ID);
  assert.equal(changedDeviceKeyWithCopiedHwid.coreHardwareId, CORE_HWID);
  assert.equal(changedDeviceKey.status, "rejected");
  assert.equal(changedDeviceKey.reason, "device_key_mismatch");
  assert.equal(changedCanonicalMachine.status, "rejected");
  assert.equal(changedCanonicalMachine.reason, "device_key_mismatch");
  assert.equal(changedGpu.status, "rejected");
  assert.equal(changedGpu.reason, "gpu_hwid_mismatch");
});

test("automatic device-key recovery rotates once and preserves the enrolled machine identity", async () => {
  const service = await enrolledService();
  const replacementDeviceKeyId = "8".repeat(64);
  const recovery = await service.recoverDeviceKeyForContinuity({
    applicationId: APP_ID,
    rageAuthUserId: USER_ID,
    licenseCode: LICENSE,
    identity: identity(replacementDeviceKeyId),
    candidateCoreHardwareId: CORE_HWID,
    gpuHardwareId: GPU_HWID,
    components: baselineComponents()
  });

  assert.equal(recovery.status, "recovered");
  assert.equal(recovery.previousDeviceKeyId, DEVICE_KEY_ID);
  assert.equal(recovery.coreHardwareId, CORE_HWID);
  assert.equal(
    await service.verifyExistingBinding({
      applicationId: APP_ID,
      rageAuthUserId: USER_ID,
      deviceKeyId: replacementDeviceKeyId
    }),
    true
  );
  assert.equal(
    await service.verifyExistingBinding({
      applicationId: APP_ID,
      rageAuthUserId: USER_ID,
      deviceKeyId: DEVICE_KEY_ID
    }),
    false
  );

  const repeated = await service.recoverDeviceKeyForContinuity({
    applicationId: APP_ID,
    rageAuthUserId: USER_ID,
    licenseCode: LICENSE,
    identity: identity("9".repeat(64)),
    candidateCoreHardwareId: CORE_HWID,
    gpuHardwareId: GPU_HWID,
    components: baselineComponents()
  });
  assert.equal(repeated.status, "cooldown");
});

test("a core-authenticated legacy binding upgrades once after Windows reinstall", async () => {
  const service = new DeviceBindingService();
  assert.equal(
    await service.bindOrVerify({
      applicationId: APP_ID,
      rageAuthUserId: USER_ID,
      identity: identity(DEVICE_KEY_ID)
    }),
    "bound"
  );

  const replacementIdentity = validIdentity();
  const replacementDeviceKeyId = replacementIdentity.key_id;
  const upgraded =
    await service.upgradeLegacyDeviceKeyAfterCoreAuthentication({
      applicationId: APP_ID,
      rageAuthUserId: USER_ID,
      licenseCode: LICENSE,
      identity: replacementIdentity,
      coreHardwareId: CORE_HWID,
      gpuHardwareId: GPU_HWID,
      components: baselineComponents()
    });

  assert.equal(upgraded.status, "upgraded");
  assert.equal(upgraded.previousDeviceKeyId, DEVICE_KEY_ID);
  assert.deepEqual(upgraded.enrolledAnchorKinds, [
    "baseboard_serial",
    "processor_id",
    "smbios_system_uuid",
    "system_serial"
  ]);
  assert.equal(
    await service.verifyExistingBinding({
      applicationId: APP_ID,
      rageAuthUserId: USER_ID,
      deviceKeyId: replacementDeviceKeyId
    }),
    true
  );
  assert.equal(
    (
      await service.resolveCoreHardwareIdentity({
        ...requestContext(),
        deviceKeyId: replacementDeviceKeyId,
        candidateCoreHardwareId: CORE_HWID,
        components: baselineComponents()
      })
    ).status,
    "current"
  );
});

test("legacy binding upgrade requires a durable hardware baseline", async () => {
  const service = new DeviceBindingService();
  assert.equal(
    await service.bindOrVerify({
      applicationId: APP_ID,
      rageAuthUserId: USER_ID,
      identity: identity(DEVICE_KEY_ID)
    }),
    "bound"
  );

  const result = await service.upgradeLegacyDeviceKeyAfterCoreAuthentication({
    applicationId: APP_ID,
    rageAuthUserId: USER_ID,
    licenseCode: LICENSE,
    identity: validIdentity(),
    coreHardwareId: CORE_HWID,
    gpuHardwareId: GPU_HWID,
    components: [component("processor_id", "d")]
  });

  assert.equal(result.status, "insufficient_evidence");
  assert.equal(
    await service.verifyExistingBinding({
      applicationId: APP_ID,
      rageAuthUserId: USER_ID,
      deviceKeyId: DEVICE_KEY_ID
    }),
    true
  );
});

test("processor ID plus one board anchor cannot recover a device key", async () => {
  const service = await enrolledService();
  const result = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    deviceKeyId: "8".repeat(64),
    candidateCoreHardwareId: CORE_HWID,
    components: [
      component("processor_id", "d"),
      component("baseboard_serial", "b"),
      component("smbios_system_uuid", "9"),
      component("system_serial", "8")
    ]
  });

  assert.equal(result.status, "rejected");
  assert.equal(result.reason, "device_key_mismatch");
  assert.deepEqual(result.matchedAnchorKinds, [
    "baseboard_serial",
    "processor_id"
  ]);
});

test("an application-wide unique hardware quorum can recover one stale device key", async () => {
  const service = await enrolledService({
    components: uniqueEvidenceBaselineComponents()
  });
  await enrollPeerBindings(service, 19);

  const result = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    deviceKeyId: "8".repeat(64),
    candidateCoreHardwareId: CORE_HWID,
    components: uniqueEvidenceCurrentComponents()
  });

  assert.equal(result.status, "device_key_recovery");
  assert.equal(result.evidenceMode, "observed_unique_hardware_quorum");
  assert.equal(result.observedBindingPopulation, 20);
  assert.equal(result.gpuHardwareIdUnique, true);
  assert.deepEqual(result.uniqueMatchedAnchorKinds, [
    "baseboard_serial",
    "memory_serial",
    "processor_id"
  ]);
});

test("the same protected device key can retain identity through an observed-unique HWID drift", async () => {
  const service = await enrolledService({
    components: uniqueEvidenceBaselineComponents()
  });
  await enrollPeerBindings(service, 19);

  const result = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    candidateCoreHardwareId: CHANGED_HWID,
    components: uniqueEvidenceCurrentComponents()
  });

  assert.equal(result.status, "matched");
  assert.equal(result.coreHardwareId, CORE_HWID);
  assert.equal(result.evidenceMode, "observed_unique_hardware_quorum");
  assert.equal(result.observedBindingPopulation, 20);
});

test("the same protected device key tolerates unstable firmware with an exact CPU and GPU quorum", async () => {
  const service = await enrolledService({
    components: protectedKeyDriftBaselineComponents()
  });

  const result = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    candidateCoreHardwareId: CHANGED_HWID,
    components: protectedKeyDriftCurrentComponents()
  });

  assert.equal(result.status, "matched");
  assert.equal(result.coreHardwareId, CORE_HWID);
  assert.equal(result.evidenceMode, "same_device_key_hardware_quorum");
  assert.deepEqual(result.matchedAnchorKinds, [
    "processor_id",
    "gpu_vendor_uuid",
    "gpu_container_id"
  ]);
  assert.deepEqual(result.changedAnchorKinds, [
    "baseboard_serial",
    "smbios_system_uuid",
    "memory_serial"
  ]);
});

test("the protected-key drift quorum never authorizes a replacement key", async () => {
  const service = await enrolledService({
    components: protectedKeyDriftBaselineComponents()
  });

  const result = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    deviceKeyId: "8".repeat(64),
    candidateCoreHardwareId: CORE_HWID,
    components: protectedKeyDriftCurrentComponents()
  });

  assert.equal(result.status, "rejected");
  assert.equal(result.reason, "device_key_mismatch");
});

test("the protected-key drift quorum requires the processor and both GPU anchors", async () => {
  const service = await enrolledService({
    components: protectedKeyDriftBaselineComponents()
  });
  const cases = [
    protectedKeyDriftCurrentComponents().filter(
      (item) => item.kind !== "processor_id"
    ),
    protectedKeyDriftCurrentComponents().filter(
      (item) => item.kind !== "gpu_vendor_uuid"
    ),
    protectedKeyDriftCurrentComponents().filter(
      (item) => item.kind !== "gpu_container_id"
    )
  ];

  for (const components of cases) {
    const result = await service.resolveCoreHardwareIdentity({
      ...requestContext(),
      candidateCoreHardwareId: CHANGED_HWID,
      components
    });
    assert.equal(result.status, "rejected");
    assert.equal(result.reason, "insufficient_machine_continuity");
  }
});

test("the protected-key drift quorum never overrides a changed GPU ID", async () => {
  const service = await enrolledService({
    components: protectedKeyDriftBaselineComponents()
  });

  const result = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    candidateCoreHardwareId: CHANGED_HWID,
    gpuHardwareId: `gpu2_${"9".repeat(64)}`,
    components: protectedKeyDriftCurrentComponents()
  });

  assert.equal(result.status, "rejected");
  assert.equal(result.reason, "gpu_hwid_mismatch");
});

test("a processor ID collision disables the observed-unique fallback", async () => {
  const service = await enrolledService({
    components: uniqueEvidenceBaselineComponents()
  });
  await enrollPeerBindings(service, 18);
  await enrollPeerBinding(service, 19, {
    processorDigest: "d".repeat(64)
  });

  const result = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    deviceKeyId: "8".repeat(64),
    candidateCoreHardwareId: CORE_HWID,
    components: uniqueEvidenceCurrentComponents()
  });

  assert.equal(result.status, "rejected");
  assert.equal(result.reason, "device_key_mismatch");
  assert.equal(result.observedBindingPopulation, 20);
  assert.equal(result.uniqueMatchedAnchorKinds.includes("processor_id"), false);
});

test("sparse processor coverage cannot be mistaken for application-wide uniqueness", async () => {
  const service = await enrolledService({
    components: uniqueEvidenceBaselineComponents()
  });
  for (let index = 0; index < 19; index += 1) {
    await enrollPeerBinding(service, index, { omitProcessor: true });
  }

  const result = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    deviceKeyId: "8".repeat(64),
    candidateCoreHardwareId: CORE_HWID,
    components: uniqueEvidenceCurrentComponents()
  });

  assert.equal(result.status, "rejected");
  assert.equal(result.reason, "device_key_mismatch");
  assert.equal(result.observedBindingPopulation, 20);
  assert.equal(result.uniqueMatchedAnchorKinds.includes("processor_id"), false);
});

test("a shared GPU cannot complete the unique quorum without unique memory evidence", async () => {
  const service = await enrolledService();
  await enrollPeerBindings(service, 18);
  await enrollPeerBinding(service, 19, { gpuHardwareId: GPU_HWID });

  const result = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    deviceKeyId: "8".repeat(64),
    candidateCoreHardwareId: CORE_HWID,
    components: [
      component("baseboard_serial", "b"),
      component("processor_id", "d")
    ]
  });

  assert.equal(result.status, "rejected");
  assert.equal(result.reason, "device_key_mismatch");
  assert.equal(result.gpuHardwareIdUnique, false);
});

test("unique supporting hardware never overrides a changed canonical machine ID", async () => {
  const service = await enrolledService({
    components: uniqueEvidenceBaselineComponents()
  });
  await enrollPeerBindings(service, 19);

  const result = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    deviceKeyId: "8".repeat(64),
    candidateCoreHardwareId: CHANGED_HWID,
    components: uniqueEvidenceCurrentComponents()
  });

  assert.equal(result.status, "rejected");
  assert.equal(result.reason, "device_key_mismatch");
});

test("one matching machine anchor cannot authorize an HWID change", async () => {
  const service = await enrolledService();
  const result = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    candidateCoreHardwareId: CHANGED_HWID,
    components: [
      component("processor_id", "d"),
      component("smbios_system_uuid", "9"),
      component("baseboard_serial", "8"),
      component("system_serial", "7")
    ]
  });

  assert.equal(result.status, "rejected");
  assert.equal(result.reason, "insufficient_machine_continuity");
  assert.deepEqual(result.matchedAnchorKinds, ["processor_id"]);
});

test("the enrollment baseline is immutable and blocks staged identity ratcheting", async () => {
  const service = await enrolledService();
  await service.rememberMachineIdentity({
    applicationId: APP_ID,
    rageAuthUserId: USER_ID,
    licenseCode: LICENSE,
    deviceKeyId: DEVICE_KEY_ID,
    coreHardwareId: CORE_HWID,
    gpuHardwareId: GPU_HWID,
    components: [
      ...driftedSmbiosComponents(),
      component("memory_serial", "f")
    ],
    augmentEnrollmentAnchors: true
  });

  const stagedChange = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    candidateCoreHardwareId: CHANGED_HWID,
    components: [
      component("processor_id", "d"),
      component("smbios_system_uuid", "9"),
      component("baseboard_serial", "8"),
      component("system_serial", "7")
    ]
  });
  assert.equal(stagedChange.status, "rejected");
  assert.equal(stagedChange.reason, "insufficient_machine_continuity");
});

test("license isolation and device reset remove continuity", async () => {
  const service = await enrolledService();
  const wrongLicense = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    licenseCode: "another-license",
    candidateCoreHardwareId: CHANGED_HWID,
    components: driftedSmbiosComponents()
  });
  assert.equal(wrongLicense.status, "none");

  assert.equal(await service.resetBinding(APP_ID, USER_ID), true);
  const afterReset = await service.resolveCoreHardwareIdentity({
    ...requestContext(),
    candidateCoreHardwareId: CHANGED_HWID,
    components: driftedSmbiosComponents()
  });
  assert.equal(afterReset.status, "none");
});

async function enrolledService(options = {}) {
  const service = new DeviceBindingService();
  assert.equal(
    await service.bindOrVerify({
      applicationId: APP_ID,
      rageAuthUserId: USER_ID,
      identity: {
        ...identity(DEVICE_KEY_ID)
      }
    }),
    "bound"
  );
  await service.rememberMachineIdentity({
    applicationId: APP_ID,
    rageAuthUserId: USER_ID,
    licenseCode: LICENSE,
    deviceKeyId: DEVICE_KEY_ID,
    coreHardwareId: CORE_HWID,
    gpuHardwareId: options.gpuHardwareId ?? GPU_HWID,
    components: options.components ?? baselineComponents()
  });
  return service;
}

async function enrollPeerBindings(service, count) {
  for (let index = 0; index < count; index += 1) {
    await enrollPeerBinding(service, index);
  }
}

async function enrollPeerBinding(service, index, overrides = {}) {
  const userId = `continuity-peer-${index}`;
  const deviceKeyId = digestFor(`${userId}:device-key`);
  const gpuHardwareId =
    overrides.gpuHardwareId ?? `gpu2_${digestFor(`${userId}:gpu`)}`;
  assert.equal(
    await service.bindOrVerify({
      applicationId: APP_ID,
      rageAuthUserId: userId,
      identity: identity(deviceKeyId)
    }),
    "bound"
  );
  await service.rememberMachineIdentity({
    applicationId: APP_ID,
    rageAuthUserId: userId,
    licenseCode: `peer-license-${index}`,
    deviceKeyId,
    coreHardwareId: `hw2_${digestFor(`${userId}:core`)}`,
    gpuHardwareId,
    components: [
      digestedComponent("smbios_system_uuid", `${userId}:smbios`, 100),
      digestedComponent("baseboard_serial", `${userId}:board`, 95),
      digestedComponent("system_serial", `${userId}:system`, 90),
      ...(overrides.omitProcessor
        ? []
        : [{
            kind: "processor_id",
            digest:
              overrides.processorDigest ?? digestFor(`${userId}:processor`),
            stability: 45
          }]),
      digestedComponent("memory_serial", `${userId}:memory`, 35)
    ]
  });
}

function identity(keyId) {
  return {
    algorithm: "ecdsa-p256-sha256",
    key_id: keyId,
    x: "unused",
    y: "unused",
    storage: "platform"
  };
}

function validIdentity() {
  const { publicKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1"
  });
  const jwk = publicKey.export({ format: "jwk" });
  const encodedPoint = Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(jwk.x, "base64url"),
    Buffer.from(jwk.y, "base64url")
  ]);
  return {
    algorithm: "ecdsa-p256-sha256",
    key_id: crypto.createHash("sha256").update(encodedPoint).digest("hex"),
    x: jwk.x,
    y: jwk.y,
    storage: "platform"
  };
}

function requestContext() {
  return {
    applicationId: APP_ID,
    licenseCode: LICENSE,
    deviceKeyId: DEVICE_KEY_ID,
    gpuHardwareId: GPU_HWID
  };
}

function baselineComponents() {
  return [
    component("smbios_system_uuid", "a"),
    component("baseboard_serial", "b"),
    component("system_serial", "c"),
    component("processor_id", "d")
  ];
}

function driftedSmbiosComponents() {
  return baselineComponents().map((item) =>
    item.kind === "smbios_system_uuid" ? component(item.kind, "e") : item
  );
}

function uniqueEvidenceBaselineComponents() {
  return [
    ...baselineComponents(),
    component("memory_serial", "f")
  ];
}

function uniqueEvidenceCurrentComponents() {
  return [
    component("baseboard_serial", "b"),
    component("processor_id", "d"),
    component("memory_serial", "f")
  ];
}

function protectedKeyDriftBaselineComponents() {
  return [
    component("smbios_system_uuid", "a"),
    component("baseboard_serial", "b"),
    component("processor_id", "d"),
    component("memory_serial", "f"),
    component("gpu_vendor_uuid", "6"),
    component("gpu_container_id", "7")
  ];
}

function protectedKeyDriftCurrentComponents() {
  return [
    component("smbios_system_uuid", "8"),
    component("baseboard_serial", "9"),
    component("processor_id", "d"),
    component("memory_serial", "0"),
    component("gpu_vendor_uuid", "6"),
    component("gpu_container_id", "7")
  ];
}

function digestedComponent(kind, seed, stability) {
  return { kind, digest: digestFor(seed), stability };
}

function digestFor(value) {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

function component(kind, character) {
  return {
    kind,
    digest: character.repeat(64),
    stability: kind === "processor_id" ? 45 : 100
  };
}
