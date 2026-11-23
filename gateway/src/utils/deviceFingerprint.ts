import { sha256Hex } from "./crypto.js";

export type DeviceFingerprintComponent = {
  kind: string;
  digest: string;
  stability: number;
};

export type DerivedDeviceFingerprint = {
  hardwareId: string;
  gpuHardwareId: string;
  snapshotDigest: string;
  components: DeviceFingerprintComponent[];
};

const CPU_SMBIOS_CORE_ID_DOMAIN =
  "rageauth-device-v2|cpu-smbios-core-v1|";

const MACHINE_RANKS = new Map<string, number>([
  ["tpm_device_key", 110],
  ["smbios_system_uuid", 100],
  ["baseboard_serial", 95],
  ["system_serial", 90],
  ["device_key_anchor", 85],
  ["machine_guid", 60],
  ["processor_id", 45]
]);

const GPU_RANKS = new Map<string, number>([
  ["gpu_vendor_uuid", 130],
  ["gpu_container_id", 120],
  ["gpu_hardware", 110],
  ["gpu_instance", 90],
  ["gpu_fallback", 30]
]);

const KNOWN_COMPONENT_KINDS = new Set([
  ...MACHINE_RANKS.keys(),
  ...GPU_RANKS.keys(),
  "system_manufacturer",
  "system_product",
  "baseboard_manufacturer",
  "baseboard_product",
  "memory_serial",
  "memory_part",
  "gpu_description"
]);

export function deriveDeviceFingerprint(
  input: DeviceFingerprintComponent[]
): DerivedDeviceFingerprint | null {
  if (input.length < 2 || input.length > 32) {
    return null;
  }
  const components = input
    .map((component) => ({ ...component }))
    .sort((left, right) =>
      left.kind.localeCompare(right.kind) ||
      left.digest.localeCompare(right.digest)
    );
  let previous: DeviceFingerprintComponent | undefined;
  for (const component of components) {
    if (
      !KNOWN_COMPONENT_KINDS.has(component.kind) ||
      !/^[0-9a-f]{64}$/.test(component.digest) ||
      !Number.isSafeInteger(component.stability) ||
      component.stability < 0 ||
      component.stability > 100 ||
      (
        previous?.kind === component.kind &&
        previous.digest === component.digest
      )
    ) {
      return null;
    }
    previous = component;
  }

  const machineAnchor = anchorMaterial(components, MACHINE_RANKS);
  const gpuAnchor = anchorMaterial(components, GPU_RANKS);
  if (!machineAnchor || !gpuAnchor) {
    return null;
  }
  const snapshot = frame(
    components
      .map((component) => `${component.kind}=${component.digest}`)
      .sort()
  );
  return {
    hardwareId: `hw2_${sha256Hex(
      `rageauth-device-v2|machine-components|${machineAnchor}`
    )}`,
    gpuHardwareId: `gpu2_${sha256Hex(
      `rageauth-device-v2|gpu-components|${gpuAnchor}`
    )}`,
    snapshotDigest: `dev2_${sha256Hex(
      `rageauth-device-v2|snapshot|${snapshot}`
    )}`,
    components
  };
}

export function fingerprintComponentsDigest(
  input: DeviceFingerprintComponent[]
): string {
  const canonical = input
    .map((component) => ({ ...component }))
    .sort((left, right) =>
      left.kind.localeCompare(right.kind) ||
      left.digest.localeCompare(right.digest)
    )
    .map((component) =>
      `${component.kind}\n${component.digest}\n${component.stability}`
    )
    .join("\n--\n");
  return sha256Hex(canonical);
}

export function deriveCpuSmbiosCoreHardwareId(
  input: DeviceFingerprintComponent[]
): string | null {
  const systemUuids = input.filter(
    (component) =>
      component.kind === "smbios_system_uuid" &&
      component.stability === 100 &&
      /^[0-9a-f]{64}$/.test(component.digest)
  );
  const processorIds = input.filter(
    (component) =>
      component.kind === "processor_id" &&
      component.stability >= 45 &&
      /^[0-9a-f]{64}$/.test(component.digest)
  );
  if (systemUuids.length !== 1 || processorIds.length === 0) {
    return null;
  }

  const anchors = [systemUuids[0]!, ...processorIds]
    .map((component) => `${component.kind}=${component.digest}`)
    .sort();
  return `hw2_${sha256Hex(`${CPU_SMBIOS_CORE_ID_DOMAIN}${frame(anchors)}`)}`;
}

export function deviceKeyAnchorDigest(deviceKeyId: string): string | null {
  if (!/^[0-9a-f]{64}$/.test(deviceKeyId)) {
    return null;
  }
  return sha256Hex(
    `rageauth-device-v2|component|device_key_anchor|${deviceKeyId.toUpperCase()}`
  );
}

function anchorMaterial(
  components: DeviceFingerprintComponent[],
  ranks: Map<string, number>
): string | null {
  let bestRank = 0;
  for (const component of components) {
    bestRank = Math.max(bestRank, ranks.get(component.kind) ?? 0);
  }
  if (bestRank === 0) {
    return null;
  }
  return frame(
    components
      .filter((component) => ranks.get(component.kind) === bestRank)
      .map((component) => `${component.kind}=${component.digest}`)
      .sort()
  );
}

function frame(values: string[]): string {
  return values
    .map((value) => `${Buffer.byteLength(value, "utf8")}:${value};`)
    .join("");
}
