import crypto from "node:crypto";
import {
  env,
  hardwareInventoryEncryptionKey
} from "../config/env.js";
import {
  hardwareInventorySchema,
  type HardwareInventoryInput
} from "../validators/auth.validators.js";
import {
  hashSecret,
  openSealedJson,
  sealJson,
  sha256Hex
} from "../utils/crypto.js";
import {
  closeRedisClient,
  createHardenedRedisClient,
  type HardenedRedisClient,
  redisHealthCheck,
  runRedisCommand,
  scanRedisKeys
} from "../utils/redis.js";
import type {
  DeviceAttestationAssurance,
  DeviceAttestationResult
} from "./deviceAttestation.service.js";

const RECORD_CONTEXT = "v2-hardware-inventory-record";
const ENCRYPTION_PREFIX = "hi1.";
const MAX_ENCRYPTED_INVENTORY_BYTES = 1024 * 1024;

type StoredHardwareInventoryRecord = {
  version: 1;
  applicationId: string;
  rageAuthUserId: string;
  deviceKeyId: string;
  inventoryDigest: string;
  schemaVersion: 1;
  consentVersion: string;
  itemCount: number;
  attestationAssurance: DeviceAttestationAssurance;
  attestationPolicyId?: string;
  attestationPolicyRevision?: number;
  attestationVerdictId?: string;
  attestationVerifiedAt?: number;
  attestationExpiresAt?: number;
  firstCollectedAt: string;
  lastCollectedAt: string;
  expiresAt: string;
  encryptedInventory: string;
};

export type HardwareInventoryView = {
  application_id: string;
  user_id: string;
  device_key_id: string;
  inventory_digest: string;
  schema_version: 1;
  consent_version: string;
  item_count: number;
  collection_profile: "hardware" | "extended";
  category_counts: Record<string, number>;
  attestation: {
    assurance: DeviceAttestationAssurance;
    policy_id?: string;
    policy_revision?: number;
    verdict_id?: string;
    verified_at?: number;
    expires_at?: number;
  };
  first_collected_at: string;
  last_collected_at: string;
  retained_until: string;
  items: HardwareInventoryInput["items"];
};

export type HardwareInventorySummary = Omit<HardwareInventoryView, "items">;

export class HardwareInventoryService {
  private readonly records = new Map<
    string,
    { serialized: string; expiresAt: number }
  >();
  private readonly redis: HardenedRedisClient | null;

  constructor() {
    this.redis =
      env.V2_HARDWARE_INVENTORY_MODE !== "off" && env.REDIS_URL
        ? createHardenedRedisClient({
            url: env.REDIS_URL,
            label: "V2 hardware inventory"
          })
        : null;
  }

  async connect(): Promise<void> {
    if (!this.redis || this.redis.isOpen) {
      return;
    }
    await this.redis.connect();
  }

  async disconnect(): Promise<void> {
    await closeRedisClient(this.redis);
    this.records.clear();
  }

  async healthCheck(): Promise<boolean> {
    if (env.V2_HARDWARE_INVENTORY_MODE === "off") {
      return true;
    }
    return redisHealthCheck(this.redis);
  }

  get enabled(): boolean {
    return env.V2_HARDWARE_INVENTORY_MODE !== "off";
  }

  async store(input: {
    applicationId: string;
    rageAuthUserId: string;
    deviceKeyId: string;
    inventory: HardwareInventoryInput;
    attestation: DeviceAttestationResult;
  }): Promise<HardwareInventoryView> {
    if (!this.enabled) {
      throw new Error("V2 hardware inventory is disabled");
    }
    assertStorageIdentity(input);
    const inventory = hardwareInventorySchema.parse(input.inventory);
    const inventoryDigest = hardwareInventoryDigest(inventory);
    const key = inventoryRedisKey(
      input.applicationId,
      input.rageAuthUserId
    );
    const now = new Date();
    const previous = await this.readStoredRecord(key);
    const firstCollectedAt =
      previous &&
      previous.applicationId === input.applicationId &&
      previous.rageAuthUserId === input.rageAuthUserId &&
      previous.deviceKeyId === input.deviceKeyId
        ? previous.firstCollectedAt
        : now.toISOString();
    const expiresAt = new Date(
      now.getTime() +
        env.V2_HARDWARE_INVENTORY_RETENTION_SECONDS * 1000
    );
    const recordMetadata = {
      applicationId: input.applicationId,
      rageAuthUserId: input.rageAuthUserId,
      deviceKeyId: input.deviceKeyId,
      inventoryDigest,
      consentVersion: inventory.consent_version
    };
    const plaintext = Buffer.from(
      JSON.stringify(canonicalInventory(inventory)),
      "utf8"
    );
    let encryptedInventory = "";
    try {
      encryptedInventory = encryptInventory(
        plaintext,
        inventoryAad(recordMetadata)
      );
    } finally {
      plaintext.fill(0);
    }

    const record: StoredHardwareInventoryRecord = {
      version: 1,
      ...recordMetadata,
      schemaVersion: 1,
      itemCount: inventory.items.length,
      attestationAssurance: input.attestation.assurance,
      attestationPolicyId: input.attestation.policyId,
      attestationPolicyRevision: input.attestation.policyRevision,
      attestationVerdictId: input.attestation.verdictId,
      attestationVerifiedAt: input.attestation.verifiedAt,
      attestationExpiresAt: input.attestation.expiresAt,
      firstCollectedAt,
      lastCollectedAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
      encryptedInventory
    };
    const serialized = sealJson(RECORD_CONTEXT, record);
    if (this.redis) {
      await runRedisCommand(
        this.redis,
        "store v2 hardware inventory",
        () =>
          this.redis!.set(key, serialized, {
            EX: env.V2_HARDWARE_INVENTORY_RETENTION_SECONDS
          })
      );
    } else {
      this.cleanupExpired();
      this.records.set(key, {
        serialized,
        expiresAt: expiresAt.getTime()
      });
    }
    return viewFromRecord(record, inventory);
  }

  async get(
    applicationId: string,
    rageAuthUserId: string
  ): Promise<HardwareInventoryView | null> {
    assertApplicationAndUser(applicationId, rageAuthUserId);
    const key = inventoryRedisKey(applicationId, rageAuthUserId);
    const record = await this.readStoredRecord(key);
    if (
      !record ||
      record.applicationId !== applicationId ||
      record.rageAuthUserId !== rageAuthUserId
    ) {
      return null;
    }
    const plaintext = decryptInventory(
      record.encryptedInventory,
      inventoryAad(record)
    );
    try {
      const parsed = hardwareInventorySchema.safeParse(
        JSON.parse(plaintext.toString("utf8"))
      );
      if (
        !parsed.success ||
        parsed.data.schema_version !== record.schemaVersion ||
        parsed.data.consent_version !== record.consentVersion ||
        parsed.data.items.length !== record.itemCount ||
        hardwareInventoryDigest(parsed.data) !== record.inventoryDigest
      ) {
        return null;
      }
      return viewFromRecord(record, parsed.data);
    } finally {
      plaintext.fill(0);
    }
  }

  async listSummaries(input: {
    applicationId: string;
    limit?: number;
  }): Promise<HardwareInventorySummary[]> {
    assertApplicationAndUser(input.applicationId, "admin-list");
    const limit = Math.min(Math.max(input.limit ?? 100, 1), 500);
    const records: StoredHardwareInventoryRecord[] = [];
    if (this.redis) {
      const keys = await scanRedisKeys(this.redis, {
        label: "scan v2 hardware inventory for admin",
        pattern: `${hardwareInventoryRedisKeyPrefix()}*`,
        maxKeys: 10_000
      });
      for (const key of keys) {
        const record = await this.readStoredRecord(key);
        if (record) {
          records.push(record);
        }
      }
    } else {
      this.cleanupExpired();
      for (const value of this.records.values()) {
        const record = parseStoredRecord(value.serialized);
        if (record) {
          records.push(record);
        }
      }
    }

    const selected = records
      .filter((record) => record.applicationId === input.applicationId)
      .sort((left, right) => (
        right.lastCollectedAt.localeCompare(left.lastCollectedAt)
      ))
      .slice(0, limit);
    const summaries: HardwareInventorySummary[] = [];
    for (const record of selected) {
      const plaintext = decryptInventory(
        record.encryptedInventory,
        inventoryAad(record)
      );
      try {
        const parsed = hardwareInventorySchema.safeParse(
          JSON.parse(plaintext.toString("utf8"))
        );
        if (
          !parsed.success ||
          parsed.data.items.length !== record.itemCount ||
          hardwareInventoryDigest(parsed.data) !== record.inventoryDigest
        ) {
          continue;
        }
        const { items: _items, ...summary } = viewFromRecord(
          record,
          parsed.data
        );
        summaries.push(summary);
      } finally {
        plaintext.fill(0);
      }
    }
    return summaries;
  }

  async remove(
    applicationId: string,
    rageAuthUserId: string
  ): Promise<boolean> {
    assertApplicationAndUser(applicationId, rageAuthUserId);
    const key = inventoryRedisKey(applicationId, rageAuthUserId);
    if (this.redis) {
      return (
        await runRedisCommand(
          this.redis,
          "delete v2 hardware inventory",
          () => this.redis!.del(key)
        )
      ) > 0;
    }
    this.cleanupExpired();
    return this.records.delete(key);
  }

  private async readStoredRecord(
    key: string
  ): Promise<StoredHardwareInventoryRecord | null> {
    let serialized: string | null;
    if (this.redis) {
      serialized = await runRedisCommand(
        this.redis,
        "read v2 hardware inventory",
        () => this.redis!.get(key)
      );
    } else {
      this.cleanupExpired();
      serialized = this.records.get(key)?.serialized ?? null;
    }
    if (!serialized) {
      return null;
    }
    return parseStoredRecord(serialized);
  }

  private cleanupExpired(): void {
    const now = Date.now();
    for (const [key, record] of this.records) {
      if (record.expiresAt <= now) {
        this.records.delete(key);
      }
    }
  }
}

export function hardwareInventoryDigest(
  inventory: HardwareInventoryInput
): string {
  const serialized = Buffer.from(
    JSON.stringify(canonicalInventory(inventory)),
    "utf8"
  );
  try {
    return sha256Hex(serialized);
  } finally {
    serialized.fill(0);
  }
}

function canonicalInventory(
  inventory: HardwareInventoryInput
): HardwareInventoryInput {
  return {
    schema_version: 1,
    consent_version: inventory.consent_version,
    items: inventory.items.map((item) => ({
      category: item.category,
      instance: item.instance,
      name: item.name,
      value: item.value,
      identifier: item.identifier,
      source: item.source
    }))
  };
}

function viewFromRecord(
  record: StoredHardwareInventoryRecord,
  inventory: HardwareInventoryInput
): HardwareInventoryView {
  const categoryCounts: Record<string, number> = {};
  for (const item of inventory.items) {
    categoryCounts[item.category] =
      (categoryCounts[item.category] ?? 0) + 1;
  }
  const extendedCategories = new Set([
    "application",
    "display",
    "network",
    "time_sync"
  ]);
  return {
    application_id: record.applicationId,
    user_id: record.rageAuthUserId,
    device_key_id: record.deviceKeyId,
    inventory_digest: record.inventoryDigest,
    schema_version: record.schemaVersion,
    consent_version: record.consentVersion,
    item_count: record.itemCount,
    collection_profile: inventory.items.some((item) =>
      extendedCategories.has(item.category)
    )
      ? "extended"
      : "hardware",
    category_counts: Object.fromEntries(
      Object.entries(categoryCounts).sort(([left], [right]) =>
        left.localeCompare(right)
      )
    ),
    attestation: {
      assurance: record.attestationAssurance,
      policy_id: record.attestationPolicyId,
      policy_revision: record.attestationPolicyRevision,
      verdict_id: record.attestationVerdictId,
      verified_at: record.attestationVerifiedAt,
      expires_at: record.attestationExpiresAt
    },
    first_collected_at: record.firstCollectedAt,
    last_collected_at: record.lastCollectedAt,
    retained_until: record.expiresAt,
    items: inventory.items.map((item) => ({ ...item }))
  };
}

function parseStoredRecord(
  serialized: string
): StoredHardwareInventoryRecord | null {
  try {
    const record = openSealedJson<unknown>(RECORD_CONTEXT, serialized);
    if (!record || typeof record !== "object" || Array.isArray(record)) {
      return null;
    }
    const value = record as Record<string, unknown>;
    const required = [
      "applicationId",
      "attestationAssurance",
      "consentVersion",
      "deviceKeyId",
      "encryptedInventory",
      "expiresAt",
      "firstCollectedAt",
      "inventoryDigest",
      "itemCount",
      "lastCollectedAt",
      "rageAuthUserId",
      "schemaVersion",
      "version"
    ];
    const optional = [
      "attestationExpiresAt",
      "attestationPolicyId",
      "attestationPolicyRevision",
      "attestationVerdictId",
      "attestationVerifiedAt"
    ];
    const keys = Object.keys(value);
    if (
      required.some((key) => !keys.includes(key)) ||
      keys.some((key) => !required.includes(key) && !optional.includes(key)) ||
      value.version !== 1 ||
      value.schemaVersion !== 1 ||
      typeof value.applicationId !== "string" ||
      typeof value.rageAuthUserId !== "string" ||
      typeof value.deviceKeyId !== "string" ||
      !/^[0-9a-f]{64}$/.test(value.deviceKeyId) ||
      typeof value.inventoryDigest !== "string" ||
      !/^[0-9a-f]{64}$/.test(value.inventoryDigest) ||
      typeof value.consentVersion !== "string" ||
      !/^[0-9A-Za-z][0-9A-Za-z._-]{2,63}$/.test(value.consentVersion) ||
      !Number.isInteger(value.itemCount) ||
      (value.itemCount as number) < 1 ||
      (value.itemCount as number) > 896 ||
      !isAttestationAssurance(value.attestationAssurance) ||
      !isOptionalPolicyId(value.attestationPolicyId) ||
      !isOptionalPositiveInteger(value.attestationPolicyRevision) ||
      !isOptionalVerdictId(value.attestationVerdictId) ||
      !isOptionalUnixTime(value.attestationVerifiedAt) ||
      !isOptionalUnixTime(value.attestationExpiresAt) ||
      typeof value.encryptedInventory !== "string" ||
      value.encryptedInventory.length > MAX_ENCRYPTED_INVENTORY_BYTES
    ) {
      return null;
    }
    assertApplicationAndUser(value.applicationId, value.rageAuthUserId);
    const firstCollectedAt = parseStorageDate(value.firstCollectedAt);
    const lastCollectedAt = parseStorageDate(value.lastCollectedAt);
    const expiresAt = parseStorageDate(value.expiresAt);
    if (
      !firstCollectedAt ||
      !lastCollectedAt ||
      !expiresAt ||
      firstCollectedAt > lastCollectedAt ||
      lastCollectedAt.getTime() > Date.now() + 30_000 ||
      expiresAt <= lastCollectedAt ||
      expiresAt.getTime() <= Date.now() ||
      expiresAt.getTime() - lastCollectedAt.getTime() >
        (env.V2_HARDWARE_INVENTORY_RETENTION_SECONDS + 1) * 1000
    ) {
      return null;
    }
    return value as StoredHardwareInventoryRecord;
  } catch {
    return null;
  }
}

function encryptInventory(plaintext: Buffer, aad: string): string {
  const key = hardwareInventoryEncryptionKey();
  const iv = crypto.randomBytes(12);
  const aadBuffer = Buffer.from(aad, "utf8");
  let ciphertext: Buffer | null = null;
  let tag: Buffer | null = null;
  let packed: Buffer | null = null;
  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(aadBuffer);
    ciphertext = Buffer.concat([
      cipher.update(plaintext),
      cipher.final()
    ]);
    tag = cipher.getAuthTag();
    packed = Buffer.concat([iv, tag, ciphertext]);
    return `${ENCRYPTION_PREFIX}${packed.toString("base64url")}`;
  } finally {
    key.fill(0);
    iv.fill(0);
    aadBuffer.fill(0);
    ciphertext?.fill(0);
    tag?.fill(0);
    packed?.fill(0);
  }
}

function decryptInventory(value: string, aad: string): Buffer {
  if (
    !value.startsWith(ENCRYPTION_PREFIX) ||
    value.length > MAX_ENCRYPTED_INVENTORY_BYTES
  ) {
    throw new Error("Hardware inventory ciphertext has an invalid format");
  }
  const encoded = value.slice(ENCRYPTION_PREFIX.length);
  const packed = Buffer.from(encoded, "base64url");
  if (
    packed.length < 29 ||
    packed.toString("base64url") !== encoded
  ) {
    packed.fill(0);
    throw new Error("Hardware inventory ciphertext has an invalid format");
  }
  const key = hardwareInventoryEncryptionKey();
  const aadBuffer = Buffer.from(aad, "utf8");
  let plaintext: Buffer | null = null;
  try {
    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      key,
      packed.subarray(0, 12)
    );
    decipher.setAAD(aadBuffer);
    decipher.setAuthTag(packed.subarray(12, 28));
    plaintext = Buffer.concat([
      decipher.update(packed.subarray(28)),
      decipher.final()
    ]);
    const result = plaintext;
    plaintext = null;
    return result;
  } finally {
    key.fill(0);
    aadBuffer.fill(0);
    plaintext?.fill(0);
    packed.fill(0);
  }
}

function inventoryAad(input: {
  applicationId: string;
  rageAuthUserId: string;
  deviceKeyId: string;
  inventoryDigest: string;
  consentVersion: string;
}): string {
  return [
    "rageauth-v2-hardware-inventory/v1",
    input.applicationId,
    input.rageAuthUserId,
    input.deviceKeyId,
    input.inventoryDigest,
    input.consentVersion
  ].join("\n");
}

function inventoryRedisKey(
  applicationId: string,
  rageAuthUserId: string
): string {
  return `${hardwareInventoryRedisKeyPrefix()}${hashSecret(
    `${applicationId}:${rageAuthUserId}`
  )}`;
}

function hardwareInventoryRedisKeyPrefix(): string {
  return "rageauth:loader-gateway:hardware-inventory:";
}

function assertStorageIdentity(input: {
  applicationId: string;
  rageAuthUserId: string;
  deviceKeyId: string;
}): void {
  assertApplicationAndUser(input.applicationId, input.rageAuthUserId);
  if (!/^[0-9a-f]{64}$/.test(input.deviceKeyId)) {
    throw new Error("Hardware inventory device identity is invalid");
  }
}

function assertApplicationAndUser(
  applicationId: string,
  rageAuthUserId: string
): void {
  if (
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
      applicationId
    ) ||
    !/^[0-9A-Za-z._:-]{1,128}$/.test(rageAuthUserId)
  ) {
    throw new Error("Hardware inventory owner identity is invalid");
  }
}

function parseStorageDate(value: unknown): Date | null {
  if (
    typeof value !== "string" ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
  ) {
    return null;
  }
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) || parsed.toISOString() !== value
    ? null
    : parsed;
}

function isAttestationAssurance(
  value: unknown
): value is DeviceAttestationAssurance {
  return (
    value === "disabled" ||
    value === "unverified" ||
    value === "tpm2" ||
    value === "vbs"
  );
}

function isOptionalPolicyId(value: unknown): boolean {
  return (
    value === undefined ||
    (
      typeof value === "string" &&
      /^[a-z0-9][a-z0-9._-]{2,63}$/.test(value)
    )
  );
}

function isOptionalVerdictId(value: unknown): boolean {
  return (
    value === undefined ||
    (
      typeof value === "string" &&
      /^[A-Za-z0-9_-]{16,128}$/.test(value)
    )
  );
}

function isOptionalPositiveInteger(value: unknown): boolean {
  return (
    value === undefined ||
    (
      Number.isSafeInteger(value) &&
      (value as number) >= 1 &&
      (value as number) <= 1_000_000
    )
  );
}

function isOptionalUnixTime(value: unknown): boolean {
  return (
    value === undefined ||
    (
      Number.isSafeInteger(value) &&
      (value as number) >= 0 &&
      (value as number) <= 9_999_999_999
    )
  );
}
