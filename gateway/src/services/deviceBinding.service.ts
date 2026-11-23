import crypto from "node:crypto";
import { env } from "../config/env.js";
import {
  decryptBuffer,
  encryptBuffer,
  hashSecret,
  openSealedJson,
  randomToken,
  sealJson,
  sha256Hex,
  timingSafeEqualHex
} from "../utils/crypto.js";
import { AppError } from "../utils/errors.js";
import type { DeviceFingerprintComponent } from "../utils/deviceFingerprint.js";
import {
  closeRedisClient,
  createHardenedRedisClient,
  type HardenedRedisClient,
  redisHealthCheck,
  runRedisCommand,
  scanRedisKeys
} from "../utils/redis.js";

export type DeviceKeyPublicIdentity = {
  algorithm: "ecdsa-p256-sha256";
  key_id: string;
  x: string;
  y: string;
  storage: "hardware" | "platform" | "software";
};

export type LoginChallengeRecord = {
  tokenHash: string;
  challengeId: string;
  applicationId: string;
  loaderVersion: string;
  clientNonce: string;
  clientPublicKey: string;
  preAuthServerPublicKey: string;
  preAuthKey: Buffer;
  deviceKey: DeviceKeyPublicIdentity;
  issuedAt: number;
  expiresAt: number;
};

type StoredLoginChallengeRecord = Omit<
  LoginChallengeRecord,
  "preAuthKey"
> & {
  preAuthKeyEncrypted: string;
};

type LegacyDeviceBindingRecord = {
  applicationId: string;
  rageAuthUserId: string;
  deviceKeyId: string;
  firstBoundAt: string;
  storageClaim: string;
};

type MachineAnchorKind =
  | "smbios_system_uuid"
  | "baseboard_serial"
  | "system_serial"
  | "processor_id"
  | "memory_serial"
  | "gpu_vendor_uuid"
  | "gpu_container_id";

type ContinuityEvidenceMode =
  | "strict_board_quorum"
  | "same_device_key_hardware_quorum"
  | "observed_unique_hardware_quorum";

type ObservedHardwareUniqueness = {
  complete: boolean;
  bindingPopulation: number;
  uniqueMatchedAnchorKinds: MachineAnchorKind[];
  gpuHardwareIdUnique: boolean;
};

type MachineAnchorSnapshot = Array<{
  kind: MachineAnchorKind;
  digests: string[];
}>;

type ContinuityDeviceBindingRecord = LegacyDeviceBindingRecord & {
  version: 2;
  licenseHash: string;
  coreHardwareId: string;
  gpuHardwareId: string;
  enrollmentAnchors: MachineAnchorSnapshot;
  lastObservedAnchors: MachineAnchorSnapshot;
  lastVerifiedAt: string;
};

type DeviceBindingRecord =
  | LegacyDeviceBindingRecord
  | ContinuityDeviceBindingRecord;

type DeviceContinuityIndexRecord = {
  version: 1;
  applicationId: string;
  rageAuthUserId: string;
  licenseHash: string;
  bindingHash: string;
};

export type MachineContinuityResolution =
  | { status: "none" | "current" }
  | {
      status: "matched";
      coreHardwareId: string;
      matchedAnchorKinds: MachineAnchorKind[];
      changedAnchorKinds: MachineAnchorKind[];
      evidenceMode: ContinuityEvidenceMode;
      uniqueMatchedAnchorKinds: MachineAnchorKind[];
      gpuHardwareIdUnique: boolean;
      observedBindingPopulation: number;
    }
  | {
      status: "device_key_recovery";
      rageAuthUserId: string;
      coreHardwareId: string;
      matchedAnchorKinds: MachineAnchorKind[];
      changedAnchorKinds: MachineAnchorKind[];
      evidenceMode: ContinuityEvidenceMode;
      uniqueMatchedAnchorKinds: MachineAnchorKind[];
      gpuHardwareIdUnique: boolean;
      observedBindingPopulation: number;
    }
  | {
      status: "rejected";
      reason:
        | "device_key_mismatch"
        | "gpu_hwid_mismatch"
        | "insufficient_machine_continuity";
      matchedAnchorKinds: MachineAnchorKind[];
      changedAnchorKinds: MachineAnchorKind[];
      uniqueMatchedAnchorKinds?: MachineAnchorKind[];
      gpuHardwareIdUnique?: boolean;
      observedBindingPopulation?: number;
    };

export type DeviceKeyRecoveryResult =
  | {
      status: "recovered";
      previousDeviceKeyId: string;
      coreHardwareId: string;
      matchedAnchorKinds: MachineAnchorKind[];
      changedAnchorKinds: MachineAnchorKind[];
      evidenceMode: ContinuityEvidenceMode;
      uniqueMatchedAnchorKinds: MachineAnchorKind[];
      gpuHardwareIdUnique: boolean;
      observedBindingPopulation: number;
    }
  | { status: "verified" }
  | { status: "cooldown" | "rejected" };

export type LegacyDeviceKeyUpgradeResult =
  | {
      status: "upgraded";
      previousDeviceKeyId: string;
      enrolledAnchorKinds: MachineAnchorKind[];
    }
  | { status: "verified" }
  | {
      status: "cooldown" | "insufficient_evidence" | "not_legacy";
    };

export type DeviceBindingView = {
  application_id: string;
  user_id: string;
  device_key_id: string;
  first_bound_at: string;
  storage_claim: string;
};

export type DeviceBindingResult =
  | "bound"
  | "verified"
  | "recovered"
  | "mismatch";
type AssertOperationLock = () => Promise<void>;

const OPERATION_LOCK_TTL_MS =
  process.env.NODE_ENV === "test" ? 750 : 15_000;
const OPERATION_LOCK_RENEW_MS =
  process.env.NODE_ENV === "test" ? 200 : 4_000;
const MACHINE_CONTINUITY_ANCHORS: readonly MachineAnchorKind[] = [
  "baseboard_serial",
  "processor_id",
  "smbios_system_uuid",
  "system_serial",
  "memory_serial",
  "gpu_vendor_uuid",
  "gpu_container_id"
];
const MACHINE_CONTINUITY_ANCHOR_SET =
  new Set<MachineAnchorKind>(MACHINE_CONTINUITY_ANCHORS);
const BOARD_CONTINUITY_ANCHORS = new Set<MachineAnchorKind>([
  "baseboard_serial",
  "smbios_system_uuid",
  "system_serial"
]);
const SAME_DEVICE_KEY_HARDWARE_QUORUM: readonly MachineAnchorKind[] = [
  "processor_id",
  "gpu_vendor_uuid",
  "gpu_container_id"
];
const OBSERVED_UNIQUENESS_MIN_BINDINGS = 20;
const OBSERVED_UNIQUENESS_MAX_BINDINGS = 10_000;
const OBSERVED_UNIQUENESS_MIN_COVERAGE_RATIO = 0.8;
const DEVICE_KEY_RECOVERY_COOLDOWN_SECONDS =
  process.env.NODE_ENV === "test" ? 30 : 7 * 24 * 60 * 60;

export class DeviceBindingService {
  private readonly challenges =
    new Map<string, StoredLoginChallengeRecord>();
  private readonly bindings = new Map<string, DeviceBindingRecord>();
  private readonly continuityIndexes =
    new Map<string, DeviceContinuityIndexRecord>();
  private readonly deviceKeyRecoveryCooldowns = new Map<string, number>();
  private readonly operationLocks = new Map<string, Promise<void>>();
  private readonly redis: HardenedRedisClient | null;

  constructor() {
    this.redis = env.REDIS_URL
      ? createHardenedRedisClient({
          url: env.REDIS_URL,
          label: "Device binding"
        })
      : null;
  }

  async connect(): Promise<void> {
    if (!this.redis) {
      return;
    }
    if (!this.redis.isOpen) {
      await this.redis.connect();
    }
  }

  async disconnect(): Promise<void> {
    await closeRedisClient(this.redis);
  }

  async healthCheck(): Promise<boolean> {
    return redisHealthCheck(this.redis);
  }

  validatePublicIdentity(identity: DeviceKeyPublicIdentity): boolean {
    try {
      if (
        !identity ||
        typeof identity !== "object" ||
        Array.isArray(identity) ||
        !hasExactRecordKeys(identity as unknown as Record<string, unknown>, [
          "algorithm",
          "key_id",
          "storage",
          "x",
          "y"
        ]) ||
        identity.algorithm !== "ecdsa-p256-sha256" ||
        (
          identity.storage !== "hardware" &&
          identity.storage !== "platform" &&
          identity.storage !== "software"
        ) ||
        !/^[0-9a-f]{64}$/.test(identity.key_id)
      ) {
        return false;
      }
      const x = decodeCanonicalBase64Url(identity.x, 32);
      const y = decodeCanonicalBase64Url(identity.y, 32);
      const expectedKeyId = sha256Hex(Buffer.concat([Buffer.from([0x04]), x, y]));
      if (!timingSafeEqualHex(expectedKeyId, identity.key_id)) {
        return false;
      }
      crypto.createPublicKey({
        key: {
          kty: "EC",
          crv: "P-256",
          x: identity.x,
          y: identity.y
        },
        format: "jwk"
      });
      return true;
    } catch {
      return false;
    }
  }

  verifyChallengeProof(input: {
    challenge: string;
    identity: DeviceKeyPublicIdentity;
    signature: string;
  }): boolean {
    try {
      if (!this.validatePublicIdentity(input.identity)) {
        return false;
      }
      const signature = decodeCanonicalBase64Url(input.signature, 64);
      const publicKey = crypto.createPublicKey({
        key: {
          kty: "EC",
          crv: "P-256",
          x: input.identity.x,
          y: input.identity.y
        },
        format: "jwk"
      });
      return crypto.verify(
        "sha256",
        Buffer.from(`rageauth-v2-device-proof/v1\n${input.challenge}`, "utf8"),
        {
          key: publicKey,
          dsaEncoding: "ieee-p1363"
        },
        signature
      );
    } catch {
      return false;
    }
  }

  async storeChallenge(
    challenge: string,
    input: Omit<LoginChallengeRecord, "tokenHash">
  ): Promise<void> {
    const tokenHash = hashSecret(`v2-login-challenge:${challenge}`);
    const {
      preAuthKey,
      ...nonSecretInput
    } = input;
    if (!Buffer.isBuffer(preAuthKey) || preAuthKey.length !== 32) {
      throw new Error("Pre-authentication key must be exactly 32 bytes");
    }
    const record: StoredLoginChallengeRecord = {
      tokenHash,
      ...nonSecretInput,
      preAuthKeyEncrypted: encryptBuffer(
        preAuthKey,
        preAuthKeyAad(tokenHash, input.challengeId)
      )
    };
    const ttlSeconds = Math.max(1, input.expiresAt - Math.floor(Date.now() / 1000));

    if (this.redis) {
      const stored = await runRedisCommand(
        this.redis,
        "store login challenge",
        () => this.redis!.set(
          challengeRedisKey(tokenHash),
          sealJson("v2-login-challenge", record),
          {
            EX: ttlSeconds,
            NX: true
          }
        )
      );
      if (stored !== "OK") {
        throw new Error("Unable to reserve a unique login challenge");
      }
      return;
    }

    this.cleanupExpiredChallenges();
    if (this.challenges.has(tokenHash)) {
      throw new Error("Unable to reserve a unique login challenge");
    }
    this.challenges.set(tokenHash, record);
  }

  async consumeChallenge(challenge: string): Promise<LoginChallengeRecord | null> {
    if (
      challenge.length < 100 ||
      challenge.length > 16 * 1024 ||
      !challenge.startsWith("rageauth-v2.")
    ) {
      return null;
    }
    const tokenHash = hashSecret(`v2-login-challenge:${challenge}`);
    let serialized: string | null;
    if (this.redis) {
      serialized = await runRedisCommand(
        this.redis,
        "consume login challenge",
        () => this.redis!.getDel(challengeRedisKey(tokenHash))
      );
    } else {
      this.cleanupExpiredChallenges();
      const record = this.challenges.get(tokenHash) ?? null;
      this.challenges.delete(tokenHash);
      serialized = record
        ? sealJson("v2-login-challenge", record)
        : null;
    }
    if (!serialized) {
      return null;
    }

    try {
      const record = openSealedJson<StoredLoginChallengeRecord>(
        "v2-login-challenge",
        serialized
      );
      if (
        !record ||
        typeof record !== "object" ||
        Array.isArray(record) ||
        !hasExactRecordKeys(
          record as unknown as Record<string, unknown>,
          [
            "applicationId",
            "challengeId",
            "clientNonce",
            "clientPublicKey",
            "deviceKey",
            "expiresAt",
            "issuedAt",
            "loaderVersion",
            "preAuthKeyEncrypted",
            "preAuthServerPublicKey",
            "tokenHash"
          ]
        ) ||
        typeof record.tokenHash !== "string" ||
        !/^[0-9a-f]{64}$/.test(record.tokenHash) ||
        record.tokenHash !== tokenHash ||
        record.applicationId !== env.V2_APPLICATION_ID ||
        !Number.isSafeInteger(record.issuedAt) ||
        !Number.isSafeInteger(record.expiresAt) ||
        record.issuedAt <= 0 ||
        record.expiresAt <= Math.floor(Date.now() / 1000) ||
        record.issuedAt > Math.floor(Date.now() / 1000) + 30 ||
        record.issuedAt >= record.expiresAt ||
        record.expiresAt - record.issuedAt >
          env.V2_LOGIN_CHALLENGE_TTL_SECONDS + 5 ||
        !isCanonicalBase64Url(record.challengeId, 24) ||
        !/^[A-Za-z0-9._-]{1,32}$/.test(record.loaderVersion) ||
        !isCanonicalBase64Url32(record.clientNonce) ||
        !isCanonicalBase64Url32(record.clientPublicKey) ||
        !isCanonicalBase64Url32(record.preAuthServerPublicKey) ||
        typeof record.preAuthKeyEncrypted !== "string" ||
        !/^v2\.[A-Za-z0-9_-]+$/.test(record.preAuthKeyEncrypted) ||
        !this.validatePublicIdentity(record.deviceKey)
      ) {
        return null;
      }
      const preAuthKey = decryptBuffer(
        record.preAuthKeyEncrypted,
        preAuthKeyAad(tokenHash, record.challengeId)
      );
      if (preAuthKey.length !== 32) {
        preAuthKey.fill(0);
        return null;
      }
      const {
        preAuthKeyEncrypted: _preAuthKeyEncrypted,
        ...publicRecord
      } = record;
      return {
        ...publicRecord,
        preAuthKey
      };
    } catch {
      return null;
    }
  }

  async bindOrVerify(input: {
    applicationId: string;
    rageAuthUserId: string;
    identity: DeviceKeyPublicIdentity;
  }): Promise<DeviceBindingResult> {
    const bindingHash = hashSecret(
      `v2-device-binding:${input.applicationId}:${input.rageAuthUserId}`
    );
    const key = bindingRedisKey(bindingHash);
    const record: DeviceBindingRecord = {
      applicationId: input.applicationId,
      rageAuthUserId: input.rageAuthUserId,
      deviceKeyId: input.identity.key_id,
      firstBoundAt: new Date().toISOString(),
      storageClaim: input.identity.storage
    };

    if (!this.redis) {
      const existing = this.bindings.get(key);
      if (!existing) {
        this.bindings.set(key, record);
        return "bound";
      }
      return timingSafeEqualHex(
        existing.deviceKeyId,
        input.identity.key_id
      )
        ? "verified"
        : "mismatch";
    }

    const serializedRecord = sealJson("v2-device-binding", record);
    const stored = await runRedisCommand(
      this.redis,
      "create device binding",
      () => this.redis!.set(key, serializedRecord, { NX: true })
    );
    if (stored === "OK") {
      return "bound";
    }
    const existing = await runRedisCommand(
      this.redis,
      "read device binding",
      () => this.redis!.get(key)
    );
    if (!existing) {
      const retry = await runRedisCommand(
        this.redis,
        "retry device binding",
        () => this.redis!.set(key, serializedRecord, { NX: true })
      );
      return retry === "OK" ? "bound" : "mismatch";
    }
    const parsed = parseBindingRecord(
      existing,
      input.applicationId,
      input.rageAuthUserId
    );
    return parsed &&
      timingSafeEqualHex(parsed.deviceKeyId, input.identity.key_id)
      ? "verified"
      : "mismatch";
  }

  async verifyExistingBinding(input: {
    applicationId: string;
    rageAuthUserId: string;
    deviceKeyId: string;
  }): Promise<boolean> {
    if (!/^[0-9a-f]{64}$/.test(input.deviceKeyId)) {
      return false;
    }
    const bindingHash = hashSecret(
      `v2-device-binding:${input.applicationId}:${input.rageAuthUserId}`
    );
    const key = bindingRedisKey(bindingHash);
    if (!this.redis) {
      const existing = this.bindings.get(key);
      return Boolean(
        existing &&
        existing.applicationId === input.applicationId &&
        existing.rageAuthUserId === input.rageAuthUserId &&
        timingSafeEqualHex(existing.deviceKeyId, input.deviceKeyId)
      );
    }
    const serialized = await runRedisCommand(
      this.redis,
      "read existing device binding",
      () => this.redis!.get(key)
    );
    if (!serialized) {
      return false;
    }
    const parsed = parseBindingRecord(
      serialized,
      input.applicationId,
      input.rageAuthUserId
    );
    return Boolean(
      parsed &&
      timingSafeEqualHex(parsed.deviceKeyId, input.deviceKeyId)
    );
  }

  async resolveCoreHardwareIdentity(input: {
    applicationId: string;
    licenseCode: string;
    deviceKeyId: string;
    candidateCoreHardwareId: string;
    gpuHardwareId: string;
    components: DeviceFingerprintComponent[];
  }): Promise<MachineContinuityResolution> {
    if (
      !/^[0-9a-f]{64}$/.test(input.deviceKeyId) ||
      !/^hw2_[0-9a-f]{64}$/.test(input.candidateCoreHardwareId) ||
      !/^gpu2_[0-9a-f]{64}$/.test(input.gpuHardwareId)
    ) {
      return { status: "none" };
    }
    const licenseHash = continuityLicenseHash(
      input.applicationId,
      input.licenseCode
    );
    const indexKey = continuityIndexRedisKey(licenseHash);
    let index: DeviceContinuityIndexRecord | null;
    if (this.redis) {
      const serialized = await runRedisCommand(
        this.redis,
        "read device continuity index",
        () => this.redis!.get(indexKey)
      );
      index = serialized
        ? parseContinuityIndex(serialized, input.applicationId, licenseHash)
        : null;
    } else {
      index = this.continuityIndexes.get(indexKey) ?? null;
    }
    if (!index) {
      return { status: "none" };
    }

    const bindingKey = bindingRedisKey(index.bindingHash);
    let record: DeviceBindingRecord | null;
    if (this.redis) {
      const serialized = await runRedisCommand(
        this.redis,
        "read device continuity binding",
        () => this.redis!.get(bindingKey)
      );
      record = serialized
        ? parseBindingRecord(
            serialized,
            input.applicationId,
            index.rageAuthUserId
          )
        : null;
    } else {
      record = this.bindings.get(bindingKey) ?? null;
    }
    if (
      !record ||
      !isContinuityBindingRecord(record) ||
      record.licenseHash !== licenseHash ||
      record.rageAuthUserId !== index.rageAuthUserId
    ) {
      return { status: "none" };
    }
    const comparison = compareMachineAnchors(
      record.enrollmentAnchors,
      machineAnchorSnapshot(input.components)
    );
    const deviceKeyMatches = timingSafeEqualHex(
      record.deviceKeyId,
      input.deviceKeyId
    );
    const coreHardwareIdMatches = secureTextEqual(
      record.coreHardwareId,
      input.candidateCoreHardwareId
    );
    const gpuHardwareIdMatches = secureTextEqual(
      record.gpuHardwareId,
      input.gpuHardwareId
    );
    const sameDeviceKeyHardwareQuorumAccepted =
      deviceKeyMatches &&
      gpuHardwareIdMatches &&
      protectedDeviceKeyHardwareQuorumAccepted(comparison);
    let observedUniqueness: ObservedHardwareUniqueness = {
      complete: false,
      bindingPopulation: 0,
      uniqueMatchedAnchorKinds: [],
      gpuHardwareIdUnique: false
    };
    if (
      gpuHardwareIdMatches &&
      (
        (!deviceKeyMatches &&
          coreHardwareIdMatches &&
          !comparison.deviceKeyRecoveryAccepted) ||
        (deviceKeyMatches &&
          !coreHardwareIdMatches &&
          !comparison.accepted &&
          !sameDeviceKeyHardwareQuorumAccepted)
      )
    ) {
      observedUniqueness = await this.assessObservedHardwareUniqueness({
        applicationId: input.applicationId,
        bindingHash: index.bindingHash,
        record,
        matchedAnchorKinds: comparison.matchedAnchorKinds
      });
    }
    const observedUniqueQuorumAccepted =
      observedUniqueHardwareQuorumAccepted(
        comparison,
        observedUniqueness
      );

    if (!deviceKeyMatches) {
      const evidenceMode = comparison.deviceKeyRecoveryAccepted
        ? "strict_board_quorum"
        : "observed_unique_hardware_quorum";
      if (
        coreHardwareIdMatches &&
        gpuHardwareIdMatches &&
        (
          comparison.deviceKeyRecoveryAccepted ||
          observedUniqueQuorumAccepted
        )
      ) {
        return {
          status: "device_key_recovery",
          rageAuthUserId: record.rageAuthUserId,
          coreHardwareId: record.coreHardwareId,
          matchedAnchorKinds: comparison.matchedAnchorKinds,
          changedAnchorKinds: comparison.changedAnchorKinds,
          evidenceMode,
          uniqueMatchedAnchorKinds:
            observedUniqueness.uniqueMatchedAnchorKinds,
          gpuHardwareIdUnique:
            observedUniqueness.gpuHardwareIdUnique,
          observedBindingPopulation:
            observedUniqueness.bindingPopulation
        };
      }
      return {
        status: "rejected",
        reason: "device_key_mismatch",
        matchedAnchorKinds: comparison.matchedAnchorKinds,
        changedAnchorKinds: comparison.changedAnchorKinds,
        uniqueMatchedAnchorKinds:
          observedUniqueness.uniqueMatchedAnchorKinds,
        gpuHardwareIdUnique:
          observedUniqueness.gpuHardwareIdUnique,
        observedBindingPopulation:
          observedUniqueness.bindingPopulation
      };
    }
    if (coreHardwareIdMatches) {
      return { status: "current" };
    }
    if (!gpuHardwareIdMatches) {
      return {
        status: "rejected",
        reason: "gpu_hwid_mismatch",
        matchedAnchorKinds: comparison.matchedAnchorKinds,
        changedAnchorKinds: comparison.changedAnchorKinds
      };
    }
    if (
      !comparison.accepted &&
      !sameDeviceKeyHardwareQuorumAccepted &&
      !observedUniqueQuorumAccepted
    ) {
      return {
        status: "rejected",
        reason: "insufficient_machine_continuity",
        matchedAnchorKinds: comparison.matchedAnchorKinds,
        changedAnchorKinds: comparison.changedAnchorKinds,
        uniqueMatchedAnchorKinds:
          observedUniqueness.uniqueMatchedAnchorKinds,
        gpuHardwareIdUnique:
          observedUniqueness.gpuHardwareIdUnique,
        observedBindingPopulation:
          observedUniqueness.bindingPopulation
      };
    }
    return {
      status: "matched",
      coreHardwareId: record.coreHardwareId,
      matchedAnchorKinds: comparison.matchedAnchorKinds,
      changedAnchorKinds: comparison.changedAnchorKinds,
      evidenceMode: comparison.accepted
        ? "strict_board_quorum"
        : sameDeviceKeyHardwareQuorumAccepted
          ? "same_device_key_hardware_quorum"
        : "observed_unique_hardware_quorum",
      uniqueMatchedAnchorKinds:
        observedUniqueness.uniqueMatchedAnchorKinds,
      gpuHardwareIdUnique:
        observedUniqueness.gpuHardwareIdUnique,
      observedBindingPopulation:
        observedUniqueness.bindingPopulation
    };
  }

  private async assessObservedHardwareUniqueness(input: {
    applicationId: string;
    bindingHash: string;
    record: ContinuityDeviceBindingRecord;
    matchedAnchorKinds: MachineAnchorKind[];
  }): Promise<ObservedHardwareUniqueness> {
    const unavailable = (): ObservedHardwareUniqueness => ({
      complete: false,
      bindingPopulation: 0,
      uniqueMatchedAnchorKinds: [],
      gpuHardwareIdUnique: false
    });
    const entries: Array<{
      bindingHash: string;
      record: ContinuityDeviceBindingRecord;
    }> = [];
    try {
      if (this.redis) {
        const keys = await scanRedisKeys(this.redis, {
          label: "scan device bindings for observed uniqueness",
          pattern: `${deviceBindingRedisKeyPrefix()}*`,
          maxKeys: OBSERVED_UNIQUENESS_MAX_BINDINGS
        });
        if (keys.length >= OBSERVED_UNIQUENESS_MAX_BINDINGS) {
          return unavailable();
        }
        for (const key of keys) {
          const bindingHash = bindingHashFromRedisKey(key);
          if (!bindingHash) {
            return unavailable();
          }
          const serialized = await runRedisCommand(
            this.redis,
            "read device binding for observed uniqueness",
            () => this.redis!.get(key)
          );
          if (!serialized) {
            continue;
          }
          const candidate = parseAnyBindingRecord(serialized);
          if (!candidate) {
            return unavailable();
          }
          if (
            candidate.applicationId === input.applicationId &&
            isContinuityBindingRecord(candidate)
          ) {
            entries.push({ bindingHash, record: candidate });
          }
        }
      } else {
        for (const [key, candidate] of this.bindings.entries()) {
          const bindingHash = bindingHashFromRedisKey(key);
          if (!bindingHash) {
            return unavailable();
          }
          if (
            candidate.applicationId === input.applicationId &&
            isContinuityBindingRecord(candidate)
          ) {
            entries.push({ bindingHash, record: candidate });
          }
        }
      }
    } catch {
      return unavailable();
    }

    if (
      !entries.some(({ bindingHash, record }) =>
        bindingHash === input.bindingHash && record === input.record
      ) &&
      !entries.some(({ bindingHash }) => bindingHash === input.bindingHash)
    ) {
      return unavailable();
    }

    const anchorOwners = new Map<string, Set<string>>();
    const anchorCoverage = new Map<MachineAnchorKind, Set<string>>();
    const gpuOwners = new Map<string, Set<string>>();
    for (const entry of entries) {
      for (const anchor of entry.record.enrollmentAnchors) {
        addObservedOwner(
          anchorCoverage,
          anchor.kind,
          entry.bindingHash
        );
        for (const digest of anchor.digests) {
          addObservedOwner(
            anchorOwners,
            observedAnchorOwnerKey(anchor.kind, digest),
            entry.bindingHash
          );
        }
      }
      addObservedOwner(
        gpuOwners,
        entry.record.gpuHardwareId,
        entry.bindingHash
      );
    }

    const matched = new Set(input.matchedAnchorKinds);
    const minimumCoverage = Math.ceil(
      entries.length * OBSERVED_UNIQUENESS_MIN_COVERAGE_RATIO
    );
    const uniqueMatchedAnchorKinds = input.record.enrollmentAnchors
      .filter((anchor) =>
        matched.has(anchor.kind) &&
        (anchorCoverage.get(anchor.kind)?.size ?? 0) >= minimumCoverage &&
        anchor.digests.every((digest) =>
          isSoleObservedOwner(
            anchorOwners.get(observedAnchorOwnerKey(anchor.kind, digest)),
            input.bindingHash
          )
        )
      )
      .map((anchor) => anchor.kind)
      .sort();
    return {
      complete: true,
      bindingPopulation: entries.length,
      uniqueMatchedAnchorKinds,
      gpuHardwareIdUnique: isSoleObservedOwner(
        gpuOwners.get(input.record.gpuHardwareId),
        input.bindingHash
      )
    };
  }

  async recoverDeviceKeyForContinuity(input: {
    applicationId: string;
    rageAuthUserId: string;
    licenseCode: string;
    identity: DeviceKeyPublicIdentity;
    candidateCoreHardwareId: string;
    gpuHardwareId: string;
    components: DeviceFingerprintComponent[];
  }): Promise<DeviceKeyRecoveryResult> {
    const bindingHash = hashSecret(
      `v2-device-binding:${input.applicationId}:${input.rageAuthUserId}`
    );
    const bindingKey = bindingRedisKey(bindingHash);
    const licenseHash = continuityLicenseHash(
      input.applicationId,
      input.licenseCode
    );
    let existing: DeviceBindingRecord | null;
    if (this.redis) {
      const serialized = await runRedisCommand(
        this.redis,
        "read device binding for automatic recovery",
        () => this.redis!.get(bindingKey)
      );
      existing = serialized
        ? parseBindingRecord(
            serialized,
            input.applicationId,
            input.rageAuthUserId
          )
        : null;
    } else {
      existing = this.bindings.get(bindingKey) ?? null;
    }
    if (
      !existing ||
      !isContinuityBindingRecord(existing) ||
      existing.licenseHash !== licenseHash
    ) {
      return { status: "rejected" };
    }
    if (timingSafeEqualHex(existing.deviceKeyId, input.identity.key_id)) {
      return { status: "verified" };
    }

    const resolution = await this.resolveCoreHardwareIdentity({
      applicationId: input.applicationId,
      licenseCode: input.licenseCode,
      deviceKeyId: input.identity.key_id,
      candidateCoreHardwareId: input.candidateCoreHardwareId,
      gpuHardwareId: input.gpuHardwareId,
      components: input.components
    });
    if (
      resolution.status !== "device_key_recovery" ||
      resolution.rageAuthUserId !== input.rageAuthUserId
    ) {
      return { status: "rejected" };
    }

    const cooldownKey = deviceKeyRecoveryRedisKey(licenseHash);
    if (this.redis) {
      const claimed = await runRedisCommand(
        this.redis,
        "claim automatic device-key recovery cooldown",
        () => this.redis!.set(cooldownKey, "1", {
          EX: DEVICE_KEY_RECOVERY_COOLDOWN_SECONDS,
          NX: true
        })
      );
      if (claimed !== "OK") {
        return { status: "cooldown" };
      }
    } else {
      const now = Math.floor(Date.now() / 1000);
      const cooldownExpiresAt =
        this.deviceKeyRecoveryCooldowns.get(cooldownKey) ?? 0;
      if (cooldownExpiresAt > now) {
        return { status: "cooldown" };
      }
      this.deviceKeyRecoveryCooldowns.set(
        cooldownKey,
        now + DEVICE_KEY_RECOVERY_COOLDOWN_SECONDS
      );
    }

    const recovered: ContinuityDeviceBindingRecord = {
      ...existing,
      deviceKeyId: input.identity.key_id,
      storageClaim: input.identity.storage,
      lastObservedAnchors: machineAnchorSnapshot(input.components),
      lastVerifiedAt: new Date().toISOString()
    };
    try {
      if (this.redis) {
        await runRedisCommand(
          this.redis,
          "store automatically recovered device binding",
          () => this.redis!.set(
            bindingKey,
            sealJson("v2-device-binding", recovered)
          )
        );
      } else {
        this.bindings.set(bindingKey, recovered);
      }
    } catch (error) {
      if (this.redis) {
        await runRedisCommand(
          this.redis,
          "release failed automatic device-key recovery cooldown",
          () => this.redis!.del(cooldownKey)
        ).catch(() => undefined);
      } else {
        this.deviceKeyRecoveryCooldowns.delete(cooldownKey);
      }
      throw error;
    }
    return {
      status: "recovered",
      previousDeviceKeyId: existing.deviceKeyId,
      coreHardwareId: resolution.coreHardwareId,
      matchedAnchorKinds: resolution.matchedAnchorKinds,
      changedAnchorKinds: resolution.changedAnchorKinds,
      evidenceMode: resolution.evidenceMode,
      uniqueMatchedAnchorKinds: resolution.uniqueMatchedAnchorKinds,
      gpuHardwareIdUnique: resolution.gpuHardwareIdUnique,
      observedBindingPopulation: resolution.observedBindingPopulation
    };
  }

  async upgradeLegacyDeviceKeyAfterCoreAuthentication(input: {
    applicationId: string;
    rageAuthUserId: string;
    licenseCode: string;
    identity: DeviceKeyPublicIdentity;
    coreHardwareId: string;
    gpuHardwareId: string;
    components: DeviceFingerprintComponent[];
  }): Promise<LegacyDeviceKeyUpgradeResult> {
    if (
      !this.validatePublicIdentity(input.identity) ||
      !/^hw2_[0-9a-f]{64}$/.test(input.coreHardwareId) ||
      !/^gpu2_[0-9a-f]{64}$/.test(input.gpuHardwareId)
    ) {
      return { status: "insufficient_evidence" };
    }

    const anchors = machineAnchorSnapshot(input.components);
    if (!legacyDeviceKeyUpgradeBaselineAccepted(anchors)) {
      return { status: "insufficient_evidence" };
    }

    const bindingHash = hashSecret(
      `v2-device-binding:${input.applicationId}:${input.rageAuthUserId}`
    );
    const bindingKey = bindingRedisKey(bindingHash);
    let existing: DeviceBindingRecord | null;
    if (this.redis) {
      const serialized = await runRedisCommand(
        this.redis,
        "read legacy device binding for authenticated upgrade",
        () => this.redis!.get(bindingKey)
      );
      existing = serialized
        ? parseBindingRecord(
            serialized,
            input.applicationId,
            input.rageAuthUserId
          )
        : null;
    } else {
      existing = this.bindings.get(bindingKey) ?? null;
    }
    if (!existing || isContinuityBindingRecord(existing)) {
      return { status: "not_legacy" };
    }
    if (timingSafeEqualHex(existing.deviceKeyId, input.identity.key_id)) {
      return { status: "verified" };
    }

    const licenseHash = continuityLicenseHash(
      input.applicationId,
      input.licenseCode
    );
    const cooldownKey = deviceKeyRecoveryRedisKey(licenseHash);
    if (this.redis) {
      const claimed = await runRedisCommand(
        this.redis,
        "claim legacy device-key upgrade cooldown",
        () => this.redis!.set(cooldownKey, "1", {
          EX: DEVICE_KEY_RECOVERY_COOLDOWN_SECONDS,
          NX: true
        })
      );
      if (claimed !== "OK") {
        return { status: "cooldown" };
      }
    } else {
      const now = Math.floor(Date.now() / 1000);
      const cooldownExpiresAt =
        this.deviceKeyRecoveryCooldowns.get(cooldownKey) ?? 0;
      if (cooldownExpiresAt > now) {
        return { status: "cooldown" };
      }
      this.deviceKeyRecoveryCooldowns.set(
        cooldownKey,
        now + DEVICE_KEY_RECOVERY_COOLDOWN_SECONDS
      );
    }

    const upgraded: ContinuityDeviceBindingRecord = {
      version: 2,
      applicationId: input.applicationId,
      rageAuthUserId: input.rageAuthUserId,
      deviceKeyId: input.identity.key_id,
      firstBoundAt: existing.firstBoundAt,
      storageClaim: input.identity.storage,
      licenseHash,
      coreHardwareId: input.coreHardwareId,
      gpuHardwareId: input.gpuHardwareId,
      enrollmentAnchors: anchors,
      lastObservedAnchors: anchors,
      lastVerifiedAt: new Date().toISOString()
    };
    const index: DeviceContinuityIndexRecord = {
      version: 1,
      applicationId: input.applicationId,
      rageAuthUserId: input.rageAuthUserId,
      licenseHash,
      bindingHash
    };
    try {
      if (this.redis) {
        await runRedisCommand(
          this.redis,
          "upgrade authenticated legacy device binding",
          () => this.redis!.multi()
            .set(bindingKey, sealJson("v2-device-binding", upgraded))
            .set(
              continuityIndexRedisKey(licenseHash),
              sealJson("v2-device-continuity-index", index)
            )
            .exec()
        );
      } else {
        this.bindings.set(bindingKey, upgraded);
        this.continuityIndexes.set(
          continuityIndexRedisKey(licenseHash),
          index
        );
      }
    } catch (error) {
      if (this.redis) {
        await runRedisCommand(
          this.redis,
          "release failed legacy device-key upgrade cooldown",
          () => this.redis!.del(cooldownKey)
        ).catch(() => undefined);
      } else {
        this.deviceKeyRecoveryCooldowns.delete(cooldownKey);
      }
      throw error;
    }

    return {
      status: "upgraded",
      previousDeviceKeyId: existing.deviceKeyId,
      enrolledAnchorKinds: anchors.map((anchor) => anchor.kind)
    };
  }

  async rememberMachineIdentity(input: {
    applicationId: string;
    rageAuthUserId: string;
    licenseCode: string;
    deviceKeyId: string;
    coreHardwareId: string;
    gpuHardwareId: string;
    components: DeviceFingerprintComponent[];
    augmentEnrollmentAnchors?: boolean;
  }): Promise<void> {
    if (
      !/^[0-9a-f]{64}$/.test(input.deviceKeyId) ||
      !/^hw2_[0-9a-f]{64}$/.test(input.coreHardwareId) ||
      !/^gpu2_[0-9a-f]{64}$/.test(input.gpuHardwareId)
    ) {
      throw new Error("Machine continuity identity is invalid");
    }
    const bindingHash = hashSecret(
      `v2-device-binding:${input.applicationId}:${input.rageAuthUserId}`
    );
    const bindingKey = bindingRedisKey(bindingHash);
    let existing: DeviceBindingRecord | null;
    if (this.redis) {
      const serialized = await runRedisCommand(
        this.redis,
        "read device binding for continuity",
        () => this.redis!.get(bindingKey)
      );
      existing = serialized
        ? parseBindingRecord(
            serialized,
            input.applicationId,
            input.rageAuthUserId
          )
        : null;
    } else {
      existing = this.bindings.get(bindingKey) ?? null;
    }
    if (
      !existing ||
      !timingSafeEqualHex(existing.deviceKeyId, input.deviceKeyId)
    ) {
      throw new Error("Device binding changed before continuity was recorded");
    }

    const licenseHash = continuityLicenseHash(
      input.applicationId,
      input.licenseCode
    );
    const anchors = machineAnchorSnapshot(input.components);
    const enrollmentAnchors =
      isContinuityBindingRecord(existing) &&
      existing.licenseHash === licenseHash
        ? input.augmentEnrollmentAnchors === true
          ? augmentMissingEnrollmentAnchors(
              existing.enrollmentAnchors,
              anchors
            )
          : existing.enrollmentAnchors
        : anchors;
    const now = new Date().toISOString();
    const record: ContinuityDeviceBindingRecord = {
      version: 2,
      applicationId: input.applicationId,
      rageAuthUserId: input.rageAuthUserId,
      deviceKeyId: input.deviceKeyId,
      firstBoundAt: existing.firstBoundAt,
      storageClaim: existing.storageClaim,
      licenseHash,
      coreHardwareId: input.coreHardwareId,
      gpuHardwareId: input.gpuHardwareId,
      enrollmentAnchors,
      lastObservedAnchors: anchors,
      lastVerifiedAt: now
    };
    const index: DeviceContinuityIndexRecord = {
      version: 1,
      applicationId: input.applicationId,
      rageAuthUserId: input.rageAuthUserId,
      licenseHash,
      bindingHash
    };
    const previousIndexKey = isContinuityBindingRecord(existing)
      ? continuityIndexRedisKey(existing.licenseHash)
      : null;
    const indexKey = continuityIndexRedisKey(licenseHash);

    if (this.redis) {
      await runRedisCommand(
        this.redis,
        "store device continuity binding",
        () => this.redis!.set(
          bindingKey,
          sealJson("v2-device-binding", record)
        )
      );
      await runRedisCommand(
        this.redis,
        "store device continuity index",
        () => this.redis!.set(
          indexKey,
          sealJson("v2-device-continuity-index", index)
        )
      );
      if (previousIndexKey && previousIndexKey !== indexKey) {
        await runRedisCommand(
          this.redis,
          "remove superseded device continuity index",
          () => this.redis!.del(previousIndexKey)
        );
      }
      return;
    }

    this.bindings.set(bindingKey, record);
    this.continuityIndexes.set(indexKey, index);
    if (previousIndexKey && previousIndexKey !== indexKey) {
      this.continuityIndexes.delete(previousIndexKey);
    }
  }

  async listBindings(input: {
    applicationId: string;
    limit?: number;
  }): Promise<DeviceBindingView[]> {
    const limit = Math.min(Math.max(input.limit ?? 100, 1), 500);
    const records: DeviceBindingRecord[] = [];
    if (this.redis) {
      const keys = await scanRedisKeys(this.redis, {
        label: "scan v2 device bindings for admin",
        pattern: `${deviceBindingRedisKeyPrefix()}*`,
        maxKeys: 10_000
      });
      for (const key of keys) {
        const serialized = await runRedisCommand(
          this.redis,
          "read v2 device binding for admin",
          () => this.redis!.get(key)
        );
        const record = serialized ? parseAnyBindingRecord(serialized) : null;
        if (record) {
          records.push(record);
        }
      }
    } else {
      for (const value of this.bindings.values()) {
        records.push(value);
      }
    }
    return records
      .filter((record) => record.applicationId === input.applicationId)
      .sort((left, right) => right.firstBoundAt.localeCompare(left.firstBoundAt))
      .slice(0, limit)
      .map(bindingView);
  }

  async resetBinding(
    applicationId: string,
    rageAuthUserId: string
  ): Promise<boolean> {
    const bindingHash = hashSecret(
      `v2-device-binding:${applicationId}:${rageAuthUserId}`
    );
    const key = bindingRedisKey(bindingHash);
    if (this.redis) {
      const serialized = await runRedisCommand(
        this.redis,
        "read device binding for reset",
        () => this.redis!.get(key)
      );
      const record = serialized
        ? parseBindingRecord(serialized, applicationId, rageAuthUserId)
        : null;
      const removed = await runRedisCommand(
        this.redis,
        "reset device binding",
        () => this.redis!.del(key)
      );
      if (record && isContinuityBindingRecord(record)) {
        await runRedisCommand(
          this.redis,
          "reset device continuity index",
          () => this.redis!.del(continuityIndexRedisKey(record.licenseHash))
        );
        await runRedisCommand(
          this.redis,
          "reset automatic device-key recovery cooldown",
          () => this.redis!.del(deviceKeyRecoveryRedisKey(record.licenseHash))
        );
      }
      return removed > 0;
    }
    const record = this.bindings.get(key);
    const removed = this.bindings.delete(key);
    if (record && isContinuityBindingRecord(record)) {
      this.continuityIndexes.delete(
        continuityIndexRedisKey(record.licenseHash)
      );
      this.deviceKeyRecoveryCooldowns.delete(
        deviceKeyRecoveryRedisKey(record.licenseHash)
      );
    }
    return removed;
  }

  async withUserLock<T>(
    applicationId: string,
    rageAuthUserId: string,
    operation: (assertLock: AssertOperationLock) => Promise<T>
  ): Promise<T> {
    const lockHash = hashSecret(
      `v2-device-operation:${applicationId}:${rageAuthUserId}`
    );
    const key = operationLockRedisKey(lockHash);
    if (!this.redis) {
      return this.withMemoryLock(
        key,
        () => operation(async () => undefined)
      );
    }

    const owner = randomToken(24);
    const deadline = Date.now() + 5_000;
    let acquired = false;
    while (Date.now() < deadline) {
      const result = await runRedisCommand(
        this.redis,
        "acquire device operation lock",
        () => this.redis!.set(key, owner, {
          PX: OPERATION_LOCK_TTL_MS,
          NX: true
        })
      );
      if (result === "OK") {
        acquired = true;
        break;
      }
      await delay(15 + crypto.randomInt(36));
    }
    if (!acquired) {
      throw new AppError(
        409,
        "The device binding is busy. Retry the request.",
        "device_operation_busy"
      );
    }

    let leaseLost = false;
    let finished = false;
    let renewal = Promise.resolve();
    const renewLease = async (): Promise<void> => {
      if (finished || leaseLost) {
        return;
      }
      try {
        const renewed = await runRedisCommand(
          this.redis!,
          "renew device operation lock",
          () => this.redis!.eval(
            `
            if redis.call("GET", KEYS[1]) == ARGV[1] then
              return redis.call("PEXPIRE", KEYS[1], ARGV[2])
            end
            return 0
          `,
            {
              keys: [key],
              arguments: [owner, OPERATION_LOCK_TTL_MS.toString()]
            }
          )
        );
        if (Number(renewed) !== 1) {
          leaseLost = true;
        }
      } catch {
        leaseLost = true;
      }
    };
    const renewalTimer = setInterval(() => {
      renewal = renewal.then(renewLease);
    }, OPERATION_LOCK_RENEW_MS);
    renewalTimer.unref();

    const assertLock = async (): Promise<void> => {
      await renewal;
      if (leaseLost) {
        throw operationLockLostError();
      }
      const owned = await runRedisCommand(
        this.redis!,
        "verify device operation lock",
        () => this.redis!.eval(
          `
          if redis.call("GET", KEYS[1]) == ARGV[1] then
            return 1
          end
          return 0
        `,
          {
            keys: [key],
            arguments: [owner]
          }
        )
      );
      if (Number(owned) !== 1) {
        leaseLost = true;
        throw operationLockLostError();
      }
    };

    try {
      const result = await operation(assertLock);
      await assertLock();
      return result;
    } finally {
      finished = true;
      clearInterval(renewalTimer);
      await renewal.catch(() => undefined);
      await runRedisCommand(
        this.redis,
        "release device operation lock",
        () => this.redis!.eval(
          `
          if redis.call("GET", KEYS[1]) == ARGV[1] then
            return redis.call("DEL", KEYS[1])
          end
          return 0
        `,
          {
            keys: [key],
            arguments: [owner]
          }
        )
      ).catch(() => undefined);
    }
  }

  private async withMemoryLock<T>(
    key: string,
    operation: () => Promise<T>
  ): Promise<T> {
    const previous = this.operationLocks.get(key) ?? Promise.resolve();
    let release: () => void = () => undefined;
    const current = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = previous.then(() => current);
    this.operationLocks.set(key, tail);
    await previous;
    try {
      return await operation();
    } finally {
      release();
      if (this.operationLocks.get(key) === tail) {
        this.operationLocks.delete(key);
      }
    }
  }

  private cleanupExpiredChallenges(): void {
    const now = Math.floor(Date.now() / 1000);
    for (const [key, record] of this.challenges) {
      if (record.expiresAt <= now) {
        this.challenges.delete(key);
      }
    }
  }
}

function parseBindingRecord(
  serialized: string,
  applicationId: string,
  rageAuthUserId: string
): DeviceBindingRecord | null {
  try {
    const parsed = parseOpenedBindingRecord(
      openSealedJson<unknown>("v2-device-binding", serialized)
    );
    return parsed &&
      parsed.applicationId === applicationId &&
      parsed.rageAuthUserId === rageAuthUserId
      ? parsed
      : null;
  } catch {
    return null;
  }
}

function parseAnyBindingRecord(serialized: string): DeviceBindingRecord | null {
  try {
    return parseOpenedBindingRecord(
      openSealedJson<unknown>("v2-device-binding", serialized)
    );
  } catch {
    return null;
  }
}

function parseOpenedBindingRecord(parsed: unknown): DeviceBindingRecord | null {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }
  const record = parsed as Record<string, unknown>;
  const legacyKeys = [
    "applicationId",
    "deviceKeyId",
    "firstBoundAt",
    "rageAuthUserId",
    "storageClaim"
  ];
  const continuityKeys = [
    ...legacyKeys,
    "coreHardwareId",
    "enrollmentAnchors",
    "gpuHardwareId",
    "lastObservedAnchors",
    "lastVerifiedAt",
    "licenseHash",
    "version"
  ];
  if (
    (!hasExactRecordKeys(record, legacyKeys) &&
      !hasExactRecordKeys(record, continuityKeys)) ||
    typeof record.applicationId !== "string" ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
      record.applicationId
    ) ||
    typeof record.rageAuthUserId !== "string" ||
    !/^[0-9A-Za-z._:-]{1,128}$/.test(record.rageAuthUserId) ||
    typeof record.deviceKeyId !== "string" ||
    !/^[0-9a-f]{64}$/.test(record.deviceKeyId) ||
    !isCanonicalStorageTimestamp(record.firstBoundAt) ||
    (
      record.storageClaim !== "hardware" &&
      record.storageClaim !== "platform" &&
      record.storageClaim !== "software"
    )
  ) {
    return null;
  }
  if (!Object.hasOwn(record, "version")) {
    return record as LegacyDeviceBindingRecord;
  }
  if (
    record.version !== 2 ||
    typeof record.licenseHash !== "string" ||
    !/^[0-9a-f]{64}$/.test(record.licenseHash) ||
    typeof record.coreHardwareId !== "string" ||
    !/^hw2_[0-9a-f]{64}$/.test(record.coreHardwareId) ||
    typeof record.gpuHardwareId !== "string" ||
    !/^gpu2_[0-9a-f]{64}$/.test(record.gpuHardwareId) ||
    !isMachineAnchorSnapshot(record.enrollmentAnchors) ||
    !isMachineAnchorSnapshot(record.lastObservedAnchors) ||
    !isCanonicalStorageTimestamp(record.lastVerifiedAt)
  ) {
    return null;
  }
  return record as ContinuityDeviceBindingRecord;
}

function parseContinuityIndex(
  serialized: string,
  applicationId: string,
  licenseHash: string
): DeviceContinuityIndexRecord | null {
  try {
    const parsed = openSealedJson<DeviceContinuityIndexRecord>(
      "v2-device-continuity-index",
      serialized
    );
    if (
      !parsed ||
      typeof parsed !== "object" ||
      Array.isArray(parsed) ||
      !hasExactRecordKeys(
        parsed as unknown as Record<string, unknown>,
        [
          "applicationId",
          "bindingHash",
          "licenseHash",
          "rageAuthUserId",
          "version"
        ]
      ) ||
      parsed.version !== 1 ||
      parsed.applicationId !== applicationId ||
      parsed.licenseHash !== licenseHash ||
      !/^[0-9A-Za-z._:-]{1,128}$/.test(parsed.rageAuthUserId) ||
      !/^[0-9a-f]{64}$/.test(parsed.bindingHash)
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function isContinuityBindingRecord(
  record: DeviceBindingRecord
): record is ContinuityDeviceBindingRecord {
  return "version" in record && record.version === 2;
}

function machineAnchorSnapshot(
  components: DeviceFingerprintComponent[]
): MachineAnchorSnapshot {
  const grouped = new Map<MachineAnchorKind, Set<string>>();
  for (const component of components) {
    if (
      !MACHINE_CONTINUITY_ANCHOR_SET.has(
        component.kind as MachineAnchorKind
      ) ||
      !/^[0-9a-f]{64}$/.test(component.digest)
    ) {
      continue;
    }
    const kind = component.kind as MachineAnchorKind;
    const digests = grouped.get(kind) ?? new Set<string>();
    digests.add(component.digest);
    grouped.set(kind, digests);
  }
  return [...grouped.entries()]
    .map(([kind, digests]) => ({
      kind,
      digests: [...digests].sort()
    }))
    .sort((left, right) => left.kind.localeCompare(right.kind));
}

function augmentMissingEnrollmentAnchors(
  enrolled: MachineAnchorSnapshot,
  current: MachineAnchorSnapshot
): MachineAnchorSnapshot {
  const enrolledKinds = new Set(enrolled.map((anchor) => anchor.kind));
  return [
    ...enrolled.map((anchor) => ({
      kind: anchor.kind,
      digests: [...anchor.digests]
    })),
    ...current
      .filter((anchor) => !enrolledKinds.has(anchor.kind))
      .map((anchor) => ({
        kind: anchor.kind,
        digests: [...anchor.digests]
      }))
  ].sort((left, right) => left.kind.localeCompare(right.kind));
}

function compareMachineAnchors(
  enrolled: MachineAnchorSnapshot,
  current: MachineAnchorSnapshot
): {
  accepted: boolean;
  deviceKeyRecoveryAccepted: boolean;
  matchedAnchorKinds: MachineAnchorKind[];
  changedAnchorKinds: MachineAnchorKind[];
  conflictingAnchorKinds: MachineAnchorKind[];
} {
  const enrolledByKind = new Map(
    enrolled.map((anchor) => [anchor.kind, anchor.digests] as const)
  );
  const currentByKind = new Map(
    current.map((anchor) => [anchor.kind, anchor.digests] as const)
  );
  const matchedAnchorKinds: MachineAnchorKind[] = [];
  const changedAnchorKinds: MachineAnchorKind[] = [];
  const conflictingAnchorKinds: MachineAnchorKind[] = [];
  for (const kind of MACHINE_CONTINUITY_ANCHORS) {
    const before = enrolledByKind.get(kind);
    const after = currentByKind.get(kind);
    if (
      before &&
      after &&
      before.length === after.length &&
      before.every((digest, index) => secureTextEqual(digest, after[index]!))
    ) {
      matchedAnchorKinds.push(kind);
    } else if (before || after) {
      changedAnchorKinds.push(kind);
      if (before && after) {
        conflictingAnchorKinds.push(kind);
      }
    }
  }
  const matchedBoardAnchors = matchedAnchorKinds.filter((kind) =>
    BOARD_CONTINUITY_ANCHORS.has(kind)
  );
  const conflictingBoardAnchors = conflictingAnchorKinds.filter((kind) =>
    BOARD_CONTINUITY_ANCHORS.has(kind)
  );
  return {
    accepted: matchedBoardAnchors.length >= 2,
    deviceKeyRecoveryAccepted:
      matchedBoardAnchors.length >= 2 && conflictingBoardAnchors.length === 0,
    matchedAnchorKinds,
    changedAnchorKinds,
    conflictingAnchorKinds
  };
}

function observedUniqueHardwareQuorumAccepted(
  comparison: ReturnType<typeof compareMachineAnchors>,
  uniqueness: ObservedHardwareUniqueness
): boolean {
  if (
    !uniqueness.complete ||
    uniqueness.bindingPopulation < OBSERVED_UNIQUENESS_MIN_BINDINGS
  ) {
    return false;
  }
  const uniqueKinds = new Set(uniqueness.uniqueMatchedAnchorKinds);
  const hasUniqueBoardIdentity = [...BOARD_CONTINUITY_ANCHORS].some((kind) =>
    uniqueKinds.has(kind)
  );
  const hasUniqueProcessorIdentity = uniqueKinds.has("processor_id");
  const hasUniqueGpuOrMemoryIdentity =
    uniqueness.gpuHardwareIdUnique ||
    uniqueKinds.has("gpu_vendor_uuid") ||
    uniqueKinds.has("gpu_container_id") ||
    uniqueKinds.has("memory_serial");
  const hasConflictingBoardIdentity =
    comparison.conflictingAnchorKinds.some((kind) =>
      BOARD_CONTINUITY_ANCHORS.has(kind)
    );
  return (
    hasUniqueBoardIdentity &&
    hasUniqueProcessorIdentity &&
    hasUniqueGpuOrMemoryIdentity &&
    !hasConflictingBoardIdentity
  );
}

function protectedDeviceKeyHardwareQuorumAccepted(
  comparison: ReturnType<typeof compareMachineAnchors>
): boolean {
  const matched = new Set(comparison.matchedAnchorKinds);
  return SAME_DEVICE_KEY_HARDWARE_QUORUM.every((kind) => matched.has(kind));
}

function legacyDeviceKeyUpgradeBaselineAccepted(
  anchors: MachineAnchorSnapshot
): boolean {
  const kinds = new Set(anchors.map((anchor) => anchor.kind));
  const boardAnchorCount = [...BOARD_CONTINUITY_ANCHORS]
    .filter((kind) => kinds.has(kind))
    .length;
  return boardAnchorCount >= 2 && kinds.has("processor_id");
}

function observedAnchorOwnerKey(
  kind: MachineAnchorKind,
  digest: string
): string {
  return `${kind}:${digest}`;
}

function addObservedOwner<Key extends string>(
  owners: Map<Key, Set<string>>,
  value: Key,
  bindingHash: string
): void {
  const existing = owners.get(value) ?? new Set<string>();
  existing.add(bindingHash);
  owners.set(value, existing);
}

function isSoleObservedOwner(
  owners: Set<string> | undefined,
  bindingHash: string
): boolean {
  return owners?.size === 1 && owners.has(bindingHash);
}

function isMachineAnchorSnapshot(value: unknown): value is MachineAnchorSnapshot {
  if (!Array.isArray(value) || value.length > MACHINE_CONTINUITY_ANCHORS.length) {
    return false;
  }
  let previousKind = "";
  for (const entry of value) {
    if (
      !entry ||
      typeof entry !== "object" ||
      Array.isArray(entry) ||
      !hasExactRecordKeys(entry as Record<string, unknown>, ["digests", "kind"])
    ) {
      return false;
    }
    const kind = (entry as { kind: unknown }).kind;
    const digests = (entry as { digests: unknown }).digests;
    if (
      typeof kind !== "string" ||
      !MACHINE_CONTINUITY_ANCHOR_SET.has(kind as MachineAnchorKind) ||
      kind <= previousKind ||
      !Array.isArray(digests) ||
      digests.length === 0 ||
      digests.length > 8
    ) {
      return false;
    }
    let previousDigest = "";
    for (const digest of digests) {
      if (
        typeof digest !== "string" ||
        !/^[0-9a-f]{64}$/.test(digest) ||
        digest <= previousDigest
      ) {
        return false;
      }
      previousDigest = digest;
    }
    previousKind = kind;
  }
  return true;
}

function continuityLicenseHash(
  applicationId: string,
  licenseCode: string
): string {
  return hashSecret(
    `v2-device-continuity-license:${applicationId}:${licenseCode.trim().toLowerCase()}`
  );
}

function secureTextEqual(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left, "utf8");
  const rightBuffer = Buffer.from(right, "utf8");
  try {
    return (
      leftBuffer.length === rightBuffer.length &&
      crypto.timingSafeEqual(leftBuffer, rightBuffer)
    );
  } finally {
    leftBuffer.fill(0);
    rightBuffer.fill(0);
  }
}

function bindingView(record: DeviceBindingRecord): DeviceBindingView {
  return {
    application_id: record.applicationId,
    user_id: record.rageAuthUserId,
    device_key_id: record.deviceKeyId,
    first_bound_at: record.firstBoundAt,
    storage_claim: record.storageClaim
  };
}

function operationLockLostError(): AppError {
  return new AppError(
    409,
    "The device operation lease was lost. Retry the request.",
    "device_operation_lock_lost"
  );
}

function decodeCanonicalBase64Url(value: string, bytes: number): Buffer {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("Invalid base64url");
  }
  const decoded = Buffer.from(value, "base64url");
  if (decoded.length !== bytes || decoded.toString("base64url") !== value) {
    throw new Error("Non-canonical base64url");
  }
  return decoded;
}

function isCanonicalBase64Url(value: unknown, bytes: number): value is string {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) {
    return false;
  }
  const decoded = Buffer.from(value, "base64url");
  try {
    return decoded.length === bytes && decoded.toString("base64url") === value;
  } finally {
    decoded.fill(0);
  }
}

function challengeRedisKey(tokenHash: string): string {
  return `rageauth:v2:login-challenge:${tokenHash}`;
}

function preAuthKeyAad(tokenHash: string, challengeId: string): string {
  return `v2-login-preauth-key:${tokenHash}:${challengeId}`;
}

function isCanonicalBase64Url32(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length === 43 &&
    isCanonicalBase64Url(value, 32)
  );
}

function hasExactRecordKeys(
  value: Record<string, unknown>,
  expected: readonly string[]
): boolean {
  const actual = Object.keys(value).sort();
  const sortedExpected = [...expected].sort();
  return (
    actual.length === sortedExpected.length &&
    actual.every((key, index) => key === sortedExpected[index])
  );
}

function isCanonicalStorageTimestamp(value: unknown): value is string {
  if (typeof value !== "string") {
    return false;
  }
  const parsed = new Date(value);
  return (
    !Number.isNaN(parsed.getTime()) &&
    parsed.toISOString() === value &&
    parsed.getTime() <= Date.now() + 30_000
  );
}

function bindingRedisKey(bindingHash: string): string {
  return `${deviceBindingRedisKeyPrefix()}${bindingHash}`;
}

function bindingHashFromRedisKey(key: string): string | null {
  const prefix = deviceBindingRedisKeyPrefix();
  if (!key.startsWith(prefix)) {
    return null;
  }
  const bindingHash = key.slice(prefix.length);
  return /^[0-9a-f]{64}$/.test(bindingHash) ? bindingHash : null;
}

function deviceBindingRedisKeyPrefix(): string {
  return "rageauth:v2:device-binding:";
}

function continuityIndexRedisKey(licenseHash: string): string {
  return `rageauth:v2:device-continuity:${licenseHash}`;
}

function deviceKeyRecoveryRedisKey(licenseHash: string): string {
  return `rageauth:v2:device-continuity:recovery:${licenseHash}`;
}

function operationLockRedisKey(lockHash: string): string {
  return `rageauth:v2:device-operation:${lockHash}`;
}

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}
