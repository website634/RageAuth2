import { env } from "../config/env.js";
import type { StoredSession } from "../types/session.js";
import {
  decryptBuffer,
  decryptString,
  encryptBuffer,
  encryptString,
  hashHwid,
  hashSecret,
  openSealedJson,
  randomToken,
  sealJson,
  sha256Hex,
  timingSafeEqualHex
} from "../utils/crypto.js";
import { AppError } from "../utils/errors.js";
import {
  closeRedisClient,
  createHardenedRedisClient,
  type HardenedRedisClient,
  redisHealthCheck,
  runIdempotentRedisCommand,
  runRedisCommand,
  scanRedisKeys
} from "../utils/redis.js";

const SESSION_MUTATION_RESULT_TTL_SECONDS = 60;

export type SessionValidationFailure =
  | "session_invalid"
  | "session_expired"
  | "session_revoked"
  | "hwid_mismatch"
  | "gpu_hwid_mismatch"
  | "loader_version_mismatch";

export type SessionValidationResult =
  | { session: StoredSession; failure: null }
  | { session: null; failure: SessionValidationFailure };

export type SessionCreateInput = {
  rageAuthUserId: string;
  hardwareId: string;
  gpuHardwareId: string;
  rageAuthSessionToken: string;
  loaderVersion: string;
  ipAddress: string;
  proofKey?: string | Buffer;
  protocolVersion?: number;
  applicationId?: string;
  deviceSnapshotDigest?: string;
  deviceKeyId?: string;
  deviceAttestationAssurance?: StoredSession["deviceAttestationAssurance"];
  deviceAttestationPolicyId?: string;
  deviceAttestationPolicyRevision?: number;
  deviceAttestationVerdictId?: string;
  deviceAttestationVerifiedAt?: number;
  absoluteExpiresAt?: Date;
};

export type PreparedSession = {
  rawToken: string;
  proofKey?: string;
  session: StoredSession;
  expiresIn: number;
};

export type SessionCreationResult = PreparedSession & {
  evictedSessions: StoredSession[];
};

export type AdminSessionView = {
  session_id: string;
  application_id: string;
  user_id: string;
  online: boolean;
  last_seen_at: string | null;
  ip_address: string;
  loader_version: string;
  protocol_version: number | null;
  hardware_id_hash: string;
  gpu_hardware_id_hash: string;
  legacy_gpu_fingerprint: boolean;
  device_snapshot_digest: string | null;
  device_key_id: string | null;
  device_attestation: {
    assurance: StoredSession["deviceAttestationAssurance"] | null;
    policy_id: string | null;
    policy_revision: number | null;
    verdict_id: string | null;
    verified_at: number | null;
  };
  created_at: string;
  expires_at: string;
};

export type RotationLease = {
  owner: string;
};

export type RotationRecoveryInput = {
  rotationId: string;
  requestDigest: string;
  grant: string;
};

type StoredRotationResult = {
  oldSessionHash: string;
  newSessionHash: string;
  applicationId: string;
  rageAuthUserId: string;
  deviceKeyId: string;
  rotationId: string;
  requestDigest: string;
  encryptedGrant: string;
  issuedAt: string;
  expiresAt: string;
};

export class SessionService {
  private readonly sessions = new Map<string, StoredSession>();
  private readonly consumedNonces = new Map<string, Date>();
  private readonly presenceChecks = new Map<
    string,
    { lastSeenAt: string; onlineExpiresAt: number; recordExpiresAt: number }
  >();
  private readonly rateLimits = new Map<
    string,
    { count: number; resetAt: number }
  >();
  private readonly rotationLocks = new Map<
    string,
    { owner: string; expiresAt: Date }
  >();
  private readonly rotationResults = new Map<
    string,
    StoredRotationResult
  >();
  private readonly redis: HardenedRedisClient | null;

  constructor() {
    this.redis = env.REDIS_URL
      ? createHardenedRedisClient({
          url: env.REDIS_URL,
          label: "Gateway session"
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

  get storeName(): "redis" | "memory" {
    return this.redis ? "redis" : "memory";
  }

  async healthCheck(): Promise<boolean> {
    return redisHealthCheck(this.redis);
  }

  async listAdminSessions(input: {
    applicationId: string;
    limit?: number;
  }): Promise<AdminSessionView[]> {
    const limit = Math.min(Math.max(input.limit ?? 100, 1), 500);
    const sessions: StoredSession[] = [];
    if (this.redis) {
      const keys = await scanRedisKeys(this.redis, {
        label: "scan gateway sessions for admin",
        pattern: `${sessionRedisKeyPrefix()}*`,
        maxKeys: 10_000
      });
      for (const key of keys) {
        const tokenHash = key.slice(sessionRedisKeyPrefix().length);
        if (!/^[0-9a-f]{64}$/.test(tokenHash)) {
          continue;
        }
        const session = await this.readSession(tokenHash);
        if (session) {
          sessions.push(session);
        }
      }
    } else {
      this.cleanupExpired();
      sessions.push(...this.sessions.values());
    }

    const selected = sessions
      .filter((session) => (
        session.applicationId === input.applicationId &&
        !session.revoked &&
        !session.rotationRecoveryOnly &&
        session.expiresAt.getTime() > Date.now()
      ))
      .sort((left, right) => (
        right.createdAt.getTime() - left.createdAt.getTime()
      ))
      .slice(0, limit);

    return Promise.all(
      selected.map(async (session) => {
        const presence = await this.getRecentPresenceState(session);
        return adminSessionView(session, presence);
      })
    );
  }

  async createSession(
    input: SessionCreateInput
  ): Promise<SessionCreationResult> {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const prepared = this.prepareSession(input);
      const evictedSessions = await this.commitPreparedSession(
        prepared.session
      );
      if (evictedSessions !== null) {
        return { ...prepared, evictedSessions };
      }
    }
    throw new Error("Unable to reserve a unique gateway session");
  }

  prepareSession(input: SessionCreateInput): PreparedSession {
    const now = new Date();
    if (input.absoluteExpiresAt && input.absoluteExpiresAt.getTime() < now.getTime() + 1000) {
      throw new AppError(401, "Invalid license or session.", "session_expired");
    }
    const rawToken = randomToken(48);
    const proofKey =
      typeof input.proofKey === "string" || input.proofKey === undefined
        ? input.proofKey ?? randomToken(48)
        : undefined;
    const proofKeyBuffer = Buffer.isBuffer(input.proofKey)
      ? input.proofKey
      : Buffer.from(proofKey!, "ascii");
    const ownsProofKeyBuffer = !Buffer.isBuffer(input.proofKey);
    if (!isValidEncodedProofKey(proofKeyBuffer)) {
      if (ownsProofKeyBuffer) {
        proofKeyBuffer.fill(0);
      }
      throw new Error("Session proof key has an invalid format");
    }
    const tokenHash = hashSecret(rawToken);
    const absoluteExpiresAt = input.absoluteExpiresAt ??
      new Date(now.getTime() + env.SESSION_ABSOLUTE_TTL_SECONDS * 1000);
    const expiresAt = new Date(Math.min(
      now.getTime() + env.SESSION_TTL_SECONDS * 1000,
      absoluteExpiresAt.getTime()
    ));
    try {
      const session: StoredSession = {
        tokenHash,
        sessionBinding: sha256Hex(
          `rageauth-v2/session-binding/v1\n${rawToken}`
        ),
        rageAuthUserId: input.rageAuthUserId,
        hwidHash: hashHwid(input.hardwareId),
        gpuHwidHash: hashHwid(`gpu:${input.gpuHardwareId}`),
        legacyGpuFingerprint: isLegacyGpuFingerprint(input.gpuHardwareId),
        encryptedRageAuthSessionToken: encryptString(
          input.rageAuthSessionToken,
          sessionSecretAad(tokenHash, "core-session")
        ),
        encryptedSessionProofKey: encryptBuffer(
          proofKeyBuffer,
          sessionSecretAad(tokenHash, "proof-key")
        ),
        loaderVersion: input.loaderVersion,
        ipAddress: input.ipAddress,
        createdAt: now,
        expiresAt,
        absoluteExpiresAt,
        revoked: false,
        protocolVersion: input.protocolVersion,
        applicationId: input.applicationId,
        deviceSnapshotDigest: input.deviceSnapshotDigest,
        deviceKeyId: input.deviceKeyId,
        deviceAttestationAssurance:
          input.deviceAttestationAssurance,
        deviceAttestationPolicyId:
          input.deviceAttestationPolicyId,
        deviceAttestationPolicyRevision:
          input.deviceAttestationPolicyRevision,
        deviceAttestationVerdictId:
          input.deviceAttestationVerdictId,
        deviceAttestationVerifiedAt:
          input.deviceAttestationVerifiedAt
      };
      if (!isRequiredAttestationStateValid(session)) {
        throw new Error(
          "Gateway session does not satisfy the required device-attestation policy"
        );
      }
      return {
        rawToken,
        proofKey,
        session,
        expiresIn: Math.ceil((expiresAt.getTime() - now.getTime()) / 1000)
      };
    } finally {
      if (ownsProofKeyBuffer) {
        proofKeyBuffer.fill(0);
      }
    }
  }

  async replaceSession(
    oldSession: StoredSession,
    prepared: PreparedSession,
    recovery: RotationRecoveryInput
  ): Promise<SessionCreationResult> {
    const session = prepared.session;
    if (
      oldSession.tokenHash === session.tokenHash ||
      oldSession.rageAuthUserId !== session.rageAuthUserId ||
      oldSession.applicationId !== session.applicationId ||
      oldSession.deviceKeyId !== session.deviceKeyId ||
      oldSession.hwidHash !== session.hwidHash ||
      oldSession.gpuHwidHash !== session.gpuHwidHash ||
      oldSession.legacyGpuFingerprint !== session.legacyGpuFingerprint ||
      oldSession.loaderVersion !== session.loaderVersion ||
      oldSession.protocolVersion !== session.protocolVersion ||
      this.rotationDeadline(oldSession).getTime() !== session.absoluteExpiresAt?.getTime() ||
      oldSession.deviceAttestationAssurance !==
        session.deviceAttestationAssurance ||
      oldSession.deviceAttestationPolicyId !==
        session.deviceAttestationPolicyId ||
      oldSession.deviceAttestationPolicyRevision !==
        session.deviceAttestationPolicyRevision ||
      oldSession.deviceAttestationVerdictId !==
        session.deviceAttestationVerdictId ||
      oldSession.deviceAttestationVerifiedAt !==
        session.deviceAttestationVerifiedAt ||
      oldSession.rotationRecoveryOnly === true ||
      !/^[A-Za-z0-9_-]{43}$/.test(recovery.rotationId) ||
      !/^[0-9a-f]{64}$/.test(recovery.requestDigest) ||
      !isBoundedStorageString(recovery.grant, 64, 64 * 1024)
    ) {
      throw new Error("Gateway session replacement binding is invalid");
    }
    const recoveryIssuedAt = new Date();
    const recoveryExpiresAt = new Date(
      Math.min(
        oldSession.expiresAt.getTime(),
        recoveryIssuedAt.getTime() +
          env.V2_SESSION_ROTATION_RECOVERY_TTL_SECONDS * 1000
      )
    );
    if (recoveryExpiresAt <= recoveryIssuedAt) {
      throw new Error("Gateway session replacement has expired");
    }
    const rotationAlias: StoredSession = {
      ...oldSession,
      expiresAt: recoveryExpiresAt,
      rotationRecoveryOnly: true
    };
    const rotationResult: StoredRotationResult = {
      oldSessionHash: oldSession.tokenHash,
      newSessionHash: session.tokenHash,
      applicationId: session.applicationId ?? "",
      rageAuthUserId: session.rageAuthUserId,
      deviceKeyId: session.deviceKeyId ?? "",
      rotationId: recovery.rotationId,
      requestDigest: recovery.requestDigest,
      encryptedGrant: encryptString(
        recovery.grant,
        rotationResultSecretAad(
          oldSession.tokenHash,
          recovery.rotationId
        )
      ),
      issuedAt: recoveryIssuedAt.toISOString(),
      expiresAt: recoveryExpiresAt.toISOString()
    };
    const serializedRotationResult = sealJson(
      "v2-session-rotation-result",
      rotationResult
    );
    const recoveryTtlSeconds = Math.max(
      1,
      Math.ceil(
        (recoveryExpiresAt.getTime() - Date.now()) / 1000
      )
    );

    if (this.redis) {
      const userIndex = userSessionsRedisKey(
        session.applicationId,
        session.rageAuthUserId
      );
      const result = await runIdempotentRedisCommand(
        this.redis,
        "replace session",
        () => this.redis!.eval(
          `
          local previous = redis.call("GET", KEYS[5])
          if previous then
            local replacement = redis.call("GET", KEYS[2])
            local recovery = redis.call("GET", KEYS[6])
            local ok, output = pcall(cjson.decode, previous)
            if replacement == ARGV[2] and
              recovery == ARGV[9] and
              ok and
              type(output) == "table" then
              return output
            end
            return {-2}
          end

          local current = redis.call("GET", KEYS[1])
          if not current or current ~= ARGV[1] then
            return {0}
          end
          if redis.call("EXISTS", KEYS[2]) == 1 then
            return {-1}
          end

          redis.call("SET", KEYS[2], ARGV[2], "EX", ARGV[3])
          redis.call("SET", KEYS[1], ARGV[10], "EX", ARGV[11])
          local sequence = redis.call("INCR", KEYS[4])
          redis.call("EXPIRE", KEYS[4], ARGV[3])
          redis.call("ZADD", KEYS[3], sequence, ARGV[5])
          redis.call("EXPIRE", KEYS[3], ARGV[3])

          local indexed = redis.call("ZRANGE", KEYS[3], 0, -1)
          for _, token_hash in ipairs(indexed) do
            if redis.call("EXISTS", ARGV[7] .. token_hash) == 0 then
              redis.call("ZREM", KEYS[3], token_hash)
            end
          end

          local overflow =
            redis.call("ZCARD", KEYS[3]) - tonumber(ARGV[6]) - 1
          local output = {1}
          if overflow > 0 then
            local oldest = redis.call("ZRANGE", KEYS[3], 0, overflow - 1)
            for _, token_hash in ipairs(oldest) do
              local serialized = redis.call("GET", ARGV[7] .. token_hash)
              if serialized then
                table.insert(output, serialized)
              end
              redis.call("DEL", ARGV[7] .. token_hash)
              redis.call("ZREM", KEYS[3], token_hash)
            end
          end
          redis.call(
            "SET",
            KEYS[5],
            cjson.encode(output),
            "EX",
            ARGV[8]
          )
          redis.call("SET", KEYS[6], ARGV[9], "EX", ARGV[11])
          return output
        `,
          {
            keys: [
              redisKey(oldSession.tokenHash),
              redisKey(session.tokenHash),
              userIndex,
              userSessionSequenceRedisKey(
                session.applicationId,
                session.rageAuthUserId
              ),
              sessionReplaceResultRedisKey(
                oldSession.tokenHash,
                session.tokenHash
              ),
              rotationResultRedisKey(
                oldSession.tokenHash,
                recovery.rotationId
              )
            ],
            arguments: [
              serializeSession(oldSession),
              serializeSession(session),
              sessionStorageTtlSeconds(session).toString(),
              oldSession.tokenHash,
              session.tokenHash,
              env.MAX_CONCURRENT_SESSIONS_PER_USER.toString(),
              sessionRedisKeyPrefix(),
              SESSION_MUTATION_RESULT_TTL_SECONDS.toString(),
              serializedRotationResult,
              serializeSession(rotationAlias),
              recoveryTtlSeconds.toString()
            ]
          }
        )
      );
      if (!Array.isArray(result) || result.length < 1) {
        throw new Error("Redis returned an invalid session replacement result");
      }
      const status = Number(result[0]);
      if (status === -1) {
        throw new Error("Gateway replacement session token collided");
      }
      if (status === -2) {
        throw new Error(
          "Gateway session replacement result is no longer consistent"
        );
      }
      if (status !== 1) {
        throw new Error("Gateway session changed before replacement");
      }
      const evictedSessions = parseEvictedSessions(result, session);
      return { ...prepared, evictedSessions };
    }

    this.cleanupExpired();
    const current = this.sessions.get(oldSession.tokenHash);
    if (
      !current ||
      serializeSession(current) !== serializeSession(oldSession) ||
      this.sessions.has(session.tokenHash)
    ) {
      throw new Error("Gateway session changed before replacement");
    }
    this.sessions.set(oldSession.tokenHash, rotationAlias);
    this.sessions.set(session.tokenHash, session);
    this.rotationResults.set(
      rotationResultMemoryKey(
        oldSession.tokenHash,
        recovery.rotationId
      ),
      rotationResult
    );
    const evictedSessions = this.evictExcessSessions(
      session,
      env.MAX_CONCURRENT_SESSIONS_PER_USER + 1,
      new Set([oldSession.tokenHash, session.tokenHash])
    );
    return { ...prepared, evictedSessions };
  }

  rotationDeadline(session: StoredSession): Date {
    return session.absoluteExpiresAt ??
      new Date(session.createdAt.getTime() + env.SESSION_ABSOLUTE_TTL_SECONDS * 1000);
  }

  async getRotationResult(input: {
    oldSession: StoredSession;
    rotationId: string;
    requestDigest: string;
  }): Promise<{ grant: string; newSession: StoredSession } | null> {
    if (
      !/^[A-Za-z0-9_-]{43}$/.test(input.rotationId) ||
      !/^[0-9a-f]{64}$/.test(input.requestDigest)
    ) {
      return null;
    }
    const key = rotationResultRedisKey(
      input.oldSession.tokenHash,
      input.rotationId
    );
    let serialized: string | null;
    if (this.redis) {
      serialized = await runRedisCommand(
        this.redis,
        "read session rotation result",
        () => this.redis!.get(key)
      );
    } else {
      this.cleanupExpired();
      const record = this.rotationResults.get(
        rotationResultMemoryKey(
          input.oldSession.tokenHash,
          input.rotationId
        )
      );
      serialized = record
        ? sealJson("v2-session-rotation-result", record)
        : null;
    }
    if (!serialized) {
      return null;
    }
    const result = parseRotationResult(
      serialized,
      input.oldSession,
      input.rotationId,
      input.requestDigest
    );
    if (!result) {
      return null;
    }
    const newSession = await this.readSession(result.newSessionHash);
    if (
      !newSession ||
      newSession.revoked ||
      newSession.rotationRecoveryOnly === true ||
      newSession.expiresAt <= new Date() ||
      newSession.applicationId !== result.applicationId ||
      newSession.rageAuthUserId !== result.rageAuthUserId ||
      newSession.deviceKeyId !== result.deviceKeyId
    ) {
      return null;
    }
    try {
      const grant = decryptString(
        result.encryptedGrant,
        rotationResultSecretAad(
          result.oldSessionHash,
          result.rotationId
        )
      );
      return isBoundedStorageString(grant, 64, 64 * 1024)
        ? { grant, newSession }
        : null;
    } catch {
      return null;
    }
  }

  async rebindCoreSessionToken(
    session: StoredSession,
    rageAuthSessionToken: string
  ): Promise<boolean> {
    const replacement: StoredSession = {
      ...session,
      encryptedRageAuthSessionToken: encryptString(
        rageAuthSessionToken,
        sessionSecretAad(session.tokenHash, "core-session")
      )
    };
    if (this.redis) {
      const rebound = await runRedisCommand(
        this.redis,
        "rebind core session token",
        () => this.redis!.eval(
          `
          local current = redis.call("GET", KEYS[1])
          if not current or current ~= ARGV[1] then
            return 0
          end
          local ttl = redis.call("PTTL", KEYS[1])
          if ttl <= 0 then
            return 0
          end
          redis.call("SET", KEYS[1], ARGV[2], "PX", ttl)
          redis.call("DEL", KEYS[2])
          return 1
        `,
          {
            keys: [redisKey(session.tokenHash), presenceRefreshRedisKey(session.tokenHash)],
            arguments: [
              serializeSession(session),
              serializeSession(replacement)
            ]
          }
        )
      );
      return Number(rebound) === 1;
    }
    const current = this.sessions.get(session.tokenHash);
    if (
      !current ||
      serializeSession(current) !== serializeSession(session)
    ) {
      return false;
    }
    this.sessions.set(session.tokenHash, replacement);
    const presence = this.presenceChecks.get(presenceRefreshRedisKey(session.tokenHash));
    if (presence) presence.onlineExpiresAt = 0;
    return true;
  }

  private async commitPreparedSession(
    session: StoredSession
  ): Promise<StoredSession[] | null> {
    if (this.redis) {
      const userIndex = userSessionsRedisKey(
        session.applicationId,
        session.rageAuthUserId
      );
      const result = await runIdempotentRedisCommand(
        this.redis,
        "create session",
        () => this.redis!.eval(
          `
          local previous = redis.call("GET", KEYS[4])
          if previous then
            local current = redis.call("GET", KEYS[1])
            local ok, output = pcall(cjson.decode, previous)
            if current == ARGV[1] and ok and type(output) == "table" then
              return output
            end
            return {-1}
          end

          if redis.call("EXISTS", KEYS[1]) == 1 then
            return {0}
          end
          redis.call("SET", KEYS[1], ARGV[1], "EX", ARGV[2])
          local sequence = redis.call("INCR", KEYS[3])
          redis.call("EXPIRE", KEYS[3], ARGV[2])
          redis.call("ZADD", KEYS[2], sequence, ARGV[3])
          redis.call("EXPIRE", KEYS[2], ARGV[2])

          local indexed = redis.call("ZRANGE", KEYS[2], 0, -1)
          for _, token_hash in ipairs(indexed) do
            if redis.call("EXISTS", ARGV[5] .. token_hash) == 0 then
              redis.call("ZREM", KEYS[2], token_hash)
            end
          end

          local overflow = redis.call("ZCARD", KEYS[2]) - tonumber(ARGV[4])
          local output = {1}
          if overflow > 0 then
            local oldest = redis.call("ZRANGE", KEYS[2], 0, overflow - 1)
            for _, token_hash in ipairs(oldest) do
              local serialized = redis.call("GET", ARGV[5] .. token_hash)
              if serialized then
                table.insert(output, serialized)
              end
              redis.call("DEL", ARGV[5] .. token_hash)
              redis.call("ZREM", KEYS[2], token_hash)
            end
          end
          redis.call(
            "SET",
            KEYS[4],
            cjson.encode(output),
            "EX",
            ARGV[6]
          )
          return output
        `,
          {
            keys: [
              redisKey(session.tokenHash),
              userIndex,
              userSessionSequenceRedisKey(
                session.applicationId,
                session.rageAuthUserId
              ),
              sessionCreateResultRedisKey(session.tokenHash)
            ],
            arguments: [
              serializeSession(session),
              sessionStorageTtlSeconds(session).toString(),
              session.tokenHash,
              env.MAX_CONCURRENT_SESSIONS_PER_USER.toString(),
              sessionRedisKeyPrefix(),
              SESSION_MUTATION_RESULT_TTL_SECONDS.toString()
            ]
          }
        )
      );
      if (!Array.isArray(result) || result.length < 1) {
        throw new Error("Redis returned an invalid session creation result");
      }
      if (Number(result[0]) === 0) {
        return null;
      }
      if (Number(result[0]) === -1) {
        throw new Error(
          "Gateway session creation result is no longer consistent"
        );
      }
      if (Number(result[0]) !== 1) {
        throw new Error("Redis returned an invalid session creation status");
      }
      return parseEvictedSessions(result, session);
    }

    this.cleanupExpired();
    if (this.sessions.has(session.tokenHash)) {
      return null;
    }
    const evictedSessions = this.evictForSession(session);
    this.sessions.set(session.tokenHash, session);
    return evictedSessions;
  }

  private evictForSession(session: StoredSession): StoredSession[] {
    const existingSessions = [...this.sessions.values()]
      .filter(
        (existing) =>
          existing.applicationId === session.applicationId &&
          existing.rageAuthUserId === session.rageAuthUserId
      )
      .sort((left, right) => (
        left.createdAt.getTime() - right.createdAt.getTime()
      ));
    const evictedSessions: StoredSession[] = [];
    while (
      existingSessions.length >= env.MAX_CONCURRENT_SESSIONS_PER_USER
    ) {
      const evicted = existingSessions.shift();
      if (!evicted) {
        break;
      }
      this.sessions.delete(evicted.tokenHash);
      evictedSessions.push(evicted);
    }
    return evictedSessions;
  }

  private evictExcessSessions(
    session: StoredSession,
    limit: number,
    protectedTokenHashes: ReadonlySet<string>
  ): StoredSession[] {
    const existingSessions = [...this.sessions.values()]
      .filter(
        (existing) =>
          existing.applicationId === session.applicationId &&
          existing.rageAuthUserId === session.rageAuthUserId
      )
      .sort((left, right) => (
        left.createdAt.getTime() - right.createdAt.getTime()
      ));
    const evictedSessions: StoredSession[] = [];
    while (existingSessions.length > limit) {
      const index = existingSessions.findIndex(
        (candidate) => !protectedTokenHashes.has(candidate.tokenHash)
      );
      if (index < 0) {
        throw new Error("Unable to enforce the gateway session limit");
      }
      const [evicted] = existingSessions.splice(index, 1);
      if (!evicted) {
        throw new Error("Unable to enforce the gateway session limit");
      }
      this.sessions.delete(evicted.tokenHash);
      evictedSessions.push(evicted);
    }
    return evictedSessions;
  }

  async validateSession(input: {
    rawToken: string;
    hardwareId: string;
    gpuHardwareId: string;
    loaderVersion: string;
  }): Promise<StoredSession | null> {
    const result = await this.validateSessionDetailed(input);
    return result.session;
  }

  async validateSessionDetailed(input: {
    rawToken: string;
    hardwareId: string;
    gpuHardwareId: string;
    loaderVersion: string;
  }): Promise<SessionValidationResult> {
    const tokenValidation = await this.validateSessionTokenDetailed(input.rawToken);
    if (!tokenValidation.session) {
      return tokenValidation;
    }
    return this.validateSessionBindingDetailed(tokenValidation.session, input);
  }

  async validateSessionTokenDetailed(
    rawToken: string,
    options: { allowRotationRecovery?: boolean } = {}
  ): Promise<SessionValidationResult> {
    const tokenHash = hashSecret(rawToken);
    const session = await this.readSession(tokenHash);
    if (!session) {
      return { session: null, failure: "session_invalid" };
    }
    if (
      session.revoked ||
      (
        session.rotationRecoveryOnly === true &&
        !options.allowRotationRecovery
      )
    ) {
      return { session: null, failure: "session_revoked" };
    }
    if (session.expiresAt <= new Date()) {
      return { session: null, failure: "session_expired" };
    }
    if (!isRequiredAttestationStateValid(session)) {
      return { session: null, failure: "session_invalid" };
    }
    return { session, failure: null };
  }

  async validateSessionHashDetailed(
    tokenHash: string,
    options: { allowRotationRecovery?: boolean } = {}
  ): Promise<SessionValidationResult> {
    if (!/^[0-9a-f]{64}$/.test(tokenHash)) {
      return { session: null, failure: "session_invalid" };
    }
    const session = await this.readSession(tokenHash);
    if (!session) {
      return { session: null, failure: "session_invalid" };
    }
    if (
      session.revoked ||
      (
        session.rotationRecoveryOnly === true &&
        !options.allowRotationRecovery
      )
    ) {
      return { session: null, failure: "session_revoked" };
    }
    if (session.expiresAt <= new Date()) {
      return { session: null, failure: "session_expired" };
    }
    if (!isRequiredAttestationStateValid(session)) {
      return { session: null, failure: "session_invalid" };
    }
    return { session, failure: null };
  }

  validateSessionBindingDetailed(
    session: StoredSession,
    input: {
      hardwareId: string;
      gpuHardwareId: string;
      loaderVersion: string;
    }
  ): SessionValidationResult {
    if (!timingSafeEqualHex(
      session.hwidHash,
      hashHwid(input.hardwareId)
    )) {
      return { session: null, failure: "hwid_mismatch" };
    }
    if (
      !session.gpuHwidHash ||
      !timingSafeEqualHex(
        session.gpuHwidHash,
        hashHwid(`gpu:${input.gpuHardwareId}`)
      )
    ) {
      if (!session.legacyGpuFingerprint || !isLegacyGpuFingerprint(input.gpuHardwareId)) {
        return { session: null, failure: "gpu_hwid_mismatch" };
      }
    }
    if (session.loaderVersion !== input.loaderVersion) {
      return { session: null, failure: "loader_version_mismatch" };
    }
    return { session, failure: null };
  }

  async revoke(rawToken: string): Promise<void> {
    const tokenHash = hashSecret(rawToken);
    if (this.redis) {
      const session = await this.readSession(tokenHash);
      const transaction = this.redis
        .multi()
        .del(redisKey(tokenHash))
        .del(presenceRefreshRedisKey(tokenHash))
        .del(presenceLastSeenRedisKey(tokenHash));
      if (session) {
        transaction.zRem(
          userSessionsRedisKey(
            session.applicationId,
            session.rageAuthUserId
          ),
          tokenHash
        );
      }
      await runRedisCommand(
        this.redis,
        "revoke session",
        () => transaction.exec()
      );
      return;
    }
    this.sessions.delete(tokenHash);
    this.presenceChecks.delete(presenceRefreshRedisKey(tokenHash));
  }

  async revokeByHashForAdmin(input: {
    applicationId: string;
    tokenHash: string;
  }): Promise<StoredSession | null> {
    if (!/^[0-9a-f]{64}$/.test(input.tokenHash)) {
      return null;
    }
    const session = await this.readSession(input.tokenHash);
    if (
      !session ||
      session.applicationId !== input.applicationId ||
      session.rotationRecoveryOnly
    ) {
      return null;
    }
    if (this.redis) {
      await runRedisCommand(
        this.redis,
        "revoke session by admin",
        () => this.redis!.multi()
          .del(redisKey(input.tokenHash))
          .del(presenceRefreshRedisKey(input.tokenHash))
          .del(presenceLastSeenRedisKey(input.tokenHash))
          .zRem(
            userSessionsRedisKey(
              session.applicationId,
              session.rageAuthUserId
            ),
            input.tokenHash
          )
          .exec()
      );
    } else {
      this.sessions.delete(input.tokenHash);
      this.presenceChecks.delete(presenceRefreshRedisKey(input.tokenHash));
    }
    return session;
  }

  async revokeUserSessions(input: {
    applicationId: string;
    rageAuthUserId: string;
  }): Promise<StoredSession[]> {
    if (!this.redis) {
      const revoked: StoredSession[] = [];
      for (const [tokenHash, session] of this.sessions) {
        if (
          session.applicationId === input.applicationId &&
          session.rageAuthUserId === input.rageAuthUserId
        ) {
          revoked.push(session);
          this.sessions.delete(tokenHash);
          this.presenceChecks.delete(presenceRefreshRedisKey(tokenHash));
        }
      }
      return revoked;
    }

    const userIndex = userSessionsRedisKey(
      input.applicationId,
      input.rageAuthUserId
    );
    const serializedSessions = await runRedisCommand(
      this.redis,
      "revoke user sessions",
      () => this.redis!.eval(
        `
        local token_hashes = redis.call("ZRANGE", KEYS[1], 0, -1)
        if #token_hashes > tonumber(ARGV[2]) then
          return redis.error_reply("session index exceeds safety limit")
        end
        local sessions = {}
        for _, token_hash in ipairs(token_hashes) do
          local serialized = redis.call("GET", ARGV[1] .. token_hash)
          if serialized then
            table.insert(sessions, serialized)
          end
          redis.call("DEL", ARGV[1] .. token_hash)
          redis.call("DEL", ARGV[3] .. token_hash)
          redis.call("DEL", ARGV[4] .. token_hash)
        end
        redis.call("DEL", KEYS[1])
        redis.call("DEL", KEYS[2])
        return sessions
      `,
        {
          keys: [
            userIndex,
            userSessionSequenceRedisKey(
              input.applicationId,
              input.rageAuthUserId
            )
          ],
          arguments: [
            sessionRedisKeyPrefix(),
            (env.MAX_CONCURRENT_SESSIONS_PER_USER + 1).toString(),
            presenceRefreshRedisKeyPrefix(),
            presenceLastSeenRedisKeyPrefix()
          ]
        }
      )
    );
    if (!Array.isArray(serializedSessions)) {
      throw new Error("Redis returned an invalid session revocation result");
    }
    return serializedSessions
      .map((value) => (
        typeof value === "string" ? parseSession(value) : null
      ))
      .filter(
        (session): session is StoredSession =>
          session !== null &&
          session.applicationId === input.applicationId &&
          session.rageAuthUserId === input.rageAuthUserId
      );
  }

  getRageAuthSessionToken(session: StoredSession): string {
    return decryptString(
      session.encryptedRageAuthSessionToken,
      sessionSecretAad(session.tokenHash, "core-session")
    );
  }

  getSessionProofKey(session: StoredSession): Buffer {
    return decryptBuffer(
      session.encryptedSessionProofKey,
      sessionSecretAad(session.tokenHash, "proof-key")
    );
  }

  async consumeNonce(input: { session: StoredSession; nonce: string; ttlSeconds: number }): Promise<boolean> {
    const nonceHash = hashSecret(`${input.session.tokenHash}:${input.nonce}`);
    const key = nonceRedisKey(input.session.tokenHash, nonceHash);

    if (this.redis) {
      const stored = await runRedisCommand(
        this.redis,
        "consume session nonce",
        () => this.redis!.set(key, "1", {
          EX: input.ttlSeconds,
          NX: true
        })
      );
      return stored === "OK";
    }

    this.cleanupExpiredNonces();
    if (this.consumedNonces.has(key)) {
      return false;
    }
    this.consumedNonces.set(key, new Date(Date.now() + input.ttlSeconds * 1000));
    return true;
  }

  async consumeAdminNonce(nonce: string, ttlSeconds: number): Promise<boolean> {
    const nonceHash = hashSecret(`admin:${nonce}`);
    return this.consumeUniqueKey(adminNonceRedisKey(nonceHash), ttlSeconds);
  }

  async hasRecentPresenceCheck(session: StoredSession): Promise<boolean> {
    return (await this.getRecentPresenceState(session)).online;
  }

  async isSessionSnapshotCurrent(session: StoredSession): Promise<boolean> {
    validatePresenceCacheInput(session);
    return sessionSnapshotMatches(session, await this.readSession(session.tokenHash));
  }

  async recordSuccessfulPresenceCheck(
    session: StoredSession,
    ttlSeconds: number
  ): Promise<boolean> {
    if (
      !Number.isSafeInteger(ttlSeconds) ||
      ttlSeconds < 1 ||
      ttlSeconds > 300
    ) {
      throw new Error("Presence check cache duration is invalid");
    }
    validatePresenceCacheInput(session);
    const onlineKey = presenceRefreshRedisKey(session.tokenHash);
    const lastSeenKey = presenceLastSeenRedisKey(session.tokenHash);
    const now = Date.now();
    if (!isUsableSessionSnapshot(session, now)) return false;
    const lastSeenAt = new Date(now).toISOString();
    const recordTtlMs = session.expiresAt.getTime() - now;
    const onlineTtlMs = Math.min(ttlSeconds * 1000, recordTtlMs);
    if (this.redis) {
      const stored = await runRedisCommand(
        this.redis,
        "record successful presence check",
        // Revocation and rotation must not be able to interleave with the write.
        () => this.redis!.eval(
          `
          if redis.call("GET", KEYS[1]) ~= ARGV[1] then
            return 0
          end
          local ttl = redis.call("PTTL", KEYS[1])
          if ttl <= 0 then
            return 0
          end
          redis.call("SET", KEYS[2], ARGV[2], "PX", math.min(ttl, tonumber(ARGV[3])))
          redis.call("SET", KEYS[3], ARGV[2], "PX", math.min(ttl, tonumber(ARGV[4])))
          return 1
        `,
          {
            keys: [redisKey(session.tokenHash), onlineKey, lastSeenKey],
            arguments: [
              serializeSession(session), lastSeenAt, onlineTtlMs.toString(), recordTtlMs.toString()
            ]
          }
        )
      );
      return Number(stored) === 1 && isUsableSessionSnapshot(session, Date.now());
    }

    if (!sessionSnapshotMatches(session, this.sessions.get(session.tokenHash))) return false;
    this.cleanupExpiredPresenceChecks();
    this.presenceChecks.set(onlineKey, {
      lastSeenAt,
      onlineExpiresAt: now + onlineTtlMs,
      recordExpiresAt: now + recordTtlMs
    });
    return true;
  }

  private async getRecentPresenceState(
    session: StoredSession
  ): Promise<{ online: boolean; lastSeenAt: string | null }> {
    validatePresenceCacheInput(session);
    const onlineKey = presenceRefreshRedisKey(session.tokenHash);
    const lastSeenKey = presenceLastSeenRedisKey(session.tokenHash);
    const offline = { online: false, lastSeenAt: null };
    if (this.redis) {
      const [current, onlineValue, lastSeenValue] = await runRedisCommand(
        this.redis,
        "read successful presence check",
        () => this.redis!.mGet([redisKey(session.tokenHash), onlineKey, lastSeenKey])
      );
      if (current !== serializeSession(session) || !isUsableSessionSnapshot(session, Date.now())) {
        return offline;
      }
      const lastSeen = lastSeenValue ?? onlineValue;
      return {
        online: isCanonicalSessionTimestamp(onlineValue),
        lastSeenAt: isCanonicalSessionTimestamp(lastSeen) ? lastSeen : null
      };
    }

    if (!sessionSnapshotMatches(session, this.sessions.get(session.tokenHash))) return offline;
    this.cleanupExpiredPresenceChecks();
    const value = this.presenceChecks.get(onlineKey);
    return {
      online: Boolean(value && value.onlineExpiresAt > Date.now()),
      lastSeenAt: value?.lastSeenAt ?? null
    };
  }

  private cleanupExpiredPresenceChecks(): void {
    const now = Date.now();
    for (const [key, value] of this.presenceChecks) {
      if (value.recordExpiresAt <= now) {
        this.presenceChecks.delete(key);
      }
    }
  }

  async incrementRateLimit(input: {
    bucket: string;
    subject: string;
    windowMs: number;
  }): Promise<{ count: number; resetAt: number }> {
    if (
      !/^[a-z0-9_-]{1,48}$/.test(input.bucket) ||
      input.subject.length < 1 ||
      input.subject.length > 2048 ||
      !Number.isSafeInteger(input.windowMs) ||
      input.windowMs < 1000 ||
      input.windowMs > 3_600_000
    ) {
      throw new Error("Rate-limit input is invalid");
    }

    const subjectHash = hashSecret(
      `rate-limit:${input.bucket}:${input.subject}`
    );
    const key = rateLimitRedisKey(input.bucket, subjectHash);
    if (this.redis) {
      const result = await runRedisCommand(
        this.redis,
        "increment rate limit",
        () => this.redis!.eval(
          `
          local count = redis.call("INCR", KEYS[1])
          if count == 1 then
            redis.call("PEXPIRE", KEYS[1], ARGV[1])
          end
          return {count, redis.call("PTTL", KEYS[1])}
        `,
          {
            keys: [key],
            arguments: [input.windowMs.toString()]
          }
        )
      );
      if (!Array.isArray(result) || result.length !== 2) {
        throw new Error("Redis returned an invalid rate-limit result");
      }
      const count = Number(result[0]);
      const ttlMs = Number(result[1]);
      if (!Number.isSafeInteger(count) || count < 1) {
        throw new Error("Redis returned an invalid rate-limit count");
      }
      return {
        count,
        resetAt: Date.now() + (
          Number.isSafeInteger(ttlMs) && ttlMs > 0
            ? ttlMs
            : input.windowMs
        )
      };
    }

    const now = Date.now();
    this.cleanupExpiredRateLimits(now);
    const existing = this.rateLimits.get(key);
    if (existing && existing.resetAt > now) {
      existing.count += 1;
      return { ...existing };
    }
    const created = {
      count: 1,
      resetAt: now + input.windowMs
    };
    this.rateLimits.set(key, created);
    if (this.rateLimits.size > 10_000) {
      const oldest = this.rateLimits.keys().next().value as string | undefined;
      if (oldest) {
        this.rateLimits.delete(oldest);
      }
    }
    return { ...created };
  }

  async beginRotation(
    session: StoredSession,
    ttlSeconds = Math.min(
      env.SESSION_TTL_SECONDS,
      Math.max(30, Math.ceil((session.expiresAt.getTime() - Date.now()) / 1000))
    )
  ): Promise<RotationLease | null> {
    if (
      !Number.isSafeInteger(ttlSeconds) ||
      ttlSeconds < 1 ||
      ttlSeconds > env.SESSION_TTL_SECONDS
    ) {
      throw new Error("Session rotation lease duration is invalid");
    }
    const key = rotationRedisKey(session.tokenHash);
    const owner = randomToken(24);
    if (this.redis) {
      const stored = await runRedisCommand(
        this.redis,
        "reserve session rotation",
        () => this.redis!.set(key, owner, {
          EX: ttlSeconds,
          NX: true
        })
      );
      return stored === "OK" ? { owner } : null;
    }

    this.cleanupExpiredRotationLocks();
    if (this.rotationLocks.has(key)) {
      return null;
    }
    this.rotationLocks.set(key, {
      owner,
      expiresAt: new Date(Date.now() + ttlSeconds * 1000)
    });
    return { owner };
  }

  async releaseRotation(
    session: StoredSession,
    lease: RotationLease
  ): Promise<boolean> {
    if (!/^[A-Za-z0-9_-]{32}$/.test(lease.owner)) {
      return false;
    }
    const key = rotationRedisKey(session.tokenHash);
    if (this.redis) {
      const released = await runRedisCommand(
        this.redis,
        "release session rotation",
        () => this.redis!.eval(
          `
          if redis.call("GET", KEYS[1]) == ARGV[1] then
            return redis.call("DEL", KEYS[1])
          end
          return 0
        `,
          {
            keys: [key],
            arguments: [lease.owner]
          }
        )
      );
      return Number(released) === 1;
    }
    this.cleanupExpiredRotationLocks();
    const current = this.rotationLocks.get(key);
    if (!current || current.owner !== lease.owner) {
      return false;
    }
    this.rotationLocks.delete(key);
    return true;
  }

  private async consumeUniqueKey(key: string, ttlSeconds: number): Promise<boolean> {
    if (this.redis) {
      const stored = await runRedisCommand(
        this.redis,
        "reserve unique key",
        () => this.redis!.set(key, "1", {
          EX: ttlSeconds,
          NX: true
        })
      );
      return stored === "OK";
    }

    this.cleanupExpiredNonces();
    if (this.consumedNonces.has(key)) {
      return false;
    }
    this.consumedNonces.set(key, new Date(Date.now() + ttlSeconds * 1000));
    return true;
  }

  private cleanupExpired(): void {
    const now = new Date();
    for (const [tokenHash, session] of this.sessions) {
      if (session.revoked || session.expiresAt <= now) {
        this.sessions.delete(tokenHash);
      }
    }
    for (const [key, result] of this.rotationResults) {
      const expiresAt = new Date(result.expiresAt);
      if (
        Number.isNaN(expiresAt.getTime()) ||
        expiresAt <= now
      ) {
        this.rotationResults.delete(key);
      }
    }
  }

  private cleanupExpiredNonces(): void {
    const now = new Date();
    for (const [key, expiresAt] of this.consumedNonces) {
      if (expiresAt <= now) {
        this.consumedNonces.delete(key);
      }
    }
  }

  private cleanupExpiredRateLimits(now: number): void {
    for (const [key, record] of this.rateLimits) {
      if (record.resetAt <= now) {
        this.rateLimits.delete(key);
      }
    }
  }

  private cleanupExpiredRotationLocks(): void {
    const now = new Date();
    for (const [key, record] of this.rotationLocks) {
      if (record.expiresAt <= now) {
        this.rotationLocks.delete(key);
      }
    }
  }

  private async readSession(tokenHash: string): Promise<StoredSession | null> {
    if (!this.redis) {
      return this.sessions.get(tokenHash) ?? null;
    }
    const value = await runRedisCommand(
      this.redis,
      "read session",
      () => this.redis!.get(redisKey(tokenHash))
    );
    const session = value ? parseSession(value) : null;
    return session?.tokenHash === tokenHash ? session : null;
  }
}

function redisKey(tokenHash: string): string {
  return `${sessionRedisKeyPrefix()}${tokenHash}`;
}

function sessionRedisKeyPrefix(): string {
  return "rageauth:loader-gateway:session:";
}

function sessionCreateResultRedisKey(tokenHash: string): string {
  return `rageauth:loader-gateway:session-create-result:${tokenHash}`;
}

function sessionReplaceResultRedisKey(
  oldTokenHash: string,
  newTokenHash: string
): string {
  return `rageauth:loader-gateway:session-replace-result:${hashSecret(
    `${oldTokenHash}:${newTokenHash}`
  )}`;
}

function rotationResultRedisKey(
  oldTokenHash: string,
  rotationId: string
): string {
  return `rageauth:loader-gateway:rotation-result:${hashSecret(
    `${oldTokenHash}:${rotationId}`
  )}`;
}

function rotationResultMemoryKey(
  oldTokenHash: string,
  rotationId: string
): string {
  return rotationResultRedisKey(oldTokenHash, rotationId);
}

function rotationResultSecretAad(
  oldTokenHash: string,
  rotationId: string
): string {
  return `rageauth-session-rotation-result-v1\n${oldTokenHash}\n${rotationId}`;
}

function nonceRedisKey(tokenHash: string, nonceHash: string): string {
  return `rageauth:loader-gateway:nonce:${tokenHash}:${nonceHash}`;
}

function adminNonceRedisKey(nonceHash: string): string {
  return `rageauth:loader-gateway:admin-nonce:${nonceHash}`;
}

function rotationRedisKey(tokenHash: string): string {
  return `rageauth:loader-gateway:rotation:${tokenHash}`;
}

function presenceRefreshRedisKey(tokenHash: string): string {
  return `${presenceRefreshRedisKeyPrefix()}${tokenHash}`;
}

function presenceRefreshRedisKeyPrefix(): string {
  return "rageauth:loader-gateway:presence-refresh:";
}

function presenceLastSeenRedisKey(tokenHash: string): string {
  return `${presenceLastSeenRedisKeyPrefix()}${tokenHash}`;
}

function presenceLastSeenRedisKeyPrefix(): string {
  return "rageauth:loader-gateway:presence-last-seen:";
}

function validatePresenceCacheInput(session: StoredSession): void {
  if (!/^[0-9a-f]{64}$/.test(session.tokenHash)) {
    throw new Error("Presence check cache input is invalid");
  }
}

function isUsableSessionSnapshot(session: StoredSession, now: number): boolean {
  return !session.revoked && !session.rotationRecoveryOnly &&
    session.expiresAt.getTime() > now && isRequiredAttestationStateValid(session);
}

function sessionSnapshotMatches(
  expected: StoredSession,
  current: StoredSession | null | undefined
): boolean {
  return Boolean(current && isUsableSessionSnapshot(current, Date.now()) &&
    serializeSession(expected) === serializeSession(current));
}

function rateLimitRedisKey(bucket: string, subjectHash: string): string {
  return `rageauth:loader-gateway:rate-limit:${bucket}:${subjectHash}`;
}

function userSessionsRedisKey(
  applicationId: string | undefined,
  rageAuthUserId: string
): string {
  return `rageauth:loader-gateway:user-sessions-v2:${hashSecret(
    `${applicationId ?? "legacy"}:${rageAuthUserId}`
  )}`;
}

function userSessionSequenceRedisKey(
  applicationId: string | undefined,
  rageAuthUserId: string
): string {
  return `${userSessionsRedisKey(applicationId, rageAuthUserId)}:sequence`;
}

function sessionStorageTtlSeconds(session: StoredSession): number {
  return Math.max(1, Math.ceil((session.expiresAt.getTime() - Date.now()) / 1000));
}

function serializeSession(session: StoredSession): string {
  return sealJson("stored-session-v2", {
    ...session,
    createdAt: session.createdAt.toISOString(),
    absoluteExpiresAt: session.absoluteExpiresAt?.toISOString(),
    expiresAt: session.expiresAt.toISOString()
  });
}

function parseSession(value: string): StoredSession | null {
  try {
    const parsed = openSealedJson<unknown>("stored-session-v2", value);
    if (
      !isStorageRecord(parsed) ||
      !hasExpectedStorageKeys(
        parsed,
        [
          "createdAt",
          "encryptedRageAuthSessionToken",
          "encryptedSessionProofKey",
          "expiresAt",
          "gpuHwidHash",
          "hwidHash",
          "ipAddress",
          "legacyGpuFingerprint",
          "loaderVersion",
          "rageAuthUserId",
          "revoked",
          "sessionBinding",
          "tokenHash"
        ],
        [
          "applicationId",
          "absoluteExpiresAt",
          "deviceKeyId",
          "deviceAttestationAssurance",
          "deviceAttestationPolicyId",
          "deviceAttestationPolicyRevision",
          "deviceAttestationVerdictId",
          "deviceAttestationVerifiedAt",
          "deviceSnapshotDigest",
          "protocolVersion",
          "rotationRecoveryOnly"
        ]
      ) ||
      typeof parsed.tokenHash !== "string" ||
      !/^[0-9a-f]{64}$/.test(parsed.tokenHash) ||
      typeof parsed.sessionBinding !== "string" ||
      !/^[0-9a-f]{64}$/.test(parsed.sessionBinding) ||
      typeof parsed.hwidHash !== "string" ||
      !/^[0-9a-f]{64}$/.test(parsed.hwidHash) ||
      typeof parsed.gpuHwidHash !== "string" ||
      !/^[0-9a-f]{64}$/.test(parsed.gpuHwidHash) ||
      !isBoundedStorageString(parsed.rageAuthUserId, 1, 256) ||
      !isBoundedStorageString(parsed.loaderVersion, 1, 64) ||
      !isBoundedStorageString(parsed.ipAddress, 1, 128) ||
      !isBoundedStorageString(
        parsed.encryptedRageAuthSessionToken,
        16,
        16 * 1024
      ) ||
      !isBoundedStorageString(
        parsed.encryptedSessionProofKey,
        16,
        16 * 1024
      ) ||
      typeof parsed.revoked !== "boolean" ||
      typeof parsed.legacyGpuFingerprint !== "boolean" ||
      (
        parsed.rotationRecoveryOnly !== undefined &&
        typeof parsed.rotationRecoveryOnly !== "boolean"
      ) ||
      (
        parsed.rotationRecoveryOnly === true &&
        parsed.protocolVersion !== 2
      ) ||
      (
        parsed.protocolVersion !== undefined &&
        parsed.protocolVersion !== 1 &&
        parsed.protocolVersion !== 2
      ) ||
      (
        parsed.applicationId !== undefined &&
        (
          typeof parsed.applicationId !== "string" ||
          !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
            parsed.applicationId
          )
        )
      ) ||
      (
        parsed.deviceSnapshotDigest !== undefined &&
        (
          typeof parsed.deviceSnapshotDigest !== "string" ||
          !/^dev2_[0-9a-f]{64}$/.test(parsed.deviceSnapshotDigest)
        )
      ) ||
      (
        parsed.deviceKeyId !== undefined &&
        (
          typeof parsed.deviceKeyId !== "string" ||
          !/^[0-9a-f]{64}$/.test(parsed.deviceKeyId)
        )
      ) ||
      (
        parsed.deviceAttestationAssurance !== undefined &&
        parsed.deviceAttestationAssurance !== "disabled" &&
        parsed.deviceAttestationAssurance !== "unverified" &&
        parsed.deviceAttestationAssurance !== "tpm2" &&
        parsed.deviceAttestationAssurance !== "vbs"
      ) ||
      (
        parsed.deviceAttestationPolicyId !== undefined &&
        (
          typeof parsed.deviceAttestationPolicyId !== "string" ||
          !/^[a-z0-9][a-z0-9._-]{2,63}$/.test(
            parsed.deviceAttestationPolicyId
          )
        )
      ) ||
      (
        parsed.deviceAttestationPolicyRevision !== undefined &&
        (
          !Number.isSafeInteger(
            parsed.deviceAttestationPolicyRevision
          ) ||
          (parsed.deviceAttestationPolicyRevision as number) < 1 ||
          (parsed.deviceAttestationPolicyRevision as number) >
            1_000_000
        )
      ) ||
      (
        parsed.deviceAttestationVerdictId !== undefined &&
        (
          typeof parsed.deviceAttestationVerdictId !== "string" ||
          !/^[A-Za-z0-9_-]{16,128}$/.test(
            parsed.deviceAttestationVerdictId
          )
        )
      ) ||
      (
        parsed.deviceAttestationVerifiedAt !== undefined &&
        (
          !Number.isSafeInteger(parsed.deviceAttestationVerifiedAt) ||
          (parsed.deviceAttestationVerifiedAt as number) < 0 ||
          (parsed.deviceAttestationVerifiedAt as number) >
            9_999_999_999
        )
      ) ||
      (
        parsed.protocolVersion === 2 &&
        (
          !parsed.applicationId ||
          !parsed.deviceSnapshotDigest ||
          !parsed.deviceKeyId ||
          parsed.legacyGpuFingerprint ||
          (
            parsed.rotationRecoveryOnly === true &&
            parsed.revoked
          )
        )
      )
    ) {
      return null;
    }
    const createdAt = parseCanonicalStorageDate(parsed.createdAt);
    const expiresAt = parseCanonicalStorageDate(parsed.expiresAt);
    const absoluteExpiresAt = parseCanonicalStorageDate(parsed.absoluteExpiresAt);
    if (
      !createdAt ||
      !expiresAt ||
      createdAt.getTime() > Date.now() + 30_000 ||
      expiresAt <= createdAt ||
      (parsed.absoluteExpiresAt !== undefined && (!absoluteExpiresAt || expiresAt > absoluteExpiresAt)) ||
      expiresAt.getTime() - createdAt.getTime() >
        (env.SESSION_TTL_SECONDS + 1) * 1000
    ) {
      return null;
    }
    return {
      tokenHash: parsed.tokenHash,
      sessionBinding: parsed.sessionBinding,
      rageAuthUserId: parsed.rageAuthUserId,
      hwidHash: parsed.hwidHash,
      gpuHwidHash: parsed.gpuHwidHash,
      encryptedRageAuthSessionToken: parsed.encryptedRageAuthSessionToken,
      encryptedSessionProofKey: parsed.encryptedSessionProofKey,
      loaderVersion: parsed.loaderVersion,
      ipAddress: parsed.ipAddress,
      revoked: parsed.revoked,
      legacyGpuFingerprint: parsed.legacyGpuFingerprint === true,
      createdAt,
      expiresAt,
      absoluteExpiresAt: absoluteExpiresAt ?? undefined,
      rotationRecoveryOnly: parsed.rotationRecoveryOnly as boolean | undefined,
      protocolVersion: parsed.protocolVersion as number | undefined,
      applicationId: parsed.applicationId as string | undefined,
      deviceSnapshotDigest:
        parsed.deviceSnapshotDigest as string | undefined,
      deviceKeyId: parsed.deviceKeyId as string | undefined,
      deviceAttestationAssurance:
        parsed.deviceAttestationAssurance as
          | StoredSession["deviceAttestationAssurance"]
          | undefined,
      deviceAttestationPolicyId:
        parsed.deviceAttestationPolicyId as string | undefined,
      deviceAttestationPolicyRevision:
        parsed.deviceAttestationPolicyRevision as number | undefined,
      deviceAttestationVerdictId:
        parsed.deviceAttestationVerdictId as string | undefined,
      deviceAttestationVerifiedAt:
        parsed.deviceAttestationVerifiedAt as number | undefined
    };
  } catch {
    return null;
  }
}

function isRequiredAttestationStateValid(
  session: StoredSession
): boolean {
  if (
    session.protocolVersion !== 2 ||
    env.V2_DEVICE_ATTESTATION_MODE !== "required"
  ) {
    return true;
  }
  const now = Math.floor(Date.now() / 1000);
  return (
    (
      session.deviceAttestationAssurance === "tpm2" ||
      session.deviceAttestationAssurance === "vbs"
    ) &&
    session.deviceAttestationPolicyId ===
      env.V2_ATTESTATION_POLICY_ID &&
    Number.isSafeInteger(
      session.deviceAttestationPolicyRevision
    ) &&
    session.deviceAttestationPolicyRevision! >=
      env.V2_ATTESTATION_MIN_POLICY_REVISION &&
    typeof session.deviceAttestationVerdictId === "string" &&
    /^[A-Za-z0-9_-]{16,128}$/.test(
      session.deviceAttestationVerdictId
    ) &&
    Number.isSafeInteger(session.deviceAttestationVerifiedAt) &&
    session.deviceAttestationVerifiedAt! <= now + 5 &&
    now - session.deviceAttestationVerifiedAt! <=
      env.V2_ATTESTATION_SESSION_MAX_AGE_SECONDS
  );
}

function parseEvictedSessions(
  result: unknown[],
  createdSession: StoredSession
): StoredSession[] {
  if (
    result.length < 1 ||
    result.length > 51
  ) {
    throw new Error("Redis returned an invalid session mutation result");
  }
  const evictedSessions: StoredSession[] = [];
  const seenTokenHashes = new Set<string>();
  for (const serialized of result.slice(1)) {
    if (typeof serialized !== "string") {
      throw new Error("Redis returned an invalid evicted session");
    }
    const session = parseSession(serialized);
    if (
      !session ||
      session.tokenHash === createdSession.tokenHash ||
      session.rageAuthUserId !== createdSession.rageAuthUserId ||
      session.applicationId !== createdSession.applicationId ||
      seenTokenHashes.has(session.tokenHash)
    ) {
      throw new Error("Redis returned an invalid evicted session");
    }
    seenTokenHashes.add(session.tokenHash);
    evictedSessions.push(session);
  }
  return evictedSessions;
}

function parseRotationResult(
  value: string,
  oldSession: StoredSession,
  rotationId: string,
  requestDigest: string
): StoredRotationResult | null {
  try {
    const parsed = openSealedJson<unknown>(
      "v2-session-rotation-result",
      value
    );
    if (
      !isStorageRecord(parsed) ||
      !hasExpectedStorageKeys(
        parsed,
        [
          "applicationId",
          "deviceKeyId",
          "encryptedGrant",
          "expiresAt",
          "issuedAt",
          "newSessionHash",
          "oldSessionHash",
          "rageAuthUserId",
          "requestDigest",
          "rotationId"
        ],
        []
      ) ||
      typeof parsed.oldSessionHash !== "string" ||
      !timingSafeEqualHex(
        parsed.oldSessionHash,
        oldSession.tokenHash
      ) ||
      typeof parsed.newSessionHash !== "string" ||
      !/^[0-9a-f]{64}$/.test(parsed.newSessionHash) ||
      parsed.newSessionHash === parsed.oldSessionHash ||
      parsed.applicationId !== oldSession.applicationId ||
      parsed.rageAuthUserId !== oldSession.rageAuthUserId ||
      parsed.deviceKeyId !== oldSession.deviceKeyId ||
      parsed.rotationId !== rotationId ||
      typeof parsed.requestDigest !== "string" ||
      !timingSafeEqualHex(parsed.requestDigest, requestDigest) ||
      !isBoundedStorageString(
        parsed.encryptedGrant,
        16,
        128 * 1024
      )
    ) {
      return null;
    }
    const issuedAt = parseCanonicalStorageDate(parsed.issuedAt);
    const expiresAt = parseCanonicalStorageDate(parsed.expiresAt);
    const now = Date.now();
    if (
      !issuedAt ||
      !expiresAt ||
      issuedAt.getTime() > now + 30_000 ||
      expiresAt.getTime() <= now ||
      expiresAt <= issuedAt ||
      expiresAt.getTime() - issuedAt.getTime() >
        (env.V2_SESSION_ROTATION_RECOVERY_TTL_SECONDS + 5) * 1000
    ) {
      return null;
    }
    return {
      oldSessionHash: parsed.oldSessionHash,
      newSessionHash: parsed.newSessionHash,
      applicationId: parsed.applicationId as string,
      rageAuthUserId: parsed.rageAuthUserId as string,
      deviceKeyId: parsed.deviceKeyId as string,
      rotationId: parsed.rotationId as string,
      requestDigest: parsed.requestDigest as string,
      encryptedGrant: parsed.encryptedGrant as string,
      issuedAt: parsed.issuedAt as string,
      expiresAt: parsed.expiresAt as string
    };
  } catch {
    return null;
  }
}

function isBoundedStorageString(
  value: unknown,
  minLength: number,
  maxLength: number
): value is string {
  return (
    typeof value === "string" &&
    value.length >= minLength &&
    value.length <= maxLength &&
    !/[\u0000-\u001f\u007f]/.test(value)
  );
}

function adminSessionView(
  session: StoredSession,
  presence: { online: boolean; lastSeenAt: string | null }
): AdminSessionView {
  if (!session.applicationId) {
    throw new Error("V2 admin session is missing its application identity");
  }
  return {
    session_id: session.tokenHash,
    application_id: session.applicationId,
    user_id: session.rageAuthUserId,
    online: presence.online,
    last_seen_at: presence.lastSeenAt,
    ip_address: session.ipAddress,
    loader_version: session.loaderVersion,
    protocol_version: session.protocolVersion ?? null,
    hardware_id_hash: session.hwidHash,
    gpu_hardware_id_hash: session.gpuHwidHash,
    legacy_gpu_fingerprint: session.legacyGpuFingerprint,
    device_snapshot_digest: session.deviceSnapshotDigest ?? null,
    device_key_id: session.deviceKeyId ?? null,
    device_attestation: {
      assurance: session.deviceAttestationAssurance ?? null,
      policy_id: session.deviceAttestationPolicyId ?? null,
      policy_revision: session.deviceAttestationPolicyRevision ?? null,
      verdict_id: session.deviceAttestationVerdictId ?? null,
      verified_at: session.deviceAttestationVerifiedAt ?? null
    },
    created_at: session.createdAt.toISOString(),
    expires_at: session.expiresAt.toISOString()
  };
}

function isCanonicalSessionTimestamp(value: unknown): value is string {
  return parseCanonicalStorageDate(value) !== null;
}

function isStorageRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function hasExpectedStorageKeys(
  value: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[]
): boolean {
  const keys = Object.keys(value);
  const allowed = new Set([...required, ...optional]);
  return (
    required.every((key) => Object.prototype.hasOwnProperty.call(value, key)) &&
    keys.every((key) => allowed.has(key))
  );
}

function parseCanonicalStorageDate(value: unknown): Date | null {
  if (typeof value !== "string") {
    return null;
  }
  const parsed = new Date(value);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString() === value
    ? parsed
    : null;
}

function isValidEncodedProofKey(value: Buffer): boolean {
  if (value.length < 43 || value.length > 128) {
    return false;
  }
  for (const byte of value) {
    const isUppercase = byte >= 0x41 && byte <= 0x5a;
    const isLowercase = byte >= 0x61 && byte <= 0x7a;
    const isDigit = byte >= 0x30 && byte <= 0x39;
    if (!isUppercase && !isLowercase && !isDigit && byte !== 0x2d && byte !== 0x5f) {
      return false;
    }
  }
  return true;
}

function isLegacyGpuFingerprint(value: string): boolean {
  return /^gpu_[0-9a-f]{64}$/.test(value);
}

function sessionSecretAad(
  tokenHash: string,
  purpose: "core-session" | "proof-key"
): string {
  return `rageauth-session-v2\n${tokenHash}\n${purpose}`;
}
