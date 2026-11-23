import { env } from "../config/env.js";
import type { StoredSession } from "../types/session.js";
import type {
  MaintenanceRestartCommandRecord,
  MaintenanceRestartCommandView,
  MaintenanceRestartState
} from "../types/maintenanceRestart.js";
import {
  hashSecret,
  openSealedJson,
  randomToken,
  sealJson
} from "../utils/crypto.js";
import {
  closeRedisClient,
  createHardenedRedisClient,
  type HardenedRedisClient,
  redisHealthCheck,
  runRedisCommand,
  scanRedisKeys
} from "../utils/redis.js";
import { isSafeDisplayText } from "../utils/displayText.js";

const RECORD_CONTEXT = "v2-maintenance-restart-command";
const COMMAND_ID_PATTERN = /^[A-Za-z0-9_-]{32}$/;
const USER_ID_PATTERN = /^[0-9A-Za-z._:-]{1,128}$/;
const ACTIVE_PREFIX = "rageauth:v2:maintenance-restart:active:";
const COMMAND_PREFIX = "rageauth:v2:maintenance-restart:command:";
const STATE_PREFIX = "rageauth:v2:maintenance-restart:state:";
const RETENTION_GRACE_SECONDS = 3_600;

type MutableCommandState = {
  state: MaintenanceRestartState;
  claimedDeviceKeyId?: string;
  deliveredAt?: string;
  decidedAt?: string;
  resultAt?: string;
};

type MemoryRecord = {
  record: MaintenanceRestartCommandRecord;
  mutable: MutableCommandState;
  expiresAt: number;
};

export type MaintenanceRestartDelivery = {
  command: MaintenanceRestartCommandRecord;
  firstDelivery: boolean;
};

export type MaintenanceRestartTransition = {
  ok: boolean;
  state?: MaintenanceRestartState;
};

export class MaintenanceRestartService {
  private readonly records = new Map<string, MemoryRecord>();
  private readonly activeByUser = new Map<string, string>();
  private readonly redis: HardenedRedisClient | null;

  constructor() {
    this.redis = env.REDIS_URL
      ? createHardenedRedisClient({
          url: env.REDIS_URL,
          label: "V2 maintenance restart"
        })
      : null;
  }

  async connect(): Promise<void> {
    if (this.redis && !this.redis.isOpen) {
      await this.redis.connect();
    }
  }

  async disconnect(): Promise<void> {
    await closeRedisClient(this.redis);
    this.records.clear();
    this.activeByUser.clear();
  }

  async healthCheck(): Promise<boolean> {
    return redisHealthCheck(this.redis);
  }

  async create(input: {
    applicationId: string;
    rageAuthUserId: string;
    title: string;
    message: string;
    countdownSeconds: number;
    expiresInSeconds: number;
  }): Promise<MaintenanceRestartCommandView | null> {
    assertCreateInput(input);
    this.cleanupExpiredMemory();
    const activeKey = activeRedisKey(
      input.applicationId,
      input.rageAuthUserId
    );
    const now = new Date();
    const expiresAt = new Date(
      now.getTime() + input.expiresInSeconds * 1_000
    );
    const ttlSeconds =
      input.expiresInSeconds + RETENTION_GRACE_SECONDS;

    for (let attempt = 0; attempt < 3; attempt += 1) {
      const commandId = randomToken(24);
      const record: MaintenanceRestartCommandRecord = {
        version: 1,
        commandId,
        applicationId: input.applicationId,
        rageAuthUserId: input.rageAuthUserId,
        title: input.title.trim(),
        message: input.message.trim(),
        countdownSeconds: input.countdownSeconds,
        createdAt: now.toISOString(),
        expiresAt: expiresAt.toISOString()
      };
      const mutable: MutableCommandState = { state: "pending" };

      if (this.redis) {
        const created = await runRedisCommand(
          this.redis,
          "create v2 maintenance restart command",
          () => this.redis!.eval(
            `
            if redis.call("EXISTS", KEYS[1]) == 1 then
              return -1
            end
            if redis.call("EXISTS", KEYS[2]) == 1 then
              return 0
            end
            redis.call("SET", KEYS[1], ARGV[1], "EX", ARGV[3], "NX")
            redis.call("SET", KEYS[2], ARGV[2], "EX", ARGV[3], "NX")
            redis.call("HSET", KEYS[3], "state", "pending")
            redis.call("EXPIRE", KEYS[3], ARGV[3])
            return 1
            `,
            {
              keys: [
                activeKey,
                commandRedisKey(commandId),
                stateRedisKey(commandId)
              ],
              arguments: [
                commandId,
                serializeRecord(record),
                ttlSeconds.toString()
              ]
            }
          )
        );
        if (Number(created) === -1) {
          return null;
        }
        if (Number(created) === 1) {
          return viewFrom(record, mutable);
        }
        continue;
      }

      if (this.activeByUser.has(activeKey)) {
        return null;
      }
      if (this.records.has(commandId)) {
        continue;
      }
      this.records.set(commandId, {
        record,
        mutable,
        expiresAt: expiresAt.getTime() + RETENTION_GRACE_SECONDS * 1_000
      });
      this.activeByUser.set(activeKey, commandId);
      return viewFrom(record, mutable);
    }
    throw new Error("Unable to reserve a unique maintenance restart command");
  }

  async deliverToSession(
    session: StoredSession
  ): Promise<MaintenanceRestartDelivery | null> {
    assertV2Session(session);
    this.cleanupExpiredMemory();
    const activeKey = activeRedisKey(
      session.applicationId!,
      session.rageAuthUserId
    );
    const commandId = this.redis
      ? await runRedisCommand(
          this.redis,
          "read active v2 maintenance restart command",
          () => this.redis!.get(activeKey)
        )
      : this.activeByUser.get(activeKey);
    if (!commandId || !COMMAND_ID_PATTERN.test(commandId)) {
      return null;
    }
    const record = await this.readRecord(commandId);
    if (
      !record ||
      record.applicationId !== session.applicationId ||
      record.rageAuthUserId !== session.rageAuthUserId ||
      new Date(record.expiresAt).getTime() <= Date.now()
    ) {
      if (record) {
        await this.markExpired(record, commandId);
      } else {
        await this.expireActive(activeKey, commandId);
      }
      return null;
    }

    const deliveredAt = new Date().toISOString();
    if (this.redis) {
      const result = await runRedisCommand(
        this.redis,
        "claim v2 maintenance restart command",
        () => this.redis!.eval(
          `
          local state = redis.call("HGET", KEYS[1], "state")
          if state ~= "pending" and state ~= "delivered" then
            return -1
          end
          local claimed = redis.call("HGET", KEYS[1], "claimed_device_key_id")
          if claimed and claimed ~= ARGV[1] then
            return -2
          end
          local first = 0
          if not claimed then
            redis.call("HSET", KEYS[1], "claimed_device_key_id", ARGV[1])
          end
          if state == "pending" then
            first = 1
            redis.call("HSET", KEYS[1], "state", "delivered")
            redis.call("HSET", KEYS[1], "delivered_at", ARGV[2])
          end
          return first
          `,
          {
            keys: [stateRedisKey(commandId)],
            arguments: [session.deviceKeyId!, deliveredAt]
          }
        )
      );
      if (Number(result) < 0) {
        return null;
      }
      return {
        command: record,
        firstDelivery: Number(result) === 1
      };
    }

    const memory = this.records.get(commandId);
    if (
      !memory ||
      (
        memory.mutable.state !== "pending" &&
        memory.mutable.state !== "delivered"
      ) ||
      (
        memory.mutable.claimedDeviceKeyId !== undefined &&
        memory.mutable.claimedDeviceKeyId !== session.deviceKeyId
      )
    ) {
      return null;
    }
    const firstDelivery = memory.mutable.state === "pending";
    memory.mutable.claimedDeviceKeyId = session.deviceKeyId;
    if (firstDelivery) {
      memory.mutable.state = "delivered";
      memory.mutable.deliveredAt = deliveredAt;
    }
    return { command: memory.record, firstDelivery };
  }

  async decide(input: {
    session: StoredSession;
    commandId: string;
    decision: "accepted" | "declined";
  }): Promise<MaintenanceRestartTransition> {
    assertV2Session(input.session);
    assertCommandId(input.commandId);
    const record = await this.readRecord(input.commandId);
    if (!record || !recordMatchesSession(record, input.session)) {
      return { ok: false };
    }
    if (new Date(record.expiresAt).getTime() <= Date.now()) {
      await this.markExpired(record, input.commandId);
      return { ok: false };
    }

    const decidedAt = new Date().toISOString();
    const activeKey = activeRedisKey(
      record.applicationId,
      record.rageAuthUserId
    );
    if (this.redis) {
      const result = await runRedisCommand(
        this.redis,
        "decide v2 maintenance restart command",
        () => this.redis!.eval(
          `
          local state = redis.call("HGET", KEYS[1], "state")
          local claimed = redis.call("HGET", KEYS[1], "claimed_device_key_id")
          if claimed ~= ARGV[1] then
            return -2
          end
          if state == ARGV[2] then
            return 1
          end
          if state ~= "pending" and state ~= "delivered" then
            return -1
          end
          redis.call("HSET", KEYS[1], "state", ARGV[2])
          redis.call("HSET", KEYS[1], "decided_at", ARGV[3])
          if redis.call("GET", KEYS[2]) == ARGV[4] then
            redis.call("DEL", KEYS[2])
          end
          return 1
          `,
          {
            keys: [stateRedisKey(input.commandId), activeKey],
            arguments: [
              input.session.deviceKeyId!,
              input.decision,
              decidedAt,
              input.commandId
            ]
          }
        )
      );
      return Number(result) === 1
        ? { ok: true, state: input.decision }
        : { ok: false };
    }

    this.cleanupExpiredMemory();
    const memory = this.records.get(input.commandId);
    if (
      !memory ||
      memory.mutable.claimedDeviceKeyId !== input.session.deviceKeyId
    ) {
      return { ok: false };
    }
    if (memory.mutable.state === input.decision) {
      return { ok: true, state: input.decision };
    }
    if (
      memory.mutable.state !== "pending" &&
      memory.mutable.state !== "delivered"
    ) {
      return { ok: false };
    }
    memory.mutable.state = input.decision;
    memory.mutable.decidedAt = decidedAt;
    if (this.activeByUser.get(activeKey) === input.commandId) {
      this.activeByUser.delete(activeKey);
    }
    return { ok: true, state: input.decision };
  }

  async reportResult(input: {
    session: StoredSession;
    commandId: string;
    result: "scheduled" | "failed";
  }): Promise<MaintenanceRestartTransition> {
    assertV2Session(input.session);
    assertCommandId(input.commandId);
    const record = await this.readRecord(input.commandId);
    if (!record || !recordMatchesSession(record, input.session)) {
      return { ok: false };
    }
    const resultAt = new Date().toISOString();
    if (this.redis) {
      const result = await runRedisCommand(
        this.redis,
        "report v2 maintenance restart result",
        () => this.redis!.eval(
          `
          local state = redis.call("HGET", KEYS[1], "state")
          local claimed = redis.call("HGET", KEYS[1], "claimed_device_key_id")
          if claimed ~= ARGV[1] then
            return -2
          end
          if state == ARGV[2] then
            return 1
          end
          if state ~= "accepted" then
            return -1
          end
          redis.call("HSET", KEYS[1], "state", ARGV[2])
          redis.call("HSET", KEYS[1], "result_at", ARGV[3])
          return 1
          `,
          {
            keys: [stateRedisKey(input.commandId)],
            arguments: [
              input.session.deviceKeyId!,
              input.result,
              resultAt
            ]
          }
        )
      );
      return Number(result) === 1
        ? { ok: true, state: input.result }
        : { ok: false };
    }

    this.cleanupExpiredMemory();
    const memory = this.records.get(input.commandId);
    if (
      !memory ||
      memory.mutable.claimedDeviceKeyId !== input.session.deviceKeyId
    ) {
      return { ok: false };
    }
    if (memory.mutable.state === input.result) {
      return { ok: true, state: input.result };
    }
    if (memory.mutable.state !== "accepted") {
      return { ok: false };
    }
    memory.mutable.state = input.result;
    memory.mutable.resultAt = resultAt;
    return { ok: true, state: input.result };
  }

  async get(commandId: string): Promise<MaintenanceRestartCommandView | null> {
    assertCommandId(commandId);
    const record = await this.readRecord(commandId);
    if (!record) {
      return null;
    }
    let mutable = await this.readMutableState(commandId);
    if (!mutable) {
      return null;
    }
    if (
      new Date(record.expiresAt).getTime() <= Date.now() &&
      (
        mutable.state === "pending" ||
        mutable.state === "delivered"
      )
    ) {
      await this.markExpired(record, commandId);
      mutable = await this.readMutableState(commandId);
      if (!mutable) {
        return null;
      }
    }
    return viewFrom(record, mutable);
  }

  async list(input: {
    applicationId: string;
    limit?: number;
  }): Promise<MaintenanceRestartCommandView[]> {
    const limit = Math.min(Math.max(input.limit ?? 100, 1), 500);
    const commandIds: string[] = [];
    if (this.redis) {
      const keys = await scanRedisKeys(this.redis, {
        label: "scan maintenance restart commands for admin",
        pattern: `${COMMAND_PREFIX}*`,
        maxKeys: 10_000
      });
      for (const key of keys) {
        const serialized = await runRedisCommand(
          this.redis,
          "read maintenance restart command for admin",
          () => this.redis!.get(key)
        );
        const record = serialized ? parseRecord(serialized) : null;
        if (record?.applicationId === input.applicationId) {
          commandIds.push(record.commandId);
        }
      }
    } else {
      this.cleanupExpiredMemory();
      for (const value of this.records.values()) {
        if (value.record.applicationId === input.applicationId) {
          commandIds.push(value.record.commandId);
        }
      }
    }

    const views = (
      await Promise.all(commandIds.map((commandId) => this.get(commandId)))
    ).filter(
      (view): view is MaintenanceRestartCommandView => view !== null
    );
    return views
      .sort((left, right) => right.created_at.localeCompare(left.created_at))
      .slice(0, limit);
  }

  async cancel(commandId: string): Promise<MaintenanceRestartCommandView | null> {
    assertCommandId(commandId);
    const record = await this.readRecord(commandId);
    if (!record) {
      return null;
    }
    const cancelledAt = new Date().toISOString();
    const activeKey = activeRedisKey(
      record.applicationId,
      record.rageAuthUserId
    );
    if (this.redis) {
      const result = await runRedisCommand(
        this.redis,
        "cancel v2 maintenance restart command",
        () => this.redis!.eval(
          `
          local state = redis.call("HGET", KEYS[1], "state")
          if state == "cancelled" then
            return 1
          end
          if state ~= "pending" and state ~= "delivered" then
            return -1
          end
          redis.call("HSET", KEYS[1], "state", "cancelled")
          redis.call("HSET", KEYS[1], "decided_at", ARGV[1])
          if redis.call("GET", KEYS[2]) == ARGV[2] then
            redis.call("DEL", KEYS[2])
          end
          return 1
          `,
          {
            keys: [stateRedisKey(commandId), activeKey],
            arguments: [cancelledAt, commandId]
          }
        )
      );
      if (Number(result) !== 1) {
        return null;
      }
      return this.get(commandId);
    }

    this.cleanupExpiredMemory();
    const memory = this.records.get(commandId);
    if (!memory) {
      return null;
    }
    if (memory.mutable.state === "cancelled") {
      return viewFrom(memory.record, memory.mutable);
    }
    if (
      memory.mutable.state !== "pending" &&
      memory.mutable.state !== "delivered"
    ) {
      return null;
    }
    memory.mutable.state = "cancelled";
    memory.mutable.decidedAt = cancelledAt;
    if (this.activeByUser.get(activeKey) === commandId) {
      this.activeByUser.delete(activeKey);
    }
    return viewFrom(memory.record, memory.mutable);
  }

  private async readRecord(
    commandId: string
  ): Promise<MaintenanceRestartCommandRecord | null> {
    if (this.redis) {
      const serialized = await runRedisCommand(
        this.redis,
        "read v2 maintenance restart command",
        () => this.redis!.get(commandRedisKey(commandId))
      );
      return serialized ? parseRecord(serialized) : null;
    }
    this.cleanupExpiredMemory();
    return this.records.get(commandId)?.record ?? null;
  }

  private async readMutableState(
    commandId: string
  ): Promise<MutableCommandState | null> {
    if (this.redis) {
      const values = await runRedisCommand(
        this.redis,
        "read v2 maintenance restart state",
        () => this.redis!.hGetAll(stateRedisKey(commandId))
      );
      return parseMutableState(values);
    }
    this.cleanupExpiredMemory();
    return this.records.get(commandId)?.mutable ?? null;
  }

  private async expireActive(
    activeKey: string,
    commandId: string
  ): Promise<void> {
    if (this.redis) {
      await runRedisCommand(
        this.redis,
        "expire active v2 maintenance restart command",
        () => this.redis!.eval(
          `
          if redis.call("GET", KEYS[1]) == ARGV[1] then
            redis.call("DEL", KEYS[1])
          end
          return 1
          `,
          {
            keys: [activeKey],
            arguments: [commandId]
          }
        )
      );
      return;
    }
    if (this.activeByUser.get(activeKey) === commandId) {
      this.activeByUser.delete(activeKey);
    }
  }

  private async markExpired(
    record: MaintenanceRestartCommandRecord,
    commandId: string
  ): Promise<void> {
    const expiredAt = new Date().toISOString();
    const activeKey = activeRedisKey(
      record.applicationId,
      record.rageAuthUserId
    );
    if (this.redis) {
      await runRedisCommand(
        this.redis,
        "expire v2 maintenance restart command",
        () => this.redis!.eval(
          `
          local state = redis.call("HGET", KEYS[1], "state")
          if state == "pending" or state == "delivered" then
            redis.call("HSET", KEYS[1], "state", "expired")
            redis.call("HSET", KEYS[1], "decided_at", ARGV[1])
          end
          if redis.call("GET", KEYS[2]) == ARGV[2] then
            redis.call("DEL", KEYS[2])
          end
          return 1
          `,
          {
            keys: [stateRedisKey(commandId), activeKey],
            arguments: [expiredAt, commandId]
          }
        )
      );
      return;
    }
    const memory = this.records.get(commandId);
    if (
      memory &&
      (
        memory.mutable.state === "pending" ||
        memory.mutable.state === "delivered"
      )
    ) {
      memory.mutable.state = "expired";
      memory.mutable.decidedAt = expiredAt;
    }
    if (this.activeByUser.get(activeKey) === commandId) {
      this.activeByUser.delete(activeKey);
    }
  }

  private cleanupExpiredMemory(): void {
    const now = Date.now();
    for (const [commandId, memory] of this.records) {
      if (memory.expiresAt <= now) {
        this.records.delete(commandId);
        const activeKey = activeRedisKey(
          memory.record.applicationId,
          memory.record.rageAuthUserId
        );
        if (this.activeByUser.get(activeKey) === commandId) {
          this.activeByUser.delete(activeKey);
        }
      }
    }
  }
}

function assertCreateInput(input: {
  applicationId: string;
  rageAuthUserId: string;
  title: string;
  message: string;
  countdownSeconds: number;
  expiresInSeconds: number;
}): void {
  if (
    !isCanonicalUuid(input.applicationId) ||
    !USER_ID_PATTERN.test(input.rageAuthUserId) ||
    !isSafeDisplayText(input.title.trim(), 1, 120, false) ||
    !isSafeDisplayText(input.message.trim(), 1, 2_000, true) ||
    !Number.isSafeInteger(input.countdownSeconds) ||
    input.countdownSeconds < 30 ||
    input.countdownSeconds > 300 ||
    !Number.isSafeInteger(input.expiresInSeconds) ||
    input.expiresInSeconds < 60 ||
    input.expiresInSeconds > 600
  ) {
    throw new Error("Maintenance restart command input is invalid");
  }
}

function assertV2Session(session: StoredSession): void {
  if (
    session.protocolVersion !== 2 ||
    !session.applicationId ||
    !isCanonicalUuid(session.applicationId) ||
    !USER_ID_PATTERN.test(session.rageAuthUserId) ||
    !session.deviceKeyId ||
    !/^[0-9a-f]{64}$/.test(session.deviceKeyId)
  ) {
    throw new Error("Maintenance restart commands require a bound v2 session");
  }
}

function assertCommandId(commandId: string): void {
  if (!COMMAND_ID_PATTERN.test(commandId)) {
    throw new Error("Maintenance restart command ID is invalid");
  }
}

function recordMatchesSession(
  record: MaintenanceRestartCommandRecord,
  session: StoredSession
): boolean {
  return (
    record.applicationId === session.applicationId &&
    record.rageAuthUserId === session.rageAuthUserId
  );
}

function serializeRecord(record: MaintenanceRestartCommandRecord): string {
  return sealJson(RECORD_CONTEXT, record);
}

function parseRecord(value: string): MaintenanceRestartCommandRecord | null {
  try {
    const parsed = openSealedJson<unknown>(RECORD_CONTEXT, value);
    if (
      !isRecord(parsed) ||
      !hasExactKeys(parsed, [
        "version",
        "commandId",
        "applicationId",
        "rageAuthUserId",
        "title",
        "message",
        "countdownSeconds",
        "createdAt",
        "expiresAt"
      ]) ||
      parsed.version !== 1 ||
      typeof parsed.commandId !== "string" ||
      !COMMAND_ID_PATTERN.test(parsed.commandId) ||
      typeof parsed.applicationId !== "string" ||
      !isCanonicalUuid(parsed.applicationId) ||
      typeof parsed.rageAuthUserId !== "string" ||
      !USER_ID_PATTERN.test(parsed.rageAuthUserId) ||
      typeof parsed.title !== "string" ||
      !isSafeDisplayText(parsed.title, 1, 120, false) ||
      typeof parsed.message !== "string" ||
      !isSafeDisplayText(parsed.message, 1, 2_000, true) ||
      typeof parsed.countdownSeconds !== "number" ||
      !Number.isSafeInteger(parsed.countdownSeconds) ||
      parsed.countdownSeconds < 30 ||
      parsed.countdownSeconds > 300 ||
      typeof parsed.createdAt !== "string" ||
      typeof parsed.expiresAt !== "string" ||
      !isCanonicalTimestamp(parsed.createdAt) ||
      !isCanonicalTimestamp(parsed.expiresAt) ||
      new Date(parsed.expiresAt).getTime() <=
        new Date(parsed.createdAt).getTime()
    ) {
      return null;
    }
    return parsed as MaintenanceRestartCommandRecord;
  } catch {
    return null;
  }
}

function parseMutableState(
  value: Record<string, string>
): MutableCommandState | null {
  const state = value.state;
  if (!isMaintenanceRestartState(state)) {
    return null;
  }
  if (
    value.claimed_device_key_id !== undefined &&
    !/^[0-9a-f]{64}$/.test(value.claimed_device_key_id)
  ) {
    return null;
  }
  for (const field of ["delivered_at", "decided_at", "result_at"]) {
    const candidate = value[field];
    if (candidate !== undefined && !isCanonicalTimestamp(candidate)) {
      return null;
    }
  }
  return {
    state,
    claimedDeviceKeyId: value.claimed_device_key_id,
    deliveredAt: value.delivered_at,
    decidedAt: value.decided_at,
    resultAt: value.result_at
  };
}

function viewFrom(
  record: MaintenanceRestartCommandRecord,
  mutable: MutableCommandState
): MaintenanceRestartCommandView {
  return {
    command_id: record.commandId,
    application_id: record.applicationId,
    user_id: record.rageAuthUserId,
    title: record.title,
    message: record.message,
    countdown_seconds: record.countdownSeconds,
    state: mutable.state,
    created_at: record.createdAt,
    expires_at: record.expiresAt,
    ...(mutable.deliveredAt
      ? { delivered_at: mutable.deliveredAt }
      : {}),
    ...(mutable.decidedAt ? { decided_at: mutable.decidedAt } : {}),
    ...(mutable.resultAt ? { result_at: mutable.resultAt } : {})
  };
}

function activeRedisKey(applicationId: string, userId: string): string {
  return `${ACTIVE_PREFIX}${hashSecret(`${applicationId}:${userId}`)}`;
}

function commandRedisKey(commandId: string): string {
  return `${COMMAND_PREFIX}${hashSecret(commandId)}`;
}

function stateRedisKey(commandId: string): string {
  return `${STATE_PREFIX}${hashSecret(commandId)}`;
}

function isMaintenanceRestartState(
  value: unknown
): value is MaintenanceRestartState {
  return (
    value === "pending" ||
    value === "delivered" ||
    value === "accepted" ||
    value === "declined" ||
    value === "scheduled" ||
    value === "failed" ||
    value === "cancelled" ||
    value === "expired"
  );
}

function isCanonicalUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
    value
  );
}

function isCanonicalTimestamp(value: string): boolean {
  const parsed = new Date(value);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString() === value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasExactKeys(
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
