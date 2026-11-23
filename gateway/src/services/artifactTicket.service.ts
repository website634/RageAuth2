import { env } from "../config/env.js";
import type { StoredSession } from "../types/session.js";
import { normalizeClientIp, sameClientIp } from "../utils/clientIp.js";
import { AppError } from "../utils/errors.js";
import {
  decryptString,
  encryptString,
  hashSecret,
  openSealedJson,
  randomToken,
  sealJson,
  sha256Hex,
  timingSafeEqualHex
} from "../utils/crypto.js";
import {
  closeRedisClient,
  createHardenedRedisClient,
  type HardenedRedisClient,
  redisHealthCheck,
  runIdempotentRedisCommand,
  runRedisCommand
} from "../utils/redis.js";

export type ArtifactTicketRecord = {
  tokenHash: string;
  sessionHash: string;
  sessionBinding: string;
  rageAuthUserId: string;
  applicationId: string;
  hwidHash: string;
  gpuHwidHash: string;
  deviceKeyId: string;
  loaderVersion: string;
  ipAddress: string;
  artifactId: string;
  artifactSha256: string;
  issuedAt: string;
  expiresAt: string;
};

export type ArtifactDownloadRecord = {
  tokenHash: string;
  sessionHash: string;
  sessionBinding: string;
  rageAuthUserId: string;
  applicationId: string;
  hwidHash: string;
  gpuHwidHash: string;
  deviceKeyId: string;
  loaderVersion: string;
  ipAddress: string;
  artifactId: string;
  artifactSha256: string;
  artifactSize: number;
  chunkSize: number;
  issuedAt: string;
  expiresAt: string;
};

type ArtifactRedemptionRecord = {
  ticketTokenHash: string;
  downloadTokenHash: string;
  encryptedDownloadToken: string;
  ticket: ArtifactTicketRecord;
  download: ArtifactDownloadRecord;
  issuedAt: string;
  expiresAt: string;
};

type ArtifactTicketInspection =
  | {
      source: "ticket";
      record: ArtifactTicketRecord;
      serialized: string;
    }
  | {
      source: "redemption";
      record: ArtifactTicketRecord;
      redemption: ArtifactRedemptionRecord;
    };

const ARTIFACT_TICKET_RECORD_KEYS = [
  "applicationId",
  "artifactId",
  "artifactSha256",
  "deviceKeyId",
  "expiresAt",
  "gpuHwidHash",
  "hwidHash",
  "ipAddress",
  "issuedAt",
  "loaderVersion",
  "rageAuthUserId",
  "sessionBinding",
  "sessionHash",
  "tokenHash"
] as const;

const ARTIFACT_DOWNLOAD_RECORD_KEYS = [
  ...ARTIFACT_TICKET_RECORD_KEYS,
  "artifactSize",
  "chunkSize"
] as const;

const ARTIFACT_REDEMPTION_RECORD_KEYS = [
  "download",
  "downloadTokenHash",
  "encryptedDownloadToken",
  "expiresAt",
  "issuedAt",
  "ticket",
  "ticketTokenHash"
] as const;

export class ArtifactTicketService {
  private readonly records = new Map<string, ArtifactTicketRecord>();
  private readonly redemptions = new Map<string, ArtifactRedemptionRecord>();
  private readonly downloads = new Map<string, ArtifactDownloadRecord>();
  private readonly downloadOffsets = new Map<string, number>();
  private readonly downloadLastOffsets = new Map<string, number>();
  private readonly redis: HardenedRedisClient | null;

  constructor() {
    this.redis = env.REDIS_URL
      ? createHardenedRedisClient({
          url: env.REDIS_URL,
          label: "Artifact ticket"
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

  async issue(input: {
    session: StoredSession;
    ipAddress: string;
  }): Promise<{ ticket: string; record: ArtifactTicketRecord; expiresIn: number }> {
    if (input.session.protocolVersion !== 2 || !input.session.applicationId) {
      throw new Error("Artifact tickets require a v2 session");
    }
    if (!input.session.deviceKeyId) {
      throw new Error("Artifact tickets require a device-key-bound session");
    }
    const ipAddress = normalizeClientIp(input.ipAddress);
    if (!ipAddress) {
      throw new AppError(400, "A valid client address is required.", "artifact_client_ip_invalid");
    }
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const ticket = randomToken(32);
      const tokenHash = hashSecret(`artifact-ticket:${ticket}`);
      const issuedAt = new Date();
      const expiresAt = new Date(
        issuedAt.getTime() + env.V2_ARTIFACT_TICKET_TTL_SECONDS * 1000
      );
      const record: ArtifactTicketRecord = {
        tokenHash,
        sessionHash: input.session.tokenHash,
        sessionBinding: input.session.sessionBinding,
        rageAuthUserId: input.session.rageAuthUserId,
        applicationId: input.session.applicationId,
        hwidHash: input.session.hwidHash,
        gpuHwidHash: input.session.gpuHwidHash,
        deviceKeyId: input.session.deviceKeyId,
        loaderVersion: input.session.loaderVersion,
        ipAddress,
        artifactId: env.V2_ARTIFACT_ID,
        artifactSha256: env.V2_ARTIFACT_SHA256,
        issuedAt: issuedAt.toISOString(),
        expiresAt: expiresAt.toISOString()
      };

      if (this.redis) {
        const stored = await runRedisCommand(
          this.redis,
          "issue artifact ticket",
          () => this.redis!.eval(
            `
            if redis.call("EXISTS", KEYS[1]) == 1 or
              redis.call("EXISTS", KEYS[2]) == 1 then
              return 0
            end
            redis.call("SET", KEYS[1], ARGV[1], "EX", ARGV[2])
            return 1
          `,
            {
              keys: [
                redisKey(tokenHash),
                redemptionRedisKey(tokenHash)
              ],
              arguments: [
                sealJson("v2-artifact-ticket", record),
                env.V2_ARTIFACT_TICKET_TTL_SECONDS.toString()
              ]
            }
          )
        );
        if (Number(stored) !== 1) {
          continue;
        }
      } else {
        this.cleanupExpired();
        if (
          this.records.has(tokenHash) ||
          this.redemptions.has(tokenHash)
        ) {
          continue;
        }
        this.records.set(tokenHash, record);
      }
      return {
        ticket,
        record,
        expiresIn: env.V2_ARTIFACT_TICKET_TTL_SECONDS
      };
    }
    throw new Error("Unable to reserve a unique artifact ticket");
  }

  async inspect(input: {
    ticket: string;
    session: StoredSession;
    ipAddress: string;
  }): Promise<ArtifactTicketRecord | null> {
    const inspection = await this.inspectInternal(input);
    return inspection?.record ?? null;
  }

  async redeemForDownload(input: {
    ticket: string;
    session: StoredSession;
    ipAddress: string;
    artifactSize: number;
    chunkSize: number;
  }): Promise<{
    downloadToken: string;
    record: ArtifactDownloadRecord;
    expiresIn: number;
  } | null> {
    if (
      !/^[A-Za-z0-9_-]{43}$/.test(input.ticket) ||
      input.session.protocolVersion !== 2 ||
      !input.session.applicationId ||
      !input.session.deviceKeyId ||
      !Number.isSafeInteger(input.artifactSize) ||
      input.artifactSize < 1 ||
      input.artifactSize > env.V2_ARTIFACT_MAX_BYTES ||
      input.chunkSize !== env.V2_ARTIFACT_CHUNK_BYTES
    ) {
      return null;
    }

    const tokenHash = hashSecret(`artifact-ticket:${input.ticket}`);
    const inspection = await this.inspectInternal(input);
    if (!inspection) {
      return null;
    }
    if (
      inspection.record.artifactId !== env.V2_ARTIFACT_ID ||
      inspection.record.artifactSha256 !== env.V2_ARTIFACT_SHA256
    ) {
      return null;
    }
    if (inspection.source === "redemption") {
      return authorizationFromRedemption(
        inspection.redemption,
        tokenHash,
        input.session,
        input.ipAddress
      );
    }

    for (let attempt = 0; attempt < 3; attempt += 1) {
      const downloadToken = randomToken(32);
      const downloadTokenHash = sha256Hex(downloadToken);
      const internalDownloadTokenHash = hashSecret(
        `artifact-download:${downloadToken}`
      );
      const issuedAt = new Date();
      const expiresAt = new Date(
        issuedAt.getTime() +
          env.V2_ARTIFACT_DOWNLOAD_TTL_SECONDS * 1000
      );
      const download: ArtifactDownloadRecord = {
        tokenHash: internalDownloadTokenHash,
        sessionHash: inspection.record.sessionHash,
        sessionBinding: inspection.record.sessionBinding,
        rageAuthUserId: inspection.record.rageAuthUserId,
        applicationId: inspection.record.applicationId,
        hwidHash: inspection.record.hwidHash,
        gpuHwidHash: inspection.record.gpuHwidHash,
        deviceKeyId: inspection.record.deviceKeyId,
        loaderVersion: inspection.record.loaderVersion,
        ipAddress: inspection.record.ipAddress,
        artifactId: inspection.record.artifactId,
        artifactSha256: inspection.record.artifactSha256,
        artifactSize: input.artifactSize,
        chunkSize: input.chunkSize,
        issuedAt: issuedAt.toISOString(),
        expiresAt: expiresAt.toISOString()
      };
      const redemption: ArtifactRedemptionRecord = {
        ticketTokenHash: tokenHash,
        downloadTokenHash,
        encryptedDownloadToken: encryptString(
          downloadToken,
          redemptionSecretAad(tokenHash)
        ),
        ticket: inspection.record,
        download,
        issuedAt: download.issuedAt,
        expiresAt: download.expiresAt
      };

      let committedRedemption: ArtifactRedemptionRecord | null = null;
      let collided = false;
      if (this.redis) {
        const result = await runIdempotentRedisCommand(
          this.redis,
          "redeem artifact ticket",
          () => this.redis!.eval(
            `
            local existing = redis.call("GET", KEYS[2])
            if existing then
              local ok, record = pcall(cjson.decode, existing)
              if not ok or
                type(record.payload) ~= "table" or
                type(record.payload.download) ~= "table" or
                type(record.payload.download.tokenHash) ~= "string" or
                redis.call(
                  "EXISTS",
                  ARGV[5] .. record.payload.download.tokenHash
                ) ~= 1 then
                return {0}
              end
              return {2, existing}
            end

            local ticket = redis.call("GET", KEYS[1])
            if not ticket or ticket ~= ARGV[1] then
              return {0}
            end
            if redis.call("EXISTS", KEYS[3]) == 1 or
              redis.call("EXISTS", KEYS[4]) == 1 or
              redis.call("EXISTS", KEYS[5]) == 1 then
              return {-1}
            end

            redis.call("SET", KEYS[3], ARGV[3], "EX", ARGV[4])
            redis.call("SET", KEYS[4], "0", "EX", ARGV[4])
            redis.call("SET", KEYS[5], "-1", "EX", ARGV[4])
            redis.call("SET", KEYS[2], ARGV[2], "EX", ARGV[4])
            redis.call("DEL", KEYS[1])
            return {1, ARGV[2]}
          `,
            {
              keys: [
                redisKey(tokenHash),
                redemptionRedisKey(tokenHash),
                downloadRedisKey(internalDownloadTokenHash),
                downloadCursorRedisKey(internalDownloadTokenHash),
                downloadLastOffsetRedisKey(internalDownloadTokenHash)
              ],
              arguments: [
                inspection.serialized,
                sealJson("v2-artifact-redemption", redemption),
                sealJson("v2-artifact-download", download),
                env.V2_ARTIFACT_DOWNLOAD_TTL_SECONDS.toString(),
                downloadRedisKeyPrefix()
              ]
            }
          )
        );
        if (!Array.isArray(result) || result.length < 1) {
          throw new Error(
            "Redis returned an invalid artifact redemption result"
          );
        }
        const status = Number(result[0]);
        if (status === -1) {
          collided = true;
        } else if (
          (status === 1 || status === 2) &&
          typeof result[1] === "string"
        ) {
          committedRedemption = parseRedemptionRecord(
            result[1],
            tokenHash,
            input.session,
            input.ipAddress
          );
        }
      } else {
        this.cleanupExpired();
        const existing = this.redemptions.get(tokenHash);
        if (existing) {
          committedRedemption = existing;
        } else {
          const current = this.records.get(tokenHash);
          if (
            !current ||
            sealJson("v2-artifact-ticket", current) !==
              inspection.serialized
          ) {
            return null;
          }
          if (this.downloads.has(internalDownloadTokenHash)) {
            collided = true;
          } else {
            this.downloads.set(internalDownloadTokenHash, download);
            this.downloadOffsets.set(internalDownloadTokenHash, 0);
            this.downloadLastOffsets.set(internalDownloadTokenHash, -1);
            this.redemptions.set(tokenHash, redemption);
            this.records.delete(tokenHash);
            committedRedemption = redemption;
          }
        }
      }

      if (collided) {
        continue;
      }
      if (!committedRedemption) {
        return null;
      }
      return authorizationFromRedemption(
        committedRedemption,
        tokenHash,
        input.session,
        input.ipAddress
      );
    }
    throw new Error("Unable to reserve a unique artifact download");
  }

  private async inspectInternal(input: {
    ticket: string;
    session: StoredSession;
    ipAddress: string;
  }): Promise<ArtifactTicketInspection | null> {
    if (
      !/^[A-Za-z0-9_-]{43}$/.test(input.ticket) ||
      input.session.protocolVersion !== 2 ||
      !input.session.applicationId ||
      !input.session.deviceKeyId
    ) {
      return null;
    }
    const tokenHash = hashSecret(`artifact-ticket:${input.ticket}`);
    if (this.redis) {
      const values = await runRedisCommand(
        this.redis,
        "inspect artifact ticket",
        () => this.redis!.mGet([
          redisKey(tokenHash),
          redemptionRedisKey(tokenHash)
        ])
      );
      const serializedTicket = values[0];
      if (typeof serializedTicket === "string") {
        const record = parseTicketRecord(
          serializedTicket,
          tokenHash,
          input.session,
          input.ipAddress
        );
        return record
          ? {
              source: "ticket",
              record,
              serialized: serializedTicket
            }
          : null;
      }
      const serializedRedemption = values[1];
      if (typeof serializedRedemption !== "string") {
        return null;
      }
      const redemption = parseRedemptionRecord(
        serializedRedemption,
        tokenHash,
        input.session,
        input.ipAddress
      );
      return redemption
        ? {
            source: "redemption",
            record: redemption.ticket,
            redemption
          }
        : null;
    }

    this.cleanupExpired();
    const record = this.records.get(tokenHash);
    if (record) {
      const serialized = sealJson("v2-artifact-ticket", record);
      return parseTicketRecord(
        serialized,
        tokenHash,
        input.session,
        input.ipAddress
      )
        ? { source: "ticket", record, serialized }
        : null;
    }
    const redemption = this.redemptions.get(tokenHash);
    if (
      !redemption ||
      !validateRedemptionRecord(
        redemption,
        tokenHash,
        input.session,
        input.ipAddress
      )
    ) {
      return null;
    }
    return {
      source: "redemption",
      record: redemption.ticket,
      redemption
    };
  }

  async inspectDownloadChunk(input: {
    downloadToken: string;
    session: StoredSession;
    ipAddress: string;
    offset: number;
  }): Promise<ArtifactDownloadRecord | null> {
    if (
      !/^[A-Za-z0-9_-]{43}$/.test(input.downloadToken) ||
      !Number.isSafeInteger(input.offset) ||
      input.offset < 0 ||
      input.offset > env.V2_ARTIFACT_MAX_BYTES
    ) {
      return null;
    }
    const tokenHash = hashSecret(
      `artifact-download:${input.downloadToken}`
    );
    let serialized: string | null = null;
    let cursor: number | null = null;
    let lastOffset: number | null = null;
    if (this.redis) {
      const values = await runRedisCommand(
        this.redis,
        "inspect artifact chunk",
        () => this.redis!.mGet([
          downloadRedisKey(tokenHash),
          downloadCursorRedisKey(tokenHash),
          downloadLastOffsetRedisKey(tokenHash)
        ])
      );
      serialized = values[0] ?? null;
      cursor = parseCursor(values[1] ?? null);
      lastOffset = parseCursor(values[2] ?? null, true);
    } else {
      this.cleanupExpired();
      const record = this.downloads.get(tokenHash) ?? null;
      const expectedOffset = this.downloadOffsets.get(tokenHash);
      const previousOffset = this.downloadLastOffsets.get(tokenHash);
      if (
        !record ||
        !downloadRecordMatchesSession(
          record,
          input.session,
          input.ipAddress
        ) ||
        (
          expectedOffset !== input.offset &&
          previousOffset !== input.offset
        )
      ) {
        return null;
      }
      serialized = sealJson("v2-artifact-download", record);
      cursor = expectedOffset ?? null;
      lastOffset = previousOffset ?? null;
    }
    if (
      !serialized ||
      (cursor !== input.offset && lastOffset !== input.offset)
    ) {
      return null;
    }
    const record = parseDownloadRecord(
      serialized,
      tokenHash,
      input.session,
      input.ipAddress
    );
    if (
      !record ||
      input.offset >= record.artifactSize ||
      input.offset % record.chunkSize !== 0
    ) {
      return null;
    }
    return record;
  }

  async commitDownloadChunk(input: {
    downloadToken: string;
    session: StoredSession;
    ipAddress: string;
    inspectedIpAddress?: string;
    offset: number;
  }): Promise<boolean> {
    // Preserve the spelling from a previously checked legacy ticket for the
    // atomic Redis comparison, without relaxing the actual address binding.
    const boundIp = input.inspectedIpAddress ?? normalizeClientIp(input.ipAddress);
    if (
      !boundIp || !sameClientIp(boundIp, input.ipAddress) ||
      !/^[A-Za-z0-9_-]{43}$/.test(input.downloadToken) ||
      !Number.isSafeInteger(input.offset) ||
      input.offset < 0 ||
      input.offset > env.V2_ARTIFACT_MAX_BYTES
    ) {
      return false;
    }
    const tokenHash = hashSecret(
      `artifact-download:${input.downloadToken}`
    );
    if (this.redis) {
      const committed = await runIdempotentRedisCommand(
        this.redis,
        "commit artifact chunk",
        () => this.redis!.eval(
          `
          local value = redis.call("GET", KEYS[1])
          local cursor = redis.call("GET", KEYS[2])
          local last_offset = redis.call("GET", KEYS[3])
          if not value or not cursor or not last_offset then
            return 0
          end
          local ok, record = pcall(cjson.decode, value)
          if not ok or
            type(record.payload) ~= "table" or
            record.payload.sessionHash ~= ARGV[1] or
            record.payload.sessionBinding ~= ARGV[9] or
            record.payload.rageAuthUserId ~= ARGV[2] or
            record.payload.applicationId ~= ARGV[3] or
            record.payload.hwidHash ~= ARGV[4] or
            record.payload.gpuHwidHash ~= ARGV[5] or
            record.payload.deviceKeyId ~= ARGV[6] or
            record.payload.loaderVersion ~= ARGV[7] or
            record.payload.ipAddress ~= ARGV[8] or
            type(record.payload.artifactSize) ~= "number" or
            type(record.payload.chunkSize) ~= "number" then
            return 0
          end
          local offset = tonumber(ARGV[10])
          if not offset or
            offset < 0 or
            offset >= record.payload.artifactSize or
            offset % record.payload.chunkSize ~= 0 then
            return 0
          end
          if last_offset == ARGV[10] then
            return 2
          end
          if cursor ~= ARGV[10] then
            return 0
          end
          local next_offset = math.min(
            offset + record.payload.chunkSize,
            record.payload.artifactSize
          )
          redis.call("SET", KEYS[2], tostring(next_offset), "KEEPTTL")
          redis.call("SET", KEYS[3], ARGV[10], "KEEPTTL")
          return 1
        `,
          {
            keys: [
              downloadRedisKey(tokenHash),
              downloadCursorRedisKey(tokenHash),
              downloadLastOffsetRedisKey(tokenHash)
            ],
            arguments: [
              ...expectedBindingArguments(input.session, boundIp),
              input.offset.toString()
            ]
          }
        )
      );
      const result = Number(committed);
      return result === 1 || result === 2;
    }
    this.cleanupExpired();
    const record = this.downloads.get(tokenHash) ?? null;
    const cursor = this.downloadOffsets.get(tokenHash);
    const lastOffset = this.downloadLastOffsets.get(tokenHash);
    if (
      !record ||
      !downloadRecordMatchesSession(
        record,
        input.session,
        input.ipAddress
      ) ||
      input.offset >= record.artifactSize ||
      input.offset % record.chunkSize !== 0
    ) {
      return false;
    }
    if (lastOffset === input.offset) {
      return true;
    }
    if (cursor !== input.offset) {
      return false;
    }
    const nextOffset = Math.min(
      input.offset + record.chunkSize,
      record.artifactSize
    );
    this.downloadOffsets.set(tokenHash, nextOffset);
    this.downloadLastOffsets.set(tokenHash, input.offset);
    return true;
  }

  private cleanupExpired(): void {
    const now = new Date();
    for (const [tokenHash, record] of this.records) {
      if (
        !isValidRecordWindow(
          record.issuedAt,
          record.expiresAt,
          env.V2_ARTIFACT_TICKET_TTL_SECONDS,
          now
        )
      ) {
        this.records.delete(tokenHash);
      }
    }
    for (const [tokenHash, record] of this.redemptions) {
      if (
        !isValidRecordWindow(
          record.issuedAt,
          record.expiresAt,
          env.V2_ARTIFACT_DOWNLOAD_TTL_SECONDS,
          now
        )
      ) {
        this.redemptions.delete(tokenHash);
      }
    }
    for (const [tokenHash, record] of this.downloads) {
      if (
        !isValidRecordWindow(
          record.issuedAt,
          record.expiresAt,
          env.V2_ARTIFACT_DOWNLOAD_TTL_SECONDS,
          now
        )
      ) {
        this.downloads.delete(tokenHash);
        this.downloadOffsets.delete(tokenHash);
        this.downloadLastOffsets.delete(tokenHash);
      }
    }
  }
}

function redisKey(tokenHash: string): string {
  return `rageauth:v2:artifact-ticket:${tokenHash}`;
}

function redemptionRedisKey(tokenHash: string): string {
  return `rageauth:v2:artifact-redemption:${tokenHash}`;
}

function redemptionSecretAad(ticketTokenHash: string): string {
  return `rageauth:v2:artifact-redemption:v1:${ticketTokenHash}`;
}

function downloadRedisKeyPrefix(): string {
  return "rageauth:v2:artifact-download:";
}

function downloadRedisKey(tokenHash: string): string {
  return `${downloadRedisKeyPrefix()}${tokenHash}`;
}

function downloadCursorRedisKey(tokenHash: string): string {
  return `rageauth:v2:artifact-download-cursor:${tokenHash}`;
}

function downloadLastOffsetRedisKey(tokenHash: string): string {
  return `rageauth:v2:artifact-download-last-offset:${tokenHash}`;
}

function expectedBindingArguments(
  session: StoredSession,
  ipAddress: string
): string[] {
  return [
    session.tokenHash,
    session.rageAuthUserId,
    session.applicationId ?? "",
    session.hwidHash,
    session.gpuHwidHash,
    session.deviceKeyId ?? "",
    session.loaderVersion,
    ipAddress,
    session.sessionBinding
  ];
}

function recordMatchesSession(
  record: ArtifactTicketRecord,
  session: StoredSession,
  ipAddress: string
): boolean {
  return (
    record.sessionHash === session.tokenHash &&
    record.sessionBinding === session.sessionBinding &&
    record.rageAuthUserId === session.rageAuthUserId &&
    record.applicationId === session.applicationId &&
    record.hwidHash === session.hwidHash &&
    record.gpuHwidHash === session.gpuHwidHash &&
    record.deviceKeyId === session.deviceKeyId &&
    record.loaderVersion === session.loaderVersion &&
    sameClientIp(record.ipAddress, ipAddress)
  );
}

function parseTicketRecord(
  serialized: string,
  tokenHash: string,
  session: StoredSession,
  ipAddress: string
): ArtifactTicketRecord | null {
  try {
    const record = openSealedJson<ArtifactTicketRecord>(
      "v2-artifact-ticket",
      serialized
    );
    if (
      !record ||
      !hasExactArtifactKeys(record, ARTIFACT_TICKET_RECORD_KEYS) ||
      record.tokenHash !== tokenHash ||
      record.applicationId !== env.V2_APPLICATION_ID ||
      record.artifactId !== env.V2_ARTIFACT_ID ||
      record.artifactSha256 !== env.V2_ARTIFACT_SHA256 ||
      !/^[0-9a-f]{64}$/.test(record.deviceKeyId) ||
      !recordMatchesSession(record, session, ipAddress) ||
      !isValidRecordWindow(
        record.issuedAt,
        record.expiresAt,
        env.V2_ARTIFACT_TICKET_TTL_SECONDS
      )
    ) {
      return null;
    }
    return record;
  } catch {
    return null;
  }
}

function parseRedemptionRecord(
  serialized: string,
  tokenHash: string,
  session: StoredSession,
  ipAddress: string
): ArtifactRedemptionRecord | null {
  try {
    const record = openSealedJson<ArtifactRedemptionRecord>(
      "v2-artifact-redemption",
      serialized
    );
    return record &&
      validateRedemptionRecord(
        record,
        tokenHash,
        session,
        ipAddress
      )
      ? record
      : null;
  } catch {
    return null;
  }
}

function validateRedemptionRecord(
  record: ArtifactRedemptionRecord,
  tokenHash: string,
  session: StoredSession,
  ipAddress: string
): boolean {
  return (
    hasExactArtifactKeys(record, ARTIFACT_REDEMPTION_RECORD_KEYS) &&
    isArtifactRecord(record.ticket) &&
    hasExactArtifactKeys(record.ticket, ARTIFACT_TICKET_RECORD_KEYS) &&
    isArtifactRecord(record.download) &&
    hasExactArtifactKeys(record.download, ARTIFACT_DOWNLOAD_RECORD_KEYS) &&
    record.ticketTokenHash === tokenHash &&
    /^[0-9a-f]{64}$/.test(record.downloadTokenHash) &&
    typeof record.encryptedDownloadToken === "string" &&
    record.encryptedDownloadToken.length >= 32 &&
    record.encryptedDownloadToken.length <= 512 &&
    record.ticket.tokenHash === tokenHash &&
    record.ticket.applicationId === env.V2_APPLICATION_ID &&
    record.ticket.artifactId === env.V2_ARTIFACT_ID &&
    record.ticket.artifactSha256 === env.V2_ARTIFACT_SHA256 &&
    recordMatchesSession(record.ticket, session, ipAddress) &&
    record.download.sessionHash === record.ticket.sessionHash &&
    record.download.sessionBinding === record.ticket.sessionBinding &&
    record.download.rageAuthUserId === record.ticket.rageAuthUserId &&
    record.download.applicationId === record.ticket.applicationId &&
    record.download.hwidHash === record.ticket.hwidHash &&
    record.download.gpuHwidHash === record.ticket.gpuHwidHash &&
    record.download.deviceKeyId === record.ticket.deviceKeyId &&
    record.download.loaderVersion === record.ticket.loaderVersion &&
    record.download.ipAddress === record.ticket.ipAddress &&
    record.download.artifactId === record.ticket.artifactId &&
    record.download.artifactSha256 === record.ticket.artifactSha256 &&
    Number.isSafeInteger(record.download.artifactSize) &&
    record.download.artifactSize >= 1 &&
    record.download.artifactSize <= env.V2_ARTIFACT_MAX_BYTES &&
    record.download.chunkSize === env.V2_ARTIFACT_CHUNK_BYTES &&
    record.download.issuedAt === record.issuedAt &&
    record.download.expiresAt === record.expiresAt &&
    downloadRecordMatchesSession(record.download, session, ipAddress) &&
    isValidRecordWindow(
      record.issuedAt,
      record.expiresAt,
      env.V2_ARTIFACT_DOWNLOAD_TTL_SECONDS
    )
  );
}

function authorizationFromRedemption(
  redemption: ArtifactRedemptionRecord,
  ticketTokenHash: string,
  session: StoredSession,
  ipAddress: string
): {
  downloadToken: string;
  record: ArtifactDownloadRecord;
  expiresIn: number;
} | null {
  if (
    !validateRedemptionRecord(
      redemption,
      ticketTokenHash,
      session,
      ipAddress
    )
  ) {
    return null;
  }
  try {
    const downloadToken = decryptString(
      redemption.encryptedDownloadToken,
      redemptionSecretAad(ticketTokenHash)
    );
    const internalTokenHash = hashSecret(
      `artifact-download:${downloadToken}`
    );
    if (
      !/^[A-Za-z0-9_-]{43}$/.test(downloadToken) ||
      !timingSafeEqualHex(
        sha256Hex(downloadToken),
        redemption.downloadTokenHash
      ) ||
      !timingSafeEqualHex(
        internalTokenHash,
        redemption.download.tokenHash
      )
    ) {
      return null;
    }
    const remainingMilliseconds =
      Date.parse(redemption.expiresAt) - Date.now();
    if (remainingMilliseconds <= 0) {
      return null;
    }
    return {
      downloadToken,
      record: redemption.download,
      expiresIn: Math.max(
        1,
        Math.ceil(remainingMilliseconds / 1000)
      )
    };
  } catch {
    return null;
  }
}

function downloadRecordMatchesSession(
  record: ArtifactDownloadRecord,
  session: StoredSession,
  ipAddress: string
): boolean {
  return (
    record.sessionHash === session.tokenHash &&
    record.sessionBinding === session.sessionBinding &&
    record.rageAuthUserId === session.rageAuthUserId &&
    record.applicationId === session.applicationId &&
    record.hwidHash === session.hwidHash &&
    record.gpuHwidHash === session.gpuHwidHash &&
    record.deviceKeyId === session.deviceKeyId &&
    record.loaderVersion === session.loaderVersion &&
    sameClientIp(record.ipAddress, ipAddress)
  );
}

function parseCursor(
  value: string | null,
  allowNegativeOne = false
): number | null {
  if (
    value === null ||
    !(
      /^(?:0|[1-9][0-9]{0,10})$/.test(value) ||
      (allowNegativeOne && value === "-1")
    )
  ) {
    return null;
  }
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

function parseDownloadRecord(
  serialized: string,
  tokenHash: string,
  session: StoredSession,
  ipAddress: string
): ArtifactDownloadRecord | null {
  try {
    const record = openSealedJson<ArtifactDownloadRecord>(
      "v2-artifact-download",
      serialized
    );
    if (
      !record ||
      !hasExactArtifactKeys(record, ARTIFACT_DOWNLOAD_RECORD_KEYS) ||
      record.tokenHash !== tokenHash ||
      record.applicationId !== env.V2_APPLICATION_ID ||
      record.artifactId !== env.V2_ARTIFACT_ID ||
      record.artifactSha256 !== env.V2_ARTIFACT_SHA256 ||
      !Number.isSafeInteger(record.artifactSize) ||
      record.artifactSize < 1 ||
      record.artifactSize > env.V2_ARTIFACT_MAX_BYTES ||
      record.chunkSize !== env.V2_ARTIFACT_CHUNK_BYTES ||
      !downloadRecordMatchesSession(record, session, ipAddress) ||
      !isValidRecordWindow(
        record.issuedAt,
        record.expiresAt,
        env.V2_ARTIFACT_DOWNLOAD_TTL_SECONDS
      )
    ) {
      return null;
    }
    return record;
  } catch {
    return null;
  }
}

function isValidRecordWindow(
  issuedAt: unknown,
  expiresAt: unknown,
  maxTtlSeconds: number,
  now = new Date()
): boolean {
  if (
    typeof issuedAt !== "string" ||
    typeof expiresAt !== "string" ||
    issuedAt.length < 20 ||
    issuedAt.length > 64 ||
    expiresAt.length < 20 ||
    expiresAt.length > 64
  ) {
    return false;
  }
  const issuedAtDate = new Date(issuedAt);
  const expiresAtDate = new Date(expiresAt);
  if (
    Number.isNaN(issuedAtDate.getTime()) ||
    Number.isNaN(expiresAtDate.getTime()) ||
    issuedAtDate.toISOString() !== issuedAt ||
    expiresAtDate.toISOString() !== expiresAt
  ) {
    return false;
  }
  const issuedAtMs = issuedAtDate.getTime();
  const expiresAtMs = expiresAtDate.getTime();
  return (
    issuedAtMs <= now.getTime() + 30_000 &&
    expiresAtMs > now.getTime() &&
    expiresAtMs > issuedAtMs &&
    expiresAtMs - issuedAtMs <= (maxTtlSeconds + 5) * 1000
  );
}

function isArtifactRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function hasExactArtifactKeys(
  value: unknown,
  expected: readonly string[]
): boolean {
  if (!isArtifactRecord(value)) {
    return false;
  }
  const actual = Object.keys(value).sort();
  const sortedExpected = [...expected].sort();
  return (
    actual.length === sortedExpected.length &&
    actual.every((key, index) => key === sortedExpected[index])
  );
}
