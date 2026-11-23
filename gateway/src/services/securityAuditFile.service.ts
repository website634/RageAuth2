import crypto from "node:crypto";
import { constants, createReadStream } from "node:fs";
import {
  lstat,
  mkdir,
  open,
  rename,
  unlink
} from "node:fs/promises";
import { dirname, isAbsolute } from "node:path";
import { env } from "../config/env.js";
import type { SecurityEventRecord } from "../types/securityEvent.js";
import { hashMonitorValue } from "../utils/crypto.js";
import { parseStrictUtf8Json } from "../utils/strictJson.js";

const MAX_AUDIT_LINE_BYTES = 16 * 1024;
const FILE_MODE = 0o640;
const DIRECTORY_MODE = 0o750;
const AUDIT_CHAIN_GENESIS_MAC = "0".repeat(64);
const AUDIT_BATCH_DELAY_MS = 10;

type AuditChainState = {
  sequence: number;
  mac: string;
};

type AuditFileIdentitySnapshot = Map<string, string>;

export type SecurityAuditFileOptions = {
  path: string;
  required: boolean;
  serviceName: string;
  includeIp: boolean;
  queueLimit: number;
  maxBytes: number;
  maxFiles: number;
};

export class SecurityAuditFileService {
  private readonly queue: Array<Record<string, unknown>> = [];
  private drainPromise: Promise<void> | null = null;
  private drainTimer: NodeJS.Timeout | undefined;
  private droppedWrites = 0;
  private enabled = false;
  private writeHealthy = true;
  private lastWarningAt = 0;
  private chainSequence = 0;
  private chainMac = AUDIT_CHAIN_GENESIS_MAC;
  private fileIdentities: AuditFileIdentitySnapshot = new Map();

  constructor(
    private readonly options: SecurityAuditFileOptions = optionsFromEnv(),
  ) {
    if (
      !Number.isSafeInteger(options.maxBytes) ||
      options.maxBytes < MAX_AUDIT_LINE_BYTES ||
      !Number.isSafeInteger(options.maxFiles) ||
      options.maxFiles < 1 ||
      options.maxFiles > 30
    ) {
      throw new Error("Security audit rotation configuration is invalid");
    }
  }

  async connect(): Promise<void> {
    if (!this.options.path) {
      if (this.options.required) {
        throw new Error(
          "SECURITY_AUDIT_LOG_PATH is required when SECURITY_AUDIT_LOG_REQUIRED is true",
        );
      }
      return;
    }
    if (!isAbsolute(this.options.path)) {
      throw new Error("SECURITY_AUDIT_LOG_PATH must be an absolute path");
    }

    try {
      await mkdir(dirname(this.options.path), {
        recursive: true,
        mode: DIRECTORY_MODE,
      });
      const handle = await openAuditFile(this.options.path);
      try {
        await handle.chmod(FILE_MODE);
      } finally {
        await handle.close();
      }
      const identitiesBefore = await readAuditFileIdentities(
        this.options.path,
        this.options.maxFiles,
      );
      const chainState = await verifyRetainedAuditChain(
        this.options.path,
        this.options.maxFiles,
      );
      const identitiesAfter = await readAuditFileIdentities(
        this.options.path,
        this.options.maxFiles,
      );
      if (!sameAuditFileIdentities(identitiesBefore, identitiesAfter)) {
        throw new Error(
          "Security audit files changed during startup verification",
        );
      }
      this.chainSequence = chainState.sequence;
      this.chainMac = chainState.mac;
      this.fileIdentities = identitiesAfter;
      this.queue.splice(0, this.queue.length);
      this.droppedWrites = 0;
      this.enabled = true;
      this.writeHealthy = true;
    } catch (error) {
      if (this.options.required) {
        throw error;
      }
      this.warn("Security audit file is disabled", error);
    }
  }

  enqueue(event: SecurityEventRecord): void {
    if (!this.enabled) {
      return;
    }
    if (this.queue.length >= this.options.queueLimit) {
      this.droppedWrites += 1;
      this.warn(
        `Security audit file queue full; dropped ${this.droppedWrites} event(s)`,
      );
      return;
    }

    this.queue.push(buildAuditRecord(event, this.options));
    this.scheduleDrain();
  }

  async flush(): Promise<void> {
    this.clearDrainTimer();
    while (this.queue.length > 0 || this.drainPromise) {
      await this.drain();
      this.clearDrainTimer();
    }
  }

  async close(): Promise<void> {
    await this.flush();
    this.clearDrainTimer();
    this.enabled = false;
  }

  async healthCheck(): Promise<boolean> {
    await this.flush();
    if (!this.options.path) {
      return !this.options.required;
    }
    if (!this.enabled || !this.writeHealthy || this.droppedWrites > 0) {
      return false;
    }
    try {
      const identities = await readAuditFileIdentities(
        this.options.path,
        this.options.maxFiles,
      );
      if (!sameAuditFileIdentities(identities, this.fileIdentities)) {
        return false;
      }
      const persisted = await readLatestAuditChainState(
        this.options.path,
        this.options.maxFiles,
      );
      return (
        persisted.sequence === this.chainSequence &&
        timingSafeMacEqual(persisted.mac, this.chainMac)
      );
    } catch {
      return false;
    }
  }

  private warn(message: string, error?: unknown): void {
    const now = Date.now();
    if (now - this.lastWarningAt < 30_000) {
      return;
    }
    this.lastWarningAt = now;
    console.error(
      message,
      error instanceof Error ? error.message : error ?? "",
    );
  }

  private scheduleDrain(): void {
    if (this.drainTimer || this.drainPromise || !this.enabled) {
      return;
    }
    this.drainTimer = setTimeout(() => {
      this.drainTimer = undefined;
      void this.drain();
    }, AUDIT_BATCH_DELAY_MS);
    this.drainTimer.unref?.();
  }

  private clearDrainTimer(): void {
    if (this.drainTimer) {
      clearTimeout(this.drainTimer);
      this.drainTimer = undefined;
    }
  }

  private async drain(): Promise<void> {
    if (this.drainPromise) {
      await this.drainPromise;
      return;
    }
    if (!this.enabled || this.queue.length === 0) {
      return;
    }
    const current = this.drainQueuedRecords();
    this.drainPromise = current;
    try {
      await current;
    } finally {
      if (this.drainPromise === current) {
        this.drainPromise = null;
      }
      if (this.queue.length > 0) {
        this.scheduleDrain();
      }
    }
  }

  private async drainQueuedRecords(): Promise<void> {
    while (this.enabled && this.queue.length > 0) {
      const lines: string[] = [];
      let bytes = 0;
      let nextState: AuditChainState = {
        sequence: this.chainSequence,
        mac: this.chainMac,
      };
      for (const record of this.queue) {
        if (nextState.sequence >= Number.MAX_SAFE_INTEGER) {
          this.latchWriteFailure(
            new Error("Security audit sequence is exhausted"),
          );
          return;
        }
        const line = serializeAuditRecord(record, {
          sequence: nextState.sequence + 1,
          mac: nextState.mac,
        });
        const lineBytes = Buffer.byteLength(line, "utf8");
        if (lines.length > 0 && bytes + lineBytes > this.options.maxBytes) {
          break;
        }
        const parsedState = parseAuditChainState(line);
        if (
          !parsedState ||
          parsedState.sequence !== nextState.sequence + 1
        ) {
          this.latchWriteFailure(
            new Error("Security audit chain state is invalid"),
          );
          return;
        }
        lines.push(line);
        bytes += lineBytes;
        nextState = parsedState;
      }

      try {
        await appendAuditBatch(
          this.options.path,
          lines,
          this.options.maxBytes,
          this.options.maxFiles,
        );
        this.fileIdentities = await readAuditFileIdentities(
          this.options.path,
          this.options.maxFiles,
        );
      } catch (error) {
        this.latchWriteFailure(error);
        return;
      }
      this.queue.splice(0, lines.length);
      this.chainSequence = nextState.sequence;
      this.chainMac = nextState.mac;
    }
  }

  private latchWriteFailure(error: unknown): void {
    this.writeHealthy = false;
    this.enabled = false;
    this.droppedWrites += this.queue.length;
    this.queue.splice(0, this.queue.length);
    this.clearDrainTimer();
    this.warn("Failed to append security audit event", error);
  }
}

export function serializeAuditEvent(
  event: SecurityEventRecord,
  options: Pick<SecurityAuditFileOptions, "serviceName" | "includeIp">,
): string {
  return serializeAuditRecord(buildAuditRecord(event, options));
}

function buildAuditRecord(
  event: SecurityEventRecord,
  options: Pick<SecurityAuditFileOptions, "serviceName" | "includeIp">,
): Record<string, unknown> {
  return {
    schema: "rageauth.security_event.v2",
    service: safeText(options.serviceName, 80),
    source: "loader_gateway",
    event_id: safeText(event.id, 80),
    event_type: safeText(event.type, 80),
    code: safeText(event.code, 120),
    message: safeText(event.message, 1000),
    severity: event.severity,
    outcome: outcomeForEvent(event),
    occurred_at: event.createdAt.toISOString(),
    request_id: optionalText(event.requestId, 80),
    method: optionalText(event.method, 16),
    path: optionalText(event.path.split("?", 1)[0], 500),
    status_code: safeStatusCode(event.statusCode),
    duration_ms: safeDuration(event.durationMs),
    ip: event.ipAddress
      ? options.includeIp
        ? safeText(event.ipAddress, 80)
        : monitorFingerprint("ip", event.ipAddress)
      : undefined,
    cloudflare_ray: optionalText(event.cloudflareRay, 128),
    country_code: optionalText(event.countryCode, 8),
    application_id: optionalText(event.applicationId, 80),
    actor_type: event.userId ? "license_client" : undefined,
    actor_id: optionalText(event.userId, 120),
    license_fingerprint:
      event.monitorLicenseHash ?? optionalText(event.licenseHash, 120),
    hardware_fingerprint:
      event.monitorHardwareHash ?? optionalText(event.hardwareHash, 120),
    gpu_hardware_fingerprint:
      event.monitorGpuHardwareHash ??
      optionalText(event.gpuHardwareHash, 120),
    session_fingerprint: optionalText(event.sessionHash, 120),
    loader_version: optionalText(event.loaderVersion, 80),
    user_agent: optionalText(event.userAgent, 500),
    metadata: sanitizeMetadata(event.metadata ?? {}),
  };
}

function serializeAuditRecord(
  record: Record<string, unknown>,
  chain?: AuditChainState,
): string {
  const chainedRecord = chain
    ? {
        ...record,
        chain: {
          sequence: chain.sequence,
          previous_mac: chain.mac,
        },
      }
    : record;
  let serialized = serializeIntegrityProtectedRecord(chainedRecord);
  if (Buffer.byteLength(serialized, "utf8") > MAX_AUDIT_LINE_BYTES) {
    serialized = serializeIntegrityProtectedRecord({
      ...chainedRecord,
      message: safeText(String(record.message ?? "n/a"), 256),
      user_agent: undefined,
      metadata: { truncated: true },
    });
  }
  return `${serialized}\n`;
}

export function verifySerializedAuditEvent(line: string): boolean {
  try {
    const parsed = JSON.parse(line) as Record<string, unknown>;
    if (
      !parsed ||
      typeof parsed !== "object" ||
      Array.isArray(parsed) ||
      parsed.schema !== "rageauth.security_event.v2"
    ) {
      return false;
    }
    const integrity = parsed.integrity;
    if (
      !integrity ||
      typeof integrity !== "object" ||
      Array.isArray(integrity)
    ) {
      return false;
    }
    const integrityRecord = integrity as Record<string, unknown>;
    if (
      integrityRecord.algorithm !== "hmac-sha256" ||
      typeof integrityRecord.mac !== "string" ||
      !/^[0-9a-f]{64}$/.test(integrityRecord.mac) ||
      Object.keys(integrityRecord).sort().join(",") !== "algorithm,mac"
    ) {
      return false;
    }
    const { integrity: _integrity, ...record } = parsed;
    if (!isValidAuditChainRecord(record.chain)) {
      return false;
    }
    const expected = hashMonitorValue(
      `security-audit-record-v2:${JSON.stringify(record)}`
    );
    const providedBuffer = Buffer.from(integrityRecord.mac, "hex");
    const expectedBuffer = Buffer.from(expected, "hex");
    try {
      return crypto.timingSafeEqual(providedBuffer, expectedBuffer);
    } finally {
      providedBuffer.fill(0);
      expectedBuffer.fill(0);
    }
  } catch {
    return false;
  }
}

export function verifySerializedAuditChain(lines: string[]): boolean {
  if (lines.length === 0) {
    return true;
  }
  let previous: AuditChainState | null = null;
  for (const line of lines) {
    if (!verifySerializedAuditEvent(line)) {
      return false;
    }
    const current = parseAuditChainState(line);
    if (!current || current.sequence < 1) {
      return false;
    }
    const parsed = JSON.parse(line) as {
      chain: { previous_mac: string };
    };
    if (
      previous &&
      (
        current.sequence !== previous.sequence + 1 ||
        !timingSafeMacEqual(parsed.chain.previous_mac, previous.mac)
      )
    ) {
      return false;
    }
    previous = current;
  }
  return true;
}

function serializeIntegrityProtectedRecord(
  record: Record<string, unknown>
): string {
  const canonical = JSON.stringify(record);
  const mac = hashMonitorValue(
    `security-audit-record-v2:${canonical}`
  );
  return JSON.stringify({
    ...record,
    integrity: {
      algorithm: "hmac-sha256",
      mac
    }
  });
}

async function appendAuditBatch(
  path: string,
  lines: string[],
  maxBytes: number,
  maxFiles: number
): Promise<void> {
  if (lines.length === 0) {
    return;
  }
  const buffer = Buffer.from(lines.join(""), "utf8");
  if (buffer.length > maxBytes) {
    buffer.fill(0);
    throw new Error("Security audit batch exceeds the rotation limit");
  }
  let handle: Awaited<ReturnType<typeof openAuditFile>> | null =
    await openAuditFile(path);
  try {
    const stat = await handle.stat();
    if (stat.size > 0 && stat.size + buffer.length > maxBytes) {
      await handle.close();
      handle = null;
      await rotateAuditFiles(path, maxFiles);
      handle = await openAuditFile(path);
    }
    if (!handle) {
      throw new Error("Security audit file could not be reopened after rotation");
    }
    const result = await handle.write(buffer, 0, buffer.length, null);
    if (result.bytesWritten !== buffer.length) {
      throw new Error("Security audit event was only partially written");
    }
    await handle.datasync();
  } finally {
    buffer.fill(0);
    await handle?.close();
  }
}

async function openAuditFile(path: string) {
  if (process.platform === "win32") {
    try {
      const existing = await lstat(path);
      if (existing.isSymbolicLink()) {
        throw new Error("Security audit log target must not be a symbolic link");
      }
    } catch (error) {
      if (!isMissingFileError(error)) {
        throw error;
      }
    }
  }
  const noFollow = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
  const handle = await open(
    path,
    constants.O_APPEND |
      constants.O_CREAT |
      constants.O_WRONLY |
      noFollow,
    FILE_MODE,
  );
  const stat = await handle.stat();
  if (!stat.isFile()) {
    await handle.close();
    throw new Error("Security audit log target is not a regular file");
  }
  return handle;
}

async function readLatestAuditChainState(
  path: string,
  maxFiles: number,
): Promise<AuditChainState> {
  for (const candidate of await auditFilesNewestFirst(path, maxFiles)) {
    const state = await readAuditFileTail(candidate);
    if (state) {
      return state;
    }
  }
  return {
    sequence: 0,
    mac: AUDIT_CHAIN_GENESIS_MAC,
  };
}

async function readAuditFileTail(
  path: string,
): Promise<AuditChainState | null> {
  if (process.platform === "win32") {
    const existing = await lstat(path);
    if (existing.isSymbolicLink()) {
      throw new Error("Security audit log target must not be a symbolic link");
    }
  }
  const noFollow = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
  const handle = await open(path, constants.O_RDONLY | noFollow);
  let buffer: Buffer | null = null;
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) {
      throw new Error("Security audit log target is not a regular file");
    }
    if (stat.size === 0) {
      return null;
    }
    const length = Math.min(
      stat.size,
      MAX_AUDIT_LINE_BYTES * 2
    );
    buffer = Buffer.allocUnsafe(length);
    const result = await handle.read(
      buffer,
      0,
      length,
      stat.size - length
    );
    if (result.bytesRead !== length) {
      throw new Error("Security audit log tail could not be read completely");
    }
    const lines = buffer
      .toString("utf8", 0, result.bytesRead)
      .split("\n")
      .filter(Boolean);
    const lastLine = lines.at(-1);
    if (
      !lastLine ||
      Buffer.byteLength(lastLine, "utf8") > MAX_AUDIT_LINE_BYTES ||
      !verifySerializedAuditEvent(lastLine)
    ) {
      throw new Error("Security audit log tail failed integrity validation");
    }
    const state = parseAuditChainState(lastLine);
    if (!state) {
      throw new Error("Security audit log tail has an invalid chain state");
    }
    return state;
  } finally {
    buffer?.fill(0);
    await handle.close();
  }
}

async function verifyRetainedAuditChain(
  path: string,
  maxFiles: number,
): Promise<AuditChainState> {
  let state: AuditChainState | null = null;
  for (const candidate of await auditFilesOldestFirst(path, maxFiles)) {
    const fileState = await verifyAuditFile(candidate, state);
    if (fileState.records === 0) {
      if (candidate !== path) {
        throw new Error("A rotated security audit file is empty");
      }
      continue;
    }
    state = fileState.state;
  }
  return state ?? {
    sequence: 0,
    mac: AUDIT_CHAIN_GENESIS_MAC,
  };
}

async function verifyAuditFile(
  path: string,
  previous: AuditChainState | null,
): Promise<{ records: number; state: AuditChainState }> {
  const fileStat = await lstat(path);
  if (!fileStat.isFile() || fileStat.isSymbolicLink()) {
    throw new Error("Security audit log target is not a regular file");
  }

  let pending = Buffer.alloc(0);
  let records = 0;
  let state = previous;
  try {
    for await (const rawChunk of createReadStream(path, {
      highWaterMark: 64 * 1024,
    })) {
      const chunk = Buffer.from(rawChunk);
      const combined = pending.length > 0
        ? Buffer.concat([pending, chunk])
        : chunk;
      if (pending.length > 0) {
        pending.fill(0);
      }
      pending = Buffer.alloc(0);

      let begin = 0;
      for (;;) {
        const newline = combined.indexOf(0x0a, begin);
        if (newline < 0) {
          break;
        }
        const line = combined.subarray(begin, newline);
        if (line.length === 0 || line.length > MAX_AUDIT_LINE_BYTES) {
          throw new Error("Security audit log contains an invalid record length");
        }
        state = verifyAuditChainLine(line, state);
        records += 1;
        begin = newline + 1;
      }

      if (begin < combined.length) {
        pending = Buffer.from(combined.subarray(begin));
        if (pending.length > MAX_AUDIT_LINE_BYTES) {
          throw new Error("Security audit log contains an oversized record");
        }
      }
      combined.fill(0);
    }
    if (pending.length !== 0) {
      throw new Error("Security audit log ends with a partial record");
    }
    return {
      records,
      state: state ?? {
        sequence: 0,
        mac: AUDIT_CHAIN_GENESIS_MAC,
      },
    };
  } finally {
    pending.fill(0);
  }
}

function verifyAuditChainLine(
  lineBuffer: Buffer,
  previous: AuditChainState | null,
): AuditChainState {
  const parsed = parseStrictUtf8Json(lineBuffer);
  const line = lineBuffer.toString("utf8");
  if (!verifySerializedAuditEvent(line)) {
    throw new Error("Security audit record failed integrity validation");
  }
  const current = parseAuditChainState(line);
  if (!current || !isAuditRecordWithChain(parsed)) {
    throw new Error("Security audit record has an invalid chain state");
  }
  if (previous) {
    if (
      current.sequence !== previous.sequence + 1 ||
      !timingSafeMacEqual(parsed.chain.previous_mac, previous.mac)
    ) {
      throw new Error("Security audit chain continuity validation failed");
    }
  } else if (
    current.sequence === 1 &&
    !timingSafeMacEqual(
      parsed.chain.previous_mac,
      AUDIT_CHAIN_GENESIS_MAC,
    )
  ) {
    throw new Error("Security audit genesis record is invalid");
  }
  return current;
}

function isAuditRecordWithChain(
  value: unknown,
): value is { chain: { sequence: number; previous_mac: string } } {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  return isValidAuditChainRecord(
    (value as Record<string, unknown>).chain,
  );
}

async function readAuditFileIdentities(
  path: string,
  maxFiles: number,
): Promise<AuditFileIdentitySnapshot> {
  const snapshot = new Map<string, string>();
  for (const candidate of await auditFilesOldestFirst(path, maxFiles)) {
    const stat = await lstat(candidate, { bigint: true });
    if (!stat.isFile() || stat.isSymbolicLink()) {
      throw new Error("Security audit log target is not a regular file");
    }
    snapshot.set(
      candidate,
      [
        stat.dev,
        stat.ino,
        stat.size,
        stat.mtimeNs,
        stat.ctimeNs,
      ].join(":"),
    );
  }
  return snapshot;
}

function sameAuditFileIdentities(
  left: AuditFileIdentitySnapshot,
  right: AuditFileIdentitySnapshot,
): boolean {
  if (left.size !== right.size) {
    return false;
  }
  for (const [path, identity] of left) {
    if (right.get(path) !== identity) {
      return false;
    }
  }
  return true;
}

async function auditFilesOldestFirst(
  path: string,
  maxFiles: number,
): Promise<string[]> {
  const candidates: string[] = [];
  for (let index = maxFiles; index >= 1; index -= 1) {
    candidates.push(`${path}.${index}`);
  }
  candidates.push(path);
  return existingAuditFiles(candidates);
}

async function auditFilesNewestFirst(
  path: string,
  maxFiles: number,
): Promise<string[]> {
  return existingAuditFiles([
    path,
    ...Array.from(
      { length: maxFiles },
      (_value, index) => `${path}.${index + 1}`,
    ),
  ]);
}

async function existingAuditFiles(
  candidates: string[],
): Promise<string[]> {
  const existing: string[] = [];
  for (const candidate of candidates) {
    try {
      await lstat(candidate);
      existing.push(candidate);
    } catch (error) {
      if (!isMissingFileError(error)) {
        throw error;
      }
    }
  }
  return existing;
}

function parseAuditChainState(line: string): AuditChainState | null {
  try {
    const parsed = JSON.parse(line) as Record<string, unknown>;
    const integrity = parsed.integrity as Record<string, unknown> | undefined;
    if (
      !integrity ||
      typeof integrity.mac !== "string" ||
      !/^[0-9a-f]{64}$/.test(integrity.mac)
    ) {
      return null;
    }
    if (parsed.chain === undefined) {
      return {
        sequence: 0,
        mac: integrity.mac,
      };
    }
    if (!isValidAuditChainRecord(parsed.chain)) {
      return null;
    }
    return {
      sequence: (
        parsed.chain as { sequence: number }
      ).sequence,
      mac: integrity.mac,
    };
  } catch {
    return null;
  }
}

function isValidAuditChainRecord(value: unknown): boolean {
  if (value === undefined) {
    return true;
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const chain = value as Record<string, unknown>;
  return (
    Object.keys(chain).sort().join(",") === "previous_mac,sequence" &&
    Number.isSafeInteger(chain.sequence) &&
    (chain.sequence as number) >= 1 &&
    typeof chain.previous_mac === "string" &&
    /^[0-9a-f]{64}$/.test(chain.previous_mac)
  );
}

function timingSafeMacEqual(left: string, right: string): boolean {
  if (!/^[0-9a-f]{64}$/.test(left) || !/^[0-9a-f]{64}$/.test(right)) {
    return false;
  }
  const leftBuffer = Buffer.from(left, "hex");
  const rightBuffer = Buffer.from(right, "hex");
  try {
    return crypto.timingSafeEqual(leftBuffer, rightBuffer);
  } finally {
    leftBuffer.fill(0);
    rightBuffer.fill(0);
  }
}

async function rotateAuditFiles(path: string, maxFiles: number): Promise<void> {
  await removeRotationTarget(`${path}.${maxFiles}`);
  for (let index = maxFiles; index >= 2; index -= 1) {
    await renameRegularFileIfPresent(
      `${path}.${index - 1}`,
      `${path}.${index}`
    );
  }
  await renameRegularFileIfPresent(path, `${path}.1`);
}

async function renameRegularFileIfPresent(
  source: string,
  destination: string
): Promise<void> {
  let sourceStat;
  try {
    sourceStat = await lstat(source);
  } catch (error) {
    if (isMissingFileError(error)) {
      return;
    }
    throw error;
  }
  if (!sourceStat.isFile() || sourceStat.isSymbolicLink()) {
    throw new Error("Security audit rotation source is not a regular file");
  }
  await removeRotationTarget(destination);
  await rename(source, destination);
}

async function removeRotationTarget(path: string): Promise<void> {
  try {
    const target = await lstat(path);
    if (!target.isFile() && !target.isSymbolicLink()) {
      throw new Error("Security audit rotation target is not a file");
    }
    await unlink(path);
  } catch (error) {
    if (!isMissingFileError(error)) {
      throw error;
    }
  }
}

function isMissingFileError(error: unknown): boolean {
  return (
    error !== null &&
    typeof error === "object" &&
    "code" in error &&
    (error as { code?: unknown }).code === "ENOENT"
  );
}

function optionsFromEnv(): SecurityAuditFileOptions {
  return {
    path: env.SECURITY_AUDIT_LOG_PATH,
    required: env.SECURITY_AUDIT_LOG_REQUIRED,
    serviceName: env.LOG_MONITOR_SERVICE_NAME,
    includeIp: env.SECURITY_AUDIT_LOG_INCLUDE_IP,
    queueLimit: env.SECURITY_AUDIT_LOG_QUEUE_LIMIT,
    maxBytes: env.SECURITY_AUDIT_LOG_MAX_BYTES,
    maxFiles: env.SECURITY_AUDIT_LOG_MAX_FILES,
  };
}

function outcomeForEvent(event: SecurityEventRecord): string {
  if (event.type === "login_succeeded") return "success";
  if (
    event.type === "server_error" ||
    event.type === "application_error" ||
    event.type === "http_request_failed" ||
    (event.statusCode !== undefined && event.statusCode >= 500)
  ) {
    return "error";
  }
  if (event.statusCode !== undefined && event.statusCode >= 400) {
    return "rejected";
  }
  if (
    event.type === "http_request_completed" ||
    event.type === "service_lifecycle"
  ) {
    return "success";
  }
  if (event.type === "http_request_started") return "observed";
  return "rejected";
}

function safeStatusCode(value: number | undefined): number | undefined {
  return typeof value === "number" &&
    Number.isInteger(value) &&
    value >= 100 &&
    value <= 599
    ? value
    : undefined;
}

function safeDuration(value: number | undefined): number | undefined {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
    ? Math.round(value * 1000) / 1000
    : undefined;
}

function monitorFingerprint(namespace: string, value: string): string {
  return `${namespace}_${hashMonitorValue(`${namespace}:${value}`).slice(0, 16)}`;
}

function optionalText(
  value: string | undefined,
  maxLength: number,
): string | undefined {
  return value ? safeText(value, maxLength) : undefined;
}

function safeText(value: string, maxLength: number): string {
  const sanitized = value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(
      /https:\/\/(?:[^\s/]+\.)?discord(?:app)?\.com\/api\/webhooks\/[^\s]+/gi,
      "[REDACTED_WEBHOOK]",
    )
    .replace(/\bBearer\s+[A-Za-z0-9._~+\/-]+=*/gi, "Bearer [REDACTED]")
    .replace(
      /((?:api[_ -]?key|secret|password|token|signature|proof|cookie)\s*[:=]\s*)\S+/gi,
      "$1[REDACTED]",
    )
    .trim();
  return (sanitized || "n/a").slice(0, maxLength);
}

function sanitizeMetadata(
  value: unknown,
  key = "",
  depth = 0,
): unknown {
  if (depth > 3) return "[TRUNCATED]";
  if (/password|secret|token|authorization|cookie|api[_-]?key|signing|proof|webhook|private[_-]?key/i.test(key)) {
    return "[REDACTED]";
  }
  if (/license|generated[_-]?codes?|^codes?$|^keys?$|gpu|hwid|hardware|^ip$|ip[_-]?address/i.test(key)) {
    return "[REDACTED_IDENTIFIER]";
  }
  if (Array.isArray(value)) {
    return value.slice(0, 30).map((item) => sanitizeMetadata(item, key, depth + 1));
  }
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .slice(0, 30)
        .map(([childKey, childValue]) => [
          safeText(childKey, 80),
          sanitizeMetadata(childValue, childKey, depth + 1),
        ]),
    );
  }
  if (typeof value === "string") return safeText(value, 500);
  if (typeof value === "boolean" || typeof value === "number" || value === null) {
    return value;
  }
  return undefined;
}
