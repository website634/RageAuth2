import crypto from "node:crypto";
import { constants, createReadStream } from "node:fs";
import { lstat, mkdir, open, type FileHandle } from "node:fs/promises";
import { dirname } from "node:path";
import { parseStrictUtf8Json } from "../utils/strictJson.js";

const GENESIS_MAC = "0".repeat(64);
const MAX_EVENT_BYTES = 16 * 1024;
const MAX_BATCH_RECORDS = 50;
const MAX_LINE_BYTES = 256 * 1024;
const MAX_DEDUPE_ENTRIES = 100_000;

type AuditState = {
  sequence: number;
  mac: string;
};

type BatchResult = {
  acceptedCount: number;
  cursor: string;
};

type DedupeEntry = {
  digest: string;
  result: BatchResult;
};

export class SingleHostAuditStore {
  private handle: FileHandle | null = null;
  private state: AuditState = { sequence: 0, mac: GENESIS_MAC };
  private fileIdentity = "";
  private healthy = false;
  private readonly dedupe = new Map<string, DedupeEntry>();
  private appendTail: Promise<void> = Promise.resolve();

  constructor(
    private readonly path: string,
    private readonly maximumBytes: number,
    private readonly chainKey: Buffer,
    private readonly recordKey: Buffer
  ) {}

  async connect(): Promise<void> {
    await mkdir(dirname(this.path), { recursive: true, mode: 0o750 });
    const existing = await lstat(this.path).catch((error: unknown) => {
      if (isMissing(error)) return null;
      throw error;
    });
    if (existing && (!existing.isFile() || existing.isSymbolicLink())) {
      throw new Error("Collector audit target is not a regular file");
    }
    await this.verifyExistingFile();
    this.handle = await open(
      this.path,
      constants.O_APPEND |
        constants.O_CREAT |
        constants.O_WRONLY |
        (process.platform === "win32" ? 0 : constants.O_NOFOLLOW),
      0o640
    );
    await this.handle.chmod(0o640);
    this.fileIdentity = await readFileIdentity(this.path);
    this.healthy = true;
  }

  async appendBatch(requestId: string, records: unknown[]): Promise<BatchResult> {
    const job = this.appendTail.then(() =>
      this.appendBatchExclusive(requestId, records)
    );
    this.appendTail = job.then(() => undefined, () => undefined);
    return job;
  }

  async healthCheck(): Promise<boolean> {
    await this.appendTail;
    if (!this.healthy || !this.handle) {
      return false;
    }
    try {
      return (await readFileIdentity(this.path)) === this.fileIdentity;
    } catch {
      return false;
    }
  }

  async close(): Promise<void> {
    await this.appendTail;
    this.healthy = false;
    await this.handle?.close();
    this.handle = null;
    this.chainKey.fill(0);
    this.recordKey.fill(0);
  }

  private async appendBatchExclusive(
    requestId: string,
    records: unknown[]
  ): Promise<BatchResult> {
    if (!this.healthy || !this.handle) {
      throw new Error("Collector audit storage is unavailable");
    }
    if (!/^[A-Za-z0-9_-]{24}$/.test(requestId)) {
      throw new Error("Audit request ID is invalid");
    }
    if (
      !Array.isArray(records) ||
      records.length < 1 ||
      records.length > MAX_BATCH_RECORDS
    ) {
      throw new Error("Audit record batch is outside its allowed size");
    }
    for (const record of records) {
      validateGatewayAuditRecord(record, this.recordKey);
    }

    const recordsJson = JSON.stringify(records);
    const recordsDigest = sha256(recordsJson);
    const prior = this.dedupe.get(requestId);
    if (prior) {
      if (!timingSafeHexEqual(prior.digest, recordsDigest)) {
        throw new Error("Audit request ID was reused with different records");
      }
      return prior.result;
    }
    if ((await readFileIdentity(this.path)) !== this.fileIdentity) {
      this.healthy = false;
      throw new Error("Collector audit file changed outside the service");
    }
    if (this.state.sequence >= Number.MAX_SAFE_INTEGER) {
      this.healthy = false;
      throw new Error("Collector audit sequence is exhausted");
    }

    const sequence = this.state.sequence + 1;
    const unsigned = {
      schema: "rageauth.remote_audit_batch.v1",
      sequence,
      previous_mac: this.state.mac,
      request_id: requestId,
      records_sha256: recordsDigest,
      accepted_count: records.length,
      received_at: new Date().toISOString(),
      records
    };
    const mac = chainMac(unsigned, this.chainKey);
    const line = `${JSON.stringify({
      ...unsigned,
      integrity: {
        algorithm: "hmac-sha256",
        mac
      }
    })}\n`;
    const lineBytes = Buffer.from(line, "utf8");
    try {
      const current = await this.handle.stat();
      if (
        !current.isFile() ||
        current.size + lineBytes.length > this.maximumBytes
      ) {
        this.healthy = false;
        throw new Error("Collector audit file reached its configured limit");
      }
      const write = await this.handle.write(
        lineBytes,
        0,
        lineBytes.length,
        null
      );
      if (write.bytesWritten !== lineBytes.length) {
        this.healthy = false;
        throw new Error("Collector audit append was incomplete");
      }
      await this.handle.datasync();
    } finally {
      lineBytes.fill(0);
    }

    this.state = { sequence, mac };
    this.fileIdentity = await readFileIdentity(this.path);
    const result = {
      acceptedCount: records.length,
      cursor: `${sequence}:${mac.slice(0, 24)}`
    };
    rememberDedupe(this.dedupe, requestId, {
      digest: recordsDigest,
      result
    });
    return result;
  }

  private async verifyExistingFile(): Promise<void> {
    const stat = await lstat(this.path).catch((error: unknown) => {
      if (isMissing(error)) return null;
      throw error;
    });
    if (!stat || stat.size === 0) {
      this.state = { sequence: 0, mac: GENESIS_MAC };
      return;
    }
    if (stat.size > this.maximumBytes) {
      throw new Error("Collector audit file exceeds its configured limit");
    }

    let pending = Buffer.alloc(0);
    let state: AuditState = { sequence: 0, mac: GENESIS_MAC };
    try {
      for await (const raw of createReadStream(this.path, {
        highWaterMark: 64 * 1024
      })) {
        const chunk = Buffer.from(raw);
        const combined = pending.length
          ? Buffer.concat([pending, chunk])
          : chunk;
        pending.fill(0);
        pending = Buffer.alloc(0);
        let offset = 0;
        for (;;) {
          const newline = combined.indexOf(0x0a, offset);
          if (newline < 0) break;
          const line = combined.subarray(offset, newline);
          if (line.length < 2 || line.length > MAX_LINE_BYTES) {
            throw new Error("Collector audit line has an invalid size");
          }
          state = this.verifyLine(line, state);
          offset = newline + 1;
        }
        if (offset < combined.length) {
          pending = Buffer.from(combined.subarray(offset));
          if (pending.length > MAX_LINE_BYTES) {
            throw new Error("Collector audit line exceeds its size limit");
          }
        }
        combined.fill(0);
      }
      if (pending.length !== 0) {
        throw new Error("Collector audit file ends with a partial line");
      }
      this.state = state;
    } finally {
      pending.fill(0);
    }
  }

  private verifyLine(line: Buffer, previous: AuditState): AuditState {
    const parsed = parseStrictUtf8Json(line);
    if (!isRecord(parsed)) {
      throw new Error("Collector audit line is not an object");
    }
    const canonical = Buffer.from(JSON.stringify(parsed), "utf8");
    try {
      if (!canonical.equals(line)) {
        throw new Error("Collector audit line is not canonical JSON");
      }
    } finally {
      canonical.fill(0);
    }
    const integrity = parsed.integrity;
    if (
      !isRecord(integrity) ||
      Object.keys(integrity).sort().join(",") !== "algorithm,mac" ||
      integrity.algorithm !== "hmac-sha256" ||
      typeof integrity.mac !== "string" ||
      !/^[0-9a-f]{64}$/.test(integrity.mac)
    ) {
      throw new Error("Collector audit integrity block is invalid");
    }
    const { integrity: _integrity, ...unsigned } = parsed;
    if (
      unsigned.schema !== "rageauth.remote_audit_batch.v1" ||
      !Number.isSafeInteger(unsigned.sequence) ||
      unsigned.sequence !== previous.sequence + 1 ||
      unsigned.previous_mac !== previous.mac ||
      typeof unsigned.request_id !== "string" ||
      !/^[A-Za-z0-9_-]{24}$/.test(unsigned.request_id) ||
      typeof unsigned.records_sha256 !== "string" ||
      !/^[0-9a-f]{64}$/.test(unsigned.records_sha256) ||
      !Array.isArray(unsigned.records) ||
      unsigned.records.length < 1 ||
      unsigned.records.length > MAX_BATCH_RECORDS ||
      unsigned.accepted_count !== unsigned.records.length ||
      typeof unsigned.received_at !== "string" ||
      !Number.isFinite(Date.parse(unsigned.received_at))
    ) {
      throw new Error("Collector audit line fields are invalid");
    }
    for (const record of unsigned.records) {
      validateGatewayAuditRecord(record, this.recordKey);
    }
    const recordsDigest = sha256(JSON.stringify(unsigned.records));
    if (!timingSafeHexEqual(recordsDigest, unsigned.records_sha256)) {
      throw new Error("Collector audit record digest is invalid");
    }
    const expected = chainMac(unsigned, this.chainKey);
    if (!timingSafeHexEqual(expected, integrity.mac)) {
      throw new Error("Collector audit chain MAC is invalid");
    }
    const result = {
      acceptedCount: unsigned.records.length,
      cursor: `${unsigned.sequence}:${integrity.mac.slice(0, 24)}`
    };
    rememberDedupe(this.dedupe, unsigned.request_id, {
      digest: recordsDigest,
      result
    });
    return {
      sequence: unsigned.sequence,
      mac: integrity.mac
    };
  }
}

function validateGatewayAuditRecord(value: unknown, key: Buffer): void {
  if (!isRecord(value)) {
    throw new Error("Gateway audit record is not an object");
  }
  const serialized = JSON.stringify(value);
  if (Buffer.byteLength(serialized, "utf8") > MAX_EVENT_BYTES) {
    throw new Error("Gateway audit record exceeds its size limit");
  }
  const integrity = value.integrity;
  if (
    value.schema !== "rageauth.security_event.v2" ||
    !isRecord(integrity) ||
    Object.keys(integrity).sort().join(",") !== "algorithm,mac" ||
    integrity.algorithm !== "hmac-sha256" ||
    typeof integrity.mac !== "string" ||
    !/^[0-9a-f]{64}$/.test(integrity.mac)
  ) {
    throw new Error("Gateway audit record integrity metadata is invalid");
  }
  const { integrity: _integrity, ...record } = value;
  const expected = crypto
    .createHmac("sha256", key)
    .update(`security-audit-record-v2:${JSON.stringify(record)}`, "utf8")
    .digest("hex");
  if (!timingSafeHexEqual(expected, integrity.mac)) {
    throw new Error("Gateway audit record authentication failed");
  }
}

function chainMac(value: Record<string, unknown>, key: Buffer): string {
  return crypto
    .createHmac("sha256", key)
    .update(`rageauth-single-host-audit-v1:${JSON.stringify(value)}`, "utf8")
    .digest("hex");
}

function sha256(value: string): string {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

function timingSafeHexEqual(left: string, right: unknown): boolean {
  if (
    !/^[0-9a-f]{64}$/.test(left) ||
    typeof right !== "string" ||
    !/^[0-9a-f]{64}$/.test(right)
  ) {
    return false;
  }
  const a = Buffer.from(left, "hex");
  const b = Buffer.from(right, "hex");
  try {
    return crypto.timingSafeEqual(a, b);
  } finally {
    a.fill(0);
    b.fill(0);
  }
}

function rememberDedupe(
  map: Map<string, DedupeEntry>,
  requestId: string,
  entry: DedupeEntry
): void {
  map.set(requestId, entry);
  while (map.size > MAX_DEDUPE_ENTRIES) {
    const oldest = map.keys().next().value as string | undefined;
    if (!oldest) break;
    map.delete(oldest);
  }
}

async function readFileIdentity(path: string): Promise<string> {
  const stat = await lstat(path, { bigint: true });
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw new Error("Collector audit target is not a regular file");
  }
  return [stat.dev, stat.ino, stat.size, stat.mtimeNs, stat.ctimeNs].join(":");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function isMissing(error: unknown): boolean {
  return Boolean(
    error &&
      typeof error === "object" &&
      "code" in error &&
      (error as { code?: unknown }).code === "ENOENT"
  );
}
