import crypto from "node:crypto";
import { parseStrictUtf8Json } from "../utils/strictJson.js";

type ActiveSessionRecord = {
  version: 1;
  state: "active";
  encrypted_core_token: string;
  created_at: string;
};

type SupersededSessionRecord = {
  version: 1;
  state: "superseded";
  encrypted_replacement_token: string;
  created_at: string;
};

type ClosingSessionRecord = {
  version: 1;
  state: "closing";
  encrypted_core_token: string;
  created_at: string;
};

type SessionRecord =
  | ActiveSessionRecord
  | SupersededSessionRecord
  | ClosingSessionRecord;

type SessionEnvelope = {
  version: 1;
  payload: SessionRecord;
  mac: string;
};

export type DecodedAdapterSession =
  | {
      state: "active";
      key: string;
      serialized: string;
      coreToken: string;
    }
  | {
      state: "superseded";
      key: string;
      serialized: string;
      replacementToken: string;
    }
  | {
      state: "closing";
      key: string;
      serialized: string;
      coreToken: string;
    };

export class CoreAdapterSessionCodec {
  constructor(
    private readonly indexKey: Buffer,
    private readonly encryptionKey: Buffer,
    private readonly recordSigningKey: Buffer,
    private readonly maximumRecordAgeSeconds: number
  ) {
    for (const [name, key] of [
      ["index", indexKey],
      ["encryption", encryptionKey],
      ["record signing", recordSigningKey]
    ] as const) {
      if (key.length !== 32) {
        throw new Error(`Core-adapter ${name} key must contain 32 bytes`);
      }
    }
  }

  createActive(coreToken: string): {
    token: string;
    key: string;
    serialized: string;
  } {
    if (!isOpaqueCoreToken(coreToken)) {
      throw new Error("Core session token is invalid");
    }
    const token = `ca2_${crypto.randomBytes(32).toString("base64url")}`;
    const key = this.tokenKey(token);
    const createdAt = new Date().toISOString();
    const record: ActiveSessionRecord = {
      version: 1,
      state: "active",
      encrypted_core_token: this.encryptValue(
        coreToken,
        key,
        "core-token",
        createdAt
      ),
      created_at: createdAt
    };
    return { token, key, serialized: this.seal(key, record) };
  }

  createSuperseded(
    oldToken: string,
    replacementToken: string
  ): { key: string; serialized: string } {
    if (!isAdapterToken(oldToken) || !isAdapterToken(replacementToken)) {
      throw new Error("Core-adapter session rotation token is invalid");
    }
    const key = this.tokenKey(oldToken);
    const createdAt = new Date().toISOString();
    const record: SupersededSessionRecord = {
      version: 1,
      state: "superseded",
      encrypted_replacement_token: this.encryptValue(
        replacementToken,
        key,
        "replacement-token",
        createdAt
      ),
      created_at: createdAt
    };
    return { key, serialized: this.seal(key, record) };
  }

  createClosing(
    token: string,
    coreToken: string
  ): { key: string; serialized: string } {
    if (!isAdapterToken(token) || !isOpaqueCoreToken(coreToken)) {
      throw new Error("Core-adapter closing session is invalid");
    }
    const key = this.tokenKey(token);
    const createdAt = new Date().toISOString();
    const record: ClosingSessionRecord = {
      version: 1,
      state: "closing",
      encrypted_core_token: this.encryptValue(
        coreToken,
        key,
        "closing-core-token",
        createdAt
      ),
      created_at: createdAt
    };
    return { key, serialized: this.seal(key, record) };
  }

  decode(token: string, serialized: string): DecodedAdapterSession {
    if (!isAdapterToken(token) || serialized.length < 64 || serialized.length > 16_384) {
      throw new Error("Core-adapter session record is invalid");
    }
    const key = this.tokenKey(token);
    const bytes = Buffer.from(serialized, "utf8");
    let parsed: unknown;
    try {
      parsed = parseStrictUtf8Json(bytes);
    } finally {
      bytes.fill(0);
    }
    if (
      !isRecord(parsed) ||
      !hasExactKeys(parsed, ["mac", "payload", "version"]) ||
      parsed.version !== 1 ||
      typeof parsed.mac !== "string" ||
      !/^[A-Za-z0-9_-]{43}$/.test(parsed.mac) ||
      !isRecord(parsed.payload)
    ) {
      throw new Error("Core-adapter session record is invalid");
    }
    const payload = parsePayload(parsed.payload);
    const expectedMac = this.recordMac(key, payload);
    if (!timingSafeTextEqual(parsed.mac, expectedMac)) {
      throw new Error("Core-adapter session record integrity failed");
    }
    assertFreshTimestamp(payload.created_at, this.maximumRecordAgeSeconds);
    if (payload.state === "active" || payload.state === "closing") {
      const coreToken = this.decryptValue(
        payload.encrypted_core_token,
        key,
        payload.state === "active" ? "core-token" : "closing-core-token",
        payload.created_at
      );
      if (!isOpaqueCoreToken(coreToken)) {
        throw new Error("Core-adapter session token is invalid");
      }
      return {
        state: payload.state,
        key,
        serialized,
        coreToken
      };
    }
    const replacementToken = this.decryptValue(
      payload.encrypted_replacement_token,
      key,
      "replacement-token",
      payload.created_at
    );
    if (!isAdapterToken(replacementToken)) {
      throw new Error("Core-adapter replacement token is invalid");
    }
    return {
      state: "superseded",
      key,
      serialized,
      replacementToken
    };
  }

  tokenKey(token: string): string {
    if (!isAdapterToken(token)) {
      throw new Error("Core-adapter token is invalid");
    }
    return crypto
      .createHmac("sha256", this.indexKey)
      .update(`rageauth-core-adapter-session-index-v1\n${token}`, "utf8")
      .digest("hex");
  }

  private seal(key: string, payload: SessionRecord): string {
    const envelope: SessionEnvelope = {
      version: 1,
      payload,
      mac: this.recordMac(key, payload)
    };
    return JSON.stringify(envelope);
  }

  private recordMac(key: string, payload: SessionRecord): string {
    return crypto
      .createHmac("sha256", this.recordSigningKey)
      .update(
        `rageauth-core-adapter-session-record-v1\n${key}\n${JSON.stringify(payload)}`,
        "utf8"
      )
      .digest("base64url");
  }

  private encryptValue(
    value: string,
    key: string,
    field: string,
    createdAt: string
  ): string {
    const plaintext = Buffer.from(value, "utf8");
    const iv = crypto.randomBytes(12);
    const aad = Buffer.from(
      `rageauth-core-adapter-session-value-v1\n${key}\n${field}\n${createdAt}`,
      "utf8"
    );
    let ciphertext: Buffer | null = null;
    let tag: Buffer | null = null;
    try {
      const cipher = crypto.createCipheriv("aes-256-gcm", this.encryptionKey, iv);
      cipher.setAAD(aad);
      ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      tag = cipher.getAuthTag();
      return `v1.${iv.toString("base64url")}.${ciphertext.toString("base64url")}.${tag.toString("base64url")}`;
    } finally {
      plaintext.fill(0);
      iv.fill(0);
      aad.fill(0);
      ciphertext?.fill(0);
      tag?.fill(0);
    }
  }

  private decryptValue(
    value: string,
    key: string,
    field: string,
    createdAt: string
  ): string {
    const match = value.match(
      /^v1\.([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]{1,8192})\.([A-Za-z0-9_-]{22})$/
    );
    if (!match) {
      throw new Error("Core-adapter encrypted session value is invalid");
    }
    const iv = decodeCanonicalBase64Url(match[1]!, 12);
    const ciphertext = decodeCanonicalBase64UrlRange(match[2]!, 1, 6_144);
    const tag = decodeCanonicalBase64Url(match[3]!, 16);
    const aad = Buffer.from(
      `rageauth-core-adapter-session-value-v1\n${key}\n${field}\n${createdAt}`,
      "utf8"
    );
    let plaintext: Buffer | null = null;
    try {
      const decipher = crypto.createDecipheriv(
        "aes-256-gcm",
        this.encryptionKey,
        iv
      );
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      plaintext = Buffer.concat([
        decipher.update(ciphertext),
        decipher.final()
      ]);
      const result = plaintext.toString("utf8");
      plaintext.fill(0);
      plaintext = null;
      return result;
    } finally {
      iv.fill(0);
      ciphertext.fill(0);
      tag.fill(0);
      aad.fill(0);
      plaintext?.fill(0);
    }
  }
}

function parsePayload(value: Record<string, unknown>): SessionRecord {
  if (
    value.version !== 1 ||
    value.state !== "active" &&
      value.state !== "superseded" &&
      value.state !== "closing" ||
    typeof value.created_at !== "string"
  ) {
    throw new Error("Core-adapter session record is invalid");
  }
  if (value.state === "active" || value.state === "closing") {
    if (
      !hasExactKeys(value, [
        "created_at",
        "encrypted_core_token",
        "state",
        "version"
      ]) ||
      typeof value.encrypted_core_token !== "string"
    ) {
      throw new Error("Core-adapter active session record is invalid");
    }
    return value as ActiveSessionRecord | ClosingSessionRecord;
  }
  if (
    !hasExactKeys(value, [
      "created_at",
      "encrypted_replacement_token",
      "state",
      "version"
    ]) ||
    typeof value.encrypted_replacement_token !== "string"
  ) {
    throw new Error("Core-adapter superseded session record is invalid");
  }
  return value as SupersededSessionRecord;
}

function assertFreshTimestamp(value: string, maximumAgeSeconds: number): void {
  if (
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value) ||
    !Number.isFinite(Date.parse(value))
  ) {
    throw new Error("Core-adapter session timestamp is invalid");
  }
  const age = Date.now() - Date.parse(value);
  if (age < -60_000 || age > (maximumAgeSeconds + 60) * 1_000) {
    throw new Error("Core-adapter session record is outside its validity window");
  }
}

function decodeCanonicalBase64Url(value: string, bytes: number): Buffer {
  const decoded = Buffer.from(value, "base64url");
  if (decoded.length !== bytes || decoded.toString("base64url") !== value) {
    decoded.fill(0);
    throw new Error("Core-adapter session encoding is invalid");
  }
  return decoded;
}

function decodeCanonicalBase64UrlRange(
  value: string,
  minimumBytes: number,
  maximumBytes: number
): Buffer {
  const decoded = Buffer.from(value, "base64url");
  if (
    decoded.length < minimumBytes ||
    decoded.length > maximumBytes ||
    decoded.toString("base64url") !== value
  ) {
    decoded.fill(0);
    throw new Error("Core-adapter session encoding is invalid");
  }
  return decoded;
}

function isAdapterToken(value: string): boolean {
  return /^ca2_[A-Za-z0-9_-]{43}$/.test(value);
}

function isOpaqueCoreToken(value: string): boolean {
  return value.length >= 8 && value.length <= 4_096 && /^[\x21-\x7e]+$/.test(value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function hasExactKeys(
  value: Record<string, unknown>,
  keys: readonly string[]
): boolean {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  return actual.length === expected.length &&
    actual.every((key, index) => key === expected[index]);
}

function timingSafeTextEqual(left: string, right: string): boolean {
  const leftBytes = Buffer.from(left, "utf8");
  const rightBytes = Buffer.from(right, "utf8");
  try {
    return leftBytes.length === rightBytes.length &&
      crypto.timingSafeEqual(leftBytes, rightBytes);
  } finally {
    leftBytes.fill(0);
    rightBytes.fill(0);
  }
}
