import crypto from "node:crypto";
import { constants } from "node:fs";
import { lstat, open, type FileHandle } from "node:fs/promises";
import { env } from "../config/env.js";

export type ArtifactMetadata = {
  id: string;
  sha256: string;
  size: number;
  chunkSize: number;
};

type ArtifactFileIdentity = {
  device: string;
  inode: string;
  size: string;
  modifiedAtMs: string;
  changedAtMs: string;
};

export type ArtifactFileOptions = {
  path: string;
  id: string;
  sha256: string;
  maxBytes: number;
  chunkSize: number;
};

export class ArtifactFileService {
  private handle: FileHandle | null = null;
  private metadataValue: ArtifactMetadata | null = null;
  private identityValue: ArtifactFileIdentity | null = null;

  constructor(
    private readonly options: ArtifactFileOptions = {
      path: env.V2_ARTIFACT_PATH,
      id: env.V2_ARTIFACT_ID,
      sha256: env.V2_ARTIFACT_SHA256,
      maxBytes: env.V2_ARTIFACT_MAX_BYTES,
      chunkSize: env.V2_ARTIFACT_CHUNK_BYTES
    }
  ) {
    if (
      !options.path ||
      !options.id ||
      !/^[0-9a-f]{64}$/.test(options.sha256) ||
      !Number.isSafeInteger(options.maxBytes) ||
      options.maxBytes < 1 ||
      !Number.isSafeInteger(options.chunkSize) ||
      options.chunkSize < 1 ||
      options.chunkSize > options.maxBytes
    ) {
      throw new Error("V2 artifact file configuration is invalid");
    }
  }

  async connect(): Promise<void> {
    if (this.handle) {
      return;
    }
    if (process.platform === "win32") {
      const pathStat = await lstat(this.options.path);
      if (pathStat.isSymbolicLink()) {
        throw new Error("V2 artifact path must not be a symbolic link");
      }
    }
    const noFollow = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
    const handle = await open(
      this.options.path,
      constants.O_RDONLY | noFollow
    );
    try {
      const stat = await handle.stat();
      if (
        !stat.isFile() ||
        stat.size < 1 ||
        stat.size > this.options.maxBytes ||
        !Number.isSafeInteger(stat.size)
      ) {
        throw new Error(
          "V2 artifact must be a non-empty regular file within the configured size limit"
        );
      }
      const initialIdentity = fileIdentity(stat);
      const digest = await hashFile(handle, stat.size);
      const finalIdentity = fileIdentity(await handle.stat());
      if (!sameFileIdentity(initialIdentity, finalIdentity)) {
        throw new Error("V2 artifact changed while it was being verified");
      }
      if (digest !== this.options.sha256) {
        throw new Error(
          "V2 artifact file SHA-256 does not match V2_ARTIFACT_SHA256"
        );
      }
      this.handle = handle;
      this.metadataValue = {
        id: this.options.id,
        sha256: digest,
        size: stat.size,
        chunkSize: this.options.chunkSize
      };
      this.identityValue = finalIdentity;
    } catch (error) {
      await handle.close().catch(() => undefined);
      throw error;
    }
  }

  async disconnect(): Promise<void> {
    const handle = this.handle;
    this.handle = null;
    this.metadataValue = null;
    this.identityValue = null;
    await handle?.close();
  }

  metadata(): ArtifactMetadata {
    if (!this.metadataValue) {
      throw new Error("V2 artifact file service is not connected");
    }
    return { ...this.metadataValue };
  }

  async readChunk(offset: number): Promise<Buffer> {
    const handle = this.handle;
    const metadata = this.metadataValue;
    const identity = this.identityValue;
    if (
      !handle ||
      !metadata ||
      !identity ||
      !Number.isSafeInteger(offset) ||
      offset < 0 ||
      offset >= metadata.size ||
      offset % metadata.chunkSize !== 0
    ) {
      throw new Error("Invalid V2 artifact chunk offset");
    }
    const length = Math.min(metadata.chunkSize, metadata.size - offset);
    const buffer = Buffer.allocUnsafe(length);
    try {
      if (!sameFileIdentity(fileIdentity(await handle.stat()), identity)) {
        throw new Error("V2 artifact changed after startup verification");
      }
      const result = await handle.read(buffer, 0, length, offset);
      if (result.bytesRead !== length) {
        throw new Error("Unable to read the complete V2 artifact chunk");
      }
      if (!sameFileIdentity(fileIdentity(await handle.stat()), identity)) {
        throw new Error("V2 artifact changed during a chunk read");
      }
      return buffer;
    } catch (error) {
      buffer.fill(0);
      throw error;
    }
  }

  async healthCheck(): Promise<boolean> {
    if (!this.handle || !this.metadataValue || !this.identityValue) {
      return false;
    }
    try {
      const stat = await this.handle.stat();
      return (
        stat.isFile() &&
        stat.size === this.metadataValue.size &&
        sameFileIdentity(fileIdentity(stat), this.identityValue)
      );
    } catch {
      return false;
    }
  }
}

function fileIdentity(stat: Awaited<ReturnType<FileHandle["stat"]>>): ArtifactFileIdentity {
  return {
    device: stat.dev.toString(),
    inode: stat.ino.toString(),
    size: stat.size.toString(),
    modifiedAtMs: stat.mtimeMs.toString(),
    changedAtMs: stat.ctimeMs.toString()
  };
}

function sameFileIdentity(
  left: ArtifactFileIdentity,
  right: ArtifactFileIdentity
): boolean {
  return (
    left.device === right.device &&
    left.inode === right.inode &&
    left.size === right.size &&
    left.modifiedAtMs === right.modifiedAtMs &&
    left.changedAtMs === right.changedAtMs
  );
}

async function hashFile(handle: FileHandle, size: number): Promise<string> {
  const hash = crypto.createHash("sha256");
  const buffer = Buffer.allocUnsafe(Math.min(64 * 1024, size));
  let offset = 0;
  try {
    while (offset < size) {
      const length = Math.min(buffer.length, size - offset);
      const result = await handle.read(buffer, 0, length, offset);
      if (result.bytesRead !== length) {
        throw new Error("Unable to hash the complete V2 artifact file");
      }
      hash.update(buffer.subarray(0, result.bytesRead));
      offset += result.bytesRead;
    }
    return hash.digest("hex");
  } finally {
    buffer.fill(0);
  }
}
