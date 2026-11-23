import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  mkdir,
  mkdtemp,
  rm,
  symlink,
  writeFile
} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

Object.assign(process.env, {
  NODE_ENV: "test",
  RAGEAUTH_BASE_URL: "http://127.0.0.1:1/api/integration",
  RAGEAUTH_API_KEY: "artifact-file-test-key",
  RAGEAUTH_API_SECRET: "artifact-file-test-secret",
  BACKEND_SESSION_SECRET: "b".repeat(64),
  SESSION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("base64"),
  ALLOWED_LOADER_VERSIONS: "2.0.0-test",
  V2_ENABLED: "false",
  LEGACY_PROTOCOL_ENABLED: "false"
});

test("artifact file service pins and verifies one immutable file handle", async (context) => {
  const directory = await mkdtemp(
    path.join(os.tmpdir(), "rageauth-artifact-file-")
  );
  try {
    const { ArtifactFileService } = await import(
      "../dist/services/artifactFile.service.js"
    );
    const artifactPath = path.join(directory, "loader.bin");
    const artifact = crypto.randomBytes(2_500);
    const digest = sha256(artifact);
    await writeFile(artifactPath, artifact);

    const service = new ArtifactFileService({
      path: artifactPath,
      id: "loader-test",
      sha256: digest,
      maxBytes: 4_096,
      chunkSize: 1_024
    });
    await service.connect();
    await service.connect();
    assert.deepEqual(service.metadata(), {
      id: "loader-test",
      sha256: digest,
      size: artifact.length,
      chunkSize: 1_024
    });
    assert.deepEqual(
      await service.readChunk(0),
      artifact.subarray(0, 1_024)
    );
    assert.deepEqual(
      await service.readChunk(1_024),
      artifact.subarray(1_024, 2_048)
    );
    assert.deepEqual(
      await service.readChunk(2_048),
      artifact.subarray(2_048)
    );
    await assert.rejects(service.readChunk(-1), /Invalid V2 artifact/);
    await assert.rejects(service.readChunk(1), /Invalid V2 artifact/);
    await assert.rejects(
      service.readChunk(artifact.length),
      /Invalid V2 artifact/
    );
    assert.equal(await service.healthCheck(), true);

    await writeFile(artifactPath, crypto.randomBytes(artifact.length));
    assert.equal(await service.healthCheck(), false);
    await assert.rejects(
      service.readChunk(0),
      /artifact changed/
    );
    await service.disconnect();
    await service.disconnect();
    assert.equal(await service.healthCheck(), false);

    await context.test("wrong digest fails before metadata is exposed", async () => {
      const wrongHash = new ArtifactFileService({
        path: artifactPath,
        id: "loader-test",
        sha256: "0".repeat(64),
        maxBytes: 4_096,
        chunkSize: 1_024
      });
      await assert.rejects(
        wrongHash.connect(),
        /SHA-256 does not match/
      );
      assert.throws(
        () => wrongHash.metadata(),
        /not connected/
      );
      assert.equal(await wrongHash.healthCheck(), false);
    });

    await context.test("directories and empty files fail closed", async () => {
      const nestedDirectory = path.join(directory, "not-an-artifact");
      await mkdir(nestedDirectory);
      const directoryService = new ArtifactFileService({
        path: nestedDirectory,
        id: "loader-test",
        sha256: "0".repeat(64),
        maxBytes: 4_096,
        chunkSize: 1_024
      });
      await assert.rejects(directoryService.connect(), /regular file/);

      const emptyPath = path.join(directory, "empty.bin");
      await writeFile(emptyPath, Buffer.alloc(0));
      const emptyService = new ArtifactFileService({
        path: emptyPath,
        id: "loader-test",
        sha256: sha256(Buffer.alloc(0)),
        maxBytes: 4_096,
        chunkSize: 1_024
      });
      await assert.rejects(emptyService.connect(), /non-empty regular file/);
    });

    await context.test(
      "symbolic-link artifact paths are rejected when the platform permits links",
      async (subtest) => {
        const linkPath = path.join(directory, "loader-link.bin");
        try {
          await symlink(artifactPath, linkPath, "file");
        } catch (error) {
          if (
            error &&
            typeof error === "object" &&
            "code" in error &&
            ["EPERM", "EACCES", "ENOTSUP"].includes(String(error.code))
          ) {
            subtest.skip("symbolic links are unavailable in this test environment");
            return;
          }
          throw error;
        }
        const linkService = new ArtifactFileService({
          path: linkPath,
          id: "loader-test",
          sha256: sha256(await serviceBytes(artifactPath)),
          maxBytes: 4_096,
          chunkSize: 1_024
        });
        await assert.rejects(
          linkService.connect(),
          /symbolic link|ELOOP/
        );
      }
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

async function serviceBytes(filePath) {
  const { readFile } = await import("node:fs/promises");
  return readFile(filePath);
}
