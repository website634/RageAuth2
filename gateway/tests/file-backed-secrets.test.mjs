import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";

const root = fs.mkdtempSync(
  path.join(os.tmpdir(), "rageauth-file-secrets-")
);

after(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

test("file-backed configuration accepts one bounded value per file", () => {
  const result = runImport();
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /CONFIG_OK/);
});

test("file-backed configuration rejects inline and file ambiguity", () => {
  const result = runImport({
    RAGEAUTH_API_KEY: "also-inline"
  });
  assert.notEqual(result.status, 0);
  assert.match(
    result.stderr,
    /RAGEAUTH_API_KEY and RAGEAUTH_API_KEY_FILE cannot both be configured/
  );
});

test("file-backed configuration rejects relative paths", () => {
  const result = runImport({
    RAGEAUTH_API_KEY_FILE: "relative-secret"
  });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /RAGEAUTH_API_KEY_FILE must be an absolute path/);
});

test("file-backed configuration rejects multiline values", () => {
  const malformed = writeSecret("multiline", "first\nsecond");
  const result = runImport({
    RAGEAUTH_API_KEY_FILE: malformed
  });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /must contain exactly one non-empty UTF-8 value/);
});

test("file-backed configuration rejects symbolic links when supported", (t) => {
  const target = writeSecret("symlink-target", "symlink-secret");
  const link = path.join(root, "symlink");
  try {
    fs.symlinkSync(target, link, "file");
  } catch {
    t.skip("The current Windows account cannot create symbolic links");
    return;
  }
  const result = runImport({
    RAGEAUTH_API_KEY_FILE: link
  });
  assert.notEqual(result.status, 0);
});

function runImport(overrides = {}) {
  const apiKey = writeSecret("api-key", "file-api-key");
  const apiSecret = writeSecret("api-secret", "file-api-secret");
  const backendSecret = writeSecret("backend", "b".repeat(64));
  const sessionKey = writeSecret(
    "session",
    Buffer.alloc(32, 7).toString("base64")
  );
  return spawnSync(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      "import('./dist/config/env.js').then(()=>console.log('CONFIG_OK'))"
    ],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        NODE_ENV: "test",
        REQUIRE_FILE_BACKED_SECRETS: "true",
        RAGEAUTH_BASE_URL: "https://auth.example.invalid/api/integration",
        RAGEAUTH_API_KEY_FILE: apiKey,
        RAGEAUTH_API_SECRET_FILE: apiSecret,
        BACKEND_SESSION_SECRET_FILE: backendSecret,
        SESSION_ENCRYPTION_KEY_FILE: sessionKey,
        ...overrides
      },
      encoding: "utf8",
      timeout: 5_000,
      windowsHide: true
    }
  );
}

function writeSecret(name, value) {
  const filePath = path.join(root, name);
  fs.writeFileSync(filePath, value, {
    encoding: "utf8",
    mode: 0o600
  });
  return filePath;
}
