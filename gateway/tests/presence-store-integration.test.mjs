import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, realpath, rm } from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { createClient } from "redis";

const redisExecutable = process.env.RAGEAUTH_TEST_REDIS_SERVER;
const garnetExecutable = process.env.RAGEAUTH_TEST_GARNET_SERVER;
const executable = redisExecutable || garnetExecutable;
const applicationId = "9f043da8-ad1e-4418-bff9-2e088d03e0a9";

test("two gateway instances share presence and reject late updates", {
  skip: !executable,
  timeout: 25_000
}, async (t) => {
  const directory = await mkdtemp(path.join(await realpath(os.tmpdir()), "rageauth-presence-"));
  const port = await reservePort();
  const password = randomBytes(24).toString("hex");
  const url = `redis://:${password}@127.0.0.1:${port}`;
  const args = redisExecutable
    ? ["--bind", "127.0.0.1", "--port", String(port), "--requirepass", password,
        "--save", "", "--appendonly", "no"]
    : ["--bind", "127.0.0.1", "--port", String(port), "--auth", "Password",
        "--password", password, "--lua", "--lua-transaction-mode",
        "--memory", "64m"];
  const store = spawn(executable, args, {
    cwd: directory, windowsHide: true, stdio: ["ignore", "pipe", "pipe"]
  });
  let diagnostic = "";
  for (const stream of [store.stdout, store.stderr]) {
    stream.on("data", (chunk) => {
      diagnostic = (diagnostic + chunk.toString("utf8")).slice(-4_096);
    });
  }
  const stopped = new Promise((resolve) => {
    store.once("exit", (code) => resolve(`exit ${code}`));
    store.once("error", (error) => resolve(error.message));
  });
  const gateways = [];
  let inspector;
  t.after(async () => {
    await Promise.allSettled(gateways.map((service) => service.disconnect()));
    if (inspector?.isOpen) await inspector.disconnect();
    if (store.exitCode === null && store.signalCode === null) store.kill();
    await stopped;
    const target = await realpath(directory);
    assert.equal(path.dirname(target), await realpath(os.tmpdir()));
    assert.ok(path.basename(target).startsWith("rageauth-presence-"));
    await rm(target, { recursive: true, maxRetries: 2 });
  });

  inspector = await connectIsolatedStore(url, store, () => diagnostic.replaceAll(password, "[redacted]"));
  Object.assign(process.env, {
    NODE_ENV: "test",
    RAGEAUTH_BASE_URL: "https://auth.example.invalid/api/integration",
    RAGEAUTH_API_KEY: "fixture-api-key",
    RAGEAUTH_API_SECRET: "fixture-api-secret",
    BACKEND_SESSION_SECRET: "b".repeat(64),
    SESSION_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
    SESSION_TTL_SECONDS: "8",
    V2_DEVICE_ATTESTATION_MODE: "off",
    V2_APPLICATION_ID: applicationId,
    V2_ARTIFACT_ID: "loopback-fixture",
    V2_ARTIFACT_SHA256: "a".repeat(64),
    V2_ARTIFACT_CHUNK_BYTES: "1024",
    REDIS_URL: url
  });
  const { SessionService } = await import("../dist/services/session.service.js");
  const writer = new SessionService();
  const reader = new SessionService();
  gateways.push(writer, reader);
  await Promise.all(gateways.map((service) => service.connect()));

  const sessionInput = {
    applicationId, rageAuthUserId: "presence-fixture-user", protocolVersion: 2,
    hardwareId: "fixture-hardware", gpuHardwareId: "fixture-gpu",
    rageAuthSessionToken: "fixture-core-session", loaderVersion: "2.0.0",
    ipAddress: "192.0.2.1", deviceSnapshotDigest: `dev2_${"c".repeat(64)}`,
    deviceKeyId: "d".repeat(64)
  };
  const { rawToken, session } = await writer.createSession(sessionInput);
  const snapshot = (await reader.validateSessionTokenDetailed(rawToken)).session;
  assert.ok(snapshot);
  assert.equal(await reader.recordSuccessfulPresenceCheck(snapshot, 60), true);
  assert.equal(await writer.hasRecentPresenceCheck(session), true);

  const keyPrefix = "rageauth:loader-gateway:";
  const onlineKey = keyPrefix + "presence-refresh:" + session.tokenHash;
  const seenKey = keyPrefix + "presence-last-seen:" + session.tokenHash;
  const onlineTtl = await inspector.pTTL(onlineKey);
  assert.ok(onlineTtl > 0 && onlineTtl <= 8_000);
  const previousLastSeen = await inspector.get(seenKey);
  assert.ok(previousLastSeen);

  assert.equal(await writer.rebindCoreSessionToken(session, "fixture-replacement"), true);
  assert.equal(await reader.recordSuccessfulPresenceCheck(snapshot, 60), false);
  assert.equal(await inspector.exists(onlineKey), 0);
  assert.equal(await inspector.get(seenKey), previousLastSeen);
  const rebound = (await reader.validateSessionTokenDetailed(rawToken)).session;
  assert.ok(rebound);
  assert.equal(await reader.recordSuccessfulPresenceCheck(rebound, 60), true);
  assert.equal(await writer.isSessionSnapshotCurrent(rebound), true);

  await writer.revoke(rawToken);
  assert.equal(await reader.recordSuccessfulPresenceCheck(rebound, 60), false);
  assert.equal(await reader.isSessionSnapshotCurrent(rebound), false);
  assert.equal(await reader.hasRecentPresenceCheck(rebound), false);
  assert.equal(await inspector.exists([onlineKey, seenKey]), 0);

  for (let run = 0; run < 12; run += 1) {
    const pending = await writer.createSession(sessionInput);
    const keySuffix = pending.session.tokenHash;
    await Promise.all([
      reader.recordSuccessfulPresenceCheck(pending.session, 60),
      writer.revoke(pending.rawToken)
    ]);
    assert.equal(await reader.hasRecentPresenceCheck(pending.session), false);
    assert.equal(await inspector.exists([
      keyPrefix + "presence-refresh:" + keySuffix,
      keyPrefix + "presence-last-seen:" + keySuffix
    ]), 0);
  }

  await t.test("download address normalization preserves an existing sealed ticket", async () => {
    const { ArtifactTicketService } = await import("../dist/services/artifactTicket.service.js");
    const { sealJson } = await import("../dist/utils/crypto.js");
    const tickets = new ArtifactTicketService();
    gateways.push(tickets);
    await tickets.connect();
    const active = await writer.createSession(sessionInput);
    const canonicalIp = "192.0.2.1";
    const previousFormat = "::FFFF:C000:0201";
    const issued = await tickets.issue({ session: active.session, ipAddress: previousFormat });
    assert.equal(issued.record.ipAddress, canonicalIp);

    const legacyTicketKey = "rageauth:v2:artifact-ticket:" + issued.record.tokenHash;
    const legacyRecord = { ...issued.record, ipAddress: previousFormat };
    await inspector.set(legacyTicketKey, sealJson("v2-artifact-ticket", legacyRecord), {
      KEEPTTL: true
    });
    const request = { ticket: issued.ticket, session: active.session, ipAddress: canonicalIp };
    assert.equal((await tickets.inspect(request))?.ipAddress, previousFormat);
    assert.equal(await tickets.inspect({ ...request, ipAddress: "192.0.2.2" }), null);

    const redeemed = await tickets.redeemForDownload({
      ...request, artifactSize: 2048, chunkSize: 1024
    });
    assert.ok(redeemed);
    const chunk = { downloadToken: redeemed.downloadToken, session: active.session, ipAddress: canonicalIp, offset: 0 };
    const inspected = await tickets.inspectDownloadChunk(chunk);
    assert.ok(inspected);
    assert.equal(await tickets.commitDownloadChunk({
      ...chunk, inspectedIpAddress: inspected.ipAddress
    }), true);
  });
});

async function reservePort() {
  const listener = net.createServer().listen(0, "127.0.0.1");
  await once(listener, "listening");
  const { port } = listener.address();
  await new Promise((resolve, reject) => {
    listener.close((error) => error ? reject(error) : resolve());
  });
  return port;
}

async function connectIsolatedStore(url, process, diagnostic) {
  for (let attempt = 0; attempt < 30; attempt += 1) {
    if (!process.pid || process.exitCode !== null || process.signalCode !== null) break;
    const client = createClient({
      url, socket: { connectTimeout: 200, reconnectStrategy: false }
    });
    client.on("error", () => {});
    try {
      await client.connect();
      assert.equal(await client.ping(), "PONG");
      return client;
    } catch {
      if (client.isOpen) await client.disconnect();
      await delay(100);
    }
  }
  throw new Error(`Isolated presence store did not start: ${diagnostic()}`);
}
