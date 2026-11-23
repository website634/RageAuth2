import assert from "node:assert/strict";
import crypto from "node:crypto";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { test } from "node:test";
import { createClient } from "redis";

const APP_ID = "00000000-0000-4000-8000-000000000001";
const V2_SNAPSHOT = `dev2_${"e".repeat(64)}`;
const REDIS_SERVER = process.env.RAGEAUTH_TEST_REDIS_SERVER ?? "";

test(
  "real Redis enforces atomic v2 lifecycle invariants and reconnects",
  { skip: !REDIS_SERVER, timeout: 90_000 },
  async () => {
    const port = await reservePort();
    const password = crypto.randomBytes(24).toString("hex");
    const redisUrl = `redis://:${password}@127.0.0.1:${port}/15`;
    const tempRoot = realpathSync(os.tmpdir());
    const dataDirectory = mkdtempSync(
      path.join(tempRoot, "rageauth-redis-integration-")
    );
    let redisProcess = null;
    let adminClient = null;
    const services = [];

    try {
      redisProcess = startRedis(port, dataDirectory, password);
      adminClient = await connectRedis(redisUrl, redisProcess);

      Object.assign(process.env, {
        NODE_ENV: "test",
        RAGEAUTH_BASE_URL: "http://127.0.0.1:1/api/integration",
        RAGEAUTH_API_KEY: "redis-integration-key",
        RAGEAUTH_API_SECRET: "redis-integration-secret",
        BACKEND_SESSION_SECRET: "b".repeat(64),
        SESSION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("base64"),
        REDIS_URL: redisUrl,
        SESSION_TTL_SECONDS: "60",
        MAX_CONCURRENT_SESSIONS_PER_USER: "2",
        V2_ENABLED: "false",
        LEGACY_PROTOCOL_ENABLED: "false",
        V2_APPLICATION_ID: APP_ID,
        V2_ARTIFACT_ID: "loader-win64",
        V2_ARTIFACT_SHA256: "a".repeat(64),
        V2_ARTIFACT_CHUNK_BYTES: "1024",
        V2_ARTIFACT_TICKET_TTL_SECONDS: "20",
        V2_ARTIFACT_DOWNLOAD_TTL_SECONDS: "60"
      });

      const { SessionService } = await import(
        "../dist/services/session.service.js"
      );
      const { ArtifactTicketService } = await import(
        "../dist/services/artifactTicket.service.js"
      );
      const { DeviceBindingService } = await import(
        "../dist/services/deviceBinding.service.js"
      );
      const {
        openSealedJson,
        sealJson
      } = await import("../dist/utils/crypto.js");
      const { RedisCoreNonceStore } = await import(
        "../dist/coreAdapter/nonceStore.js"
      );

      const sessionService = new SessionService();
      const secondSessionService = new SessionService();
      const ticketService = new ArtifactTicketService();
      const secondTicketService = new ArtifactTicketService();
      const firstBindingService = new DeviceBindingService();
      const secondBindingService = new DeviceBindingService();
      services.push(
        sessionService,
        secondSessionService,
        ticketService,
        secondTicketService,
        firstBindingService,
        secondBindingService
      );
      await Promise.all(services.map((service) => service.connect()));
      assert.equal(await sessionService.healthCheck(), true);
      assert.equal(await ticketService.healthCheck(), true);

      const adapterStoreA = new RedisCoreNonceStore({
        url: redisUrl,
        certificateAuthority: Buffer.alloc(0),
        prefix: "rageauth:test:core-adapter"
      });
      const adapterStoreB = new RedisCoreNonceStore({
        url: redisUrl,
        certificateAuthority: Buffer.alloc(0),
        prefix: "rageauth:test:core-adapter"
      });
      await Promise.all([adapterStoreA.connect(), adapterStoreB.connect()]);
      services.push(
        { disconnect: () => adapterStoreA.close() },
        { disconnect: () => adapterStoreB.close() }
      );
      const adapterNonce = crypto.randomBytes(16).toString("base64url");
      assert.deepEqual(
        (
          await Promise.all([
            adapterStoreA.reserve(adapterNonce, 30),
            adapterStoreB.reserve(adapterNonce, 30)
          ])
        ).sort(),
        [false, true]
      );
      const oldAdapterKey = "1".repeat(64);
      const newAdapterKey = "2".repeat(64);
      assert.equal(
        await adapterStoreA.createSession(
          oldAdapterKey,
          "sealed-active-record",
          600
        ),
        true
      );
      assert.equal(
        await adapterStoreB.getSession(oldAdapterKey),
        "sealed-active-record"
      );
      const adapterRotations = await Promise.all([
        adapterStoreA.rotateSession({
          oldKey: oldAdapterKey,
          expectedOldValue: "sealed-active-record",
          supersededOldValue: "sealed-superseded-record",
          oldTtlSeconds: 300,
          newKey: newAdapterKey,
          newValue: "sealed-replacement-record",
          newTtlSeconds: 600
        }),
        adapterStoreB.rotateSession({
          oldKey: oldAdapterKey,
          expectedOldValue: "sealed-active-record",
          supersededOldValue: "sealed-superseded-record",
          oldTtlSeconds: 300,
          newKey: newAdapterKey,
          newValue: "sealed-replacement-record",
          newTtlSeconds: 600
        })
      ]);
      assert.deepEqual(adapterRotations.sort(), ["changed", "rotated"]);
      assert.equal(
        await adapterStoreA.getSession(oldAdapterKey),
        "sealed-superseded-record"
      );
      assert.equal(
        await adapterStoreB.getSession(newAdapterKey),
        "sealed-replacement-record"
      );

      const challenge = `rageauth-v2.${crypto
        .randomBytes(128)
        .toString("base64url")}`;
      const challengeId = crypto.randomBytes(24).toString("base64url");
      const preAuthKey = crypto.randomBytes(32);
      const deviceKeys = crypto.generateKeyPairSync("ec", {
        namedCurve: "prime256v1"
      });
      const deviceJwk = deviceKeys.publicKey.export({ format: "jwk" });
      const deviceX = Buffer.from(deviceJwk.x, "base64url");
      const deviceY = Buffer.from(deviceJwk.y, "base64url");
      const deviceKeyId = crypto
        .createHash("sha256")
        .update(Buffer.concat([Buffer.from([0x04]), deviceX, deviceY]))
        .digest("hex");
      deviceX.fill(0);
      deviceY.fill(0);
      const challengeIdentity = {
        algorithm: "ecdsa-p256-sha256",
        key_id: deviceKeyId,
        x: deviceJwk.x,
        y: deviceJwk.y,
        storage: "software"
      };
      assert.equal(
        firstBindingService.validatePublicIdentity(challengeIdentity),
        true
      );
      assert.equal(
        firstBindingService.validatePublicIdentity({
          ...challengeIdentity,
          algorithm: "rsa-sha256"
        }),
        false
      );
      assert.equal(
        firstBindingService.validatePublicIdentity({
          ...challengeIdentity,
          unexpected: true
        }),
        false
      );
      await firstBindingService.storeChallenge(challenge, {
        challengeId,
        applicationId: APP_ID,
        loaderVersion: "2.0.0-test",
        clientNonce: crypto.randomBytes(32).toString("base64url"),
        clientPublicKey: crypto.randomBytes(32).toString("base64url"),
        preAuthServerPublicKey:
          crypto.randomBytes(32).toString("base64url"),
        preAuthKey,
        deviceKey: challengeIdentity,
        issuedAt: Math.floor(Date.now() / 1000),
        expiresAt: Math.floor(Date.now() / 1000) + 20
      });
      const challengeKeys = await adminClient.keys(
        "rageauth:v2:login-challenge:*"
      );
      assert.equal(challengeKeys.length, 1);
      const storedChallenge = await adminClient.get(challengeKeys[0]);
      assert.ok(storedChallenge);
      assert.ok(!storedChallenge.includes(preAuthKey.toString("base64url")));
      const parsedChallenge = openSealedJson(
        "v2-login-challenge",
        storedChallenge
      );
      assert.ok(parsedChallenge);
      await adminClient.set(
        challengeKeys[0],
        sealJson("v2-login-challenge", {
          ...parsedChallenge,
          unexpected: true
        }),
        { EX: 20 }
      );
      assert.equal(
        await secondBindingService.consumeChallenge(challenge),
        null
      );
      await adminClient.set(challengeKeys[0], storedChallenge, { EX: 20 });
      const consumedChallenge =
        await secondBindingService.consumeChallenge(challenge);
      assert.deepEqual(consumedChallenge?.preAuthKey, preAuthKey);
      consumedChallenge?.preAuthKey.fill(0);
      preAuthKey.fill(0);
      assert.equal(
        await firstBindingService.consumeChallenge(challenge),
        null
      );

      const delayedCreate = delayNextEvalResult(
        sessionService.redis,
        3_200
      );
      let recoveredCreation;
      try {
        recoveredCreation = await sessionService.createSession({
          rageAuthUserId: "redis-idempotent-create-user",
          hardwareId: "hw2_test-machine",
          gpuHardwareId: "gpu2_test-gpu",
          rageAuthSessionToken: "core-session-idempotent-create",
          loaderVersion: "2.0.0-test",
          ipAddress: "127.0.0.1",
          protocolVersion: 2,
          applicationId: APP_ID,
          deviceSnapshotDigest: V2_SNAPSHOT,
          deviceKeyId: "d".repeat(64)
        });
      } finally {
        delayedCreate.restore();
      }
      assert.equal(delayedCreate.wasDelayed(), true);
      assert.ok(
        (
          await sessionService.validateSessionTokenDetailed(
            recoveredCreation.rawToken
          )
        ).session
      );
      assert.ok(
        (
          await secondSessionService.validateSessionTokenDetailed(
            recoveredCreation.rawToken
          )
        ).session,
        "a separately connected replica must observe the committed session"
      );
      const sharedNonce = crypto.randomBytes(24).toString("base64url");
      const nonceResults = await Promise.all([
        sessionService.consumeNonce({
          session: recoveredCreation.session,
          nonce: sharedNonce,
          ttlSeconds: 5
        }),
        secondSessionService.consumeNonce({
          session: recoveredCreation.session,
          nonce: sharedNonce,
          ttlSeconds: 5
        })
      ]);
      assert.deepEqual(
        nonceResults.sort(),
        [false, true],
        "one nonce must be accepted globally across gateway replicas"
      );
      const rateLimitResults = await Promise.all([
        sessionService.incrementRateLimit({
          bucket: "redis_replica_test",
          subject: "shared-client",
          windowMs: 5_000
        }),
        secondSessionService.incrementRateLimit({
          bucket: "redis_replica_test",
          subject: "shared-client",
          windowMs: 5_000
        })
      ]);
      assert.deepEqual(
        rateLimitResults.map((result) => result.count).sort(),
        [1, 2],
        "rate limits must share one atomic counter across replicas"
      );

      const sessionInput = {
        hardwareId: "hw2_test-machine",
        gpuHardwareId: "gpu2_test-gpu",
        loaderVersion: "2.0.0-test",
        ipAddress: "127.0.0.1",
        protocolVersion: 2,
        applicationId: APP_ID,
        deviceSnapshotDigest: V2_SNAPSHOT,
        deviceKeyId: "d".repeat(64)
      };
      const sessions = [];
      for (let index = 0; index < 3; index += 1) {
        sessions.push(
          await sessionService.createSession({
            ...sessionInput,
            rageAuthUserId: "redis-test-user",
            rageAuthSessionToken: `core-session-${index}`
          })
        );
      }
      assert.equal(sessions[2].evictedSessions.length, 1);
      assert.equal(
        (await sessionService.validateSessionTokenDetailed(
          sessions[0].rawToken
        )).failure,
        "session_invalid"
      );
      assert.ok(
        (await sessionService.validateSessionTokenDetailed(
          sessions[1].rawToken
        )).session
      );
      assert.ok(
        (await sessionService.validateSessionTokenDetailed(
          sessions[2].rawToken
        )).session
      );
      const sessionRedisKey =
        `rageauth:loader-gateway:session:${sessions[2].session.tokenHash}`;
      const serializedSession = await adminClient.get(sessionRedisKey);
      const sessionTtl = await adminClient.ttl(sessionRedisKey);
      assert.ok(serializedSession);
      assert.ok(sessionTtl > 0);
      const parsedSession = openSealedJson(
        "stored-session-v2",
        serializedSession
      );
      assert.ok(parsedSession);
      await adminClient.set(
        sessionRedisKey,
        sealJson("stored-session-v2", {
          ...parsedSession,
          unexpected: true
        }),
        { EX: sessionTtl }
      );
      assert.equal(
        (
          await sessionService.validateSessionTokenDetailed(
            sessions[2].rawToken
          )
        ).failure,
        "session_invalid"
      );
      await adminClient.set(
        sessionRedisKey,
        serializedSession,
        { EX: sessionTtl }
      );
      assert.equal(
        await sessionService.hasRecentPresenceCheck(sessions[2].session),
        false
      );
      assert.equal(
        await sessionService.recordSuccessfulPresenceCheck(sessions[2].session, 5),
        true
      );
      assert.equal(
        await sessionService.hasRecentPresenceCheck(sessions[2].session),
        true
      );
      const presenceFixture = await sessionService.createSession({
        ...sessionInput,
        rageAuthUserId: "presence-late-update-fixture",
        rageAuthSessionToken: "presence-core-fixture"
      });
      assert.equal(
        await sessionService.recordSuccessfulPresenceCheck(presenceFixture.session, 5),
        true
      );
      await secondSessionService.revoke(presenceFixture.rawToken);
      assert.equal(
        await sessionService.recordSuccessfulPresenceCheck(presenceFixture.session, 5),
        false
      );
      assert.equal(await sessionService.hasRecentPresenceCheck(presenceFixture.session), false);

      const ticket = await ticketService.issue({
        session: sessions[2].session,
        ipAddress: "127.0.0.1"
      });
      const ticketRedisKey =
        `rageauth:v2:artifact-ticket:${ticket.record.tokenHash}`;
      const serializedTicket = await adminClient.get(ticketRedisKey);
      const ticketTtl = await adminClient.ttl(ticketRedisKey);
      assert.ok(serializedTicket);
      assert.ok(ticketTtl > 0);
      const parsedTicket = openSealedJson(
        "v2-artifact-ticket",
        serializedTicket
      );
      assert.ok(parsedTicket);
      await adminClient.set(
        ticketRedisKey,
        sealJson("v2-artifact-ticket", {
          ...parsedTicket,
          unexpected: true
        }),
        { EX: ticketTtl }
      );
      assert.equal(
        await ticketService.inspect({
          ticket: ticket.ticket,
          session: sessions[2].session,
          ipAddress: "127.0.0.1"
        }),
        null
      );
      await adminClient.set(
        ticketRedisKey,
        serializedTicket,
        { EX: ticketTtl }
      );
      assert.equal(
        await ticketService.inspect({
          ticket: ticket.ticket,
          session: sessions[2].session,
          ipAddress: "127.0.0.2"
        }),
        null
      );
      assert.ok(
        await secondTicketService.inspect({
          ticket: ticket.ticket,
          session: sessions[2].session,
          ipAddress: "127.0.0.1"
        }),
        "a second replica must observe an issued artifact ticket"
      );
      assert.equal(
        await ticketService.redeemForDownload({
          ticket: ticket.ticket,
          session: sessions[2].session,
          ipAddress: "127.0.0.1",
          artifactSize: 0,
          chunkSize: 1024
        }),
        null
      );
      const concurrentAuthorization = await Promise.all([
        secondTicketService.redeemForDownload({
          ticket: ticket.ticket,
          session: sessions[2].session,
          ipAddress: "127.0.0.1",
          artifactSize: 2048,
          chunkSize: 1024
        }),
        ticketService.redeemForDownload({
          ticket: ticket.ticket,
          session: sessions[2].session,
          ipAddress: "127.0.0.1",
          artifactSize: 2048,
          chunkSize: 1024
        })
      ]);
      assert.ok(concurrentAuthorization[0]);
      assert.ok(concurrentAuthorization[1]);
      assert.equal(
        concurrentAuthorization[0].downloadToken,
        concurrentAuthorization[1].downloadToken
      );
      const authorization = concurrentAuthorization[0];
      assert.equal(
        await ticketService.redeemForDownload({
          ticket: ticket.ticket,
          session: sessions[2].session,
          ipAddress: "127.0.0.2",
          artifactSize: 2048,
          chunkSize: 1024
        }),
        null
      );
      assert.ok(
        await secondTicketService.inspectDownloadChunk({
          downloadToken: authorization.downloadToken,
          session: sessions[2].session,
          ipAddress: "127.0.0.1",
          offset: 0
        })
      );
      const concurrentCommit = await Promise.all([
        secondTicketService.commitDownloadChunk({
          downloadToken: authorization.downloadToken,
          session: sessions[2].session,
          ipAddress: "127.0.0.1",
          offset: 0
        }),
        ticketService.commitDownloadChunk({
          downloadToken: authorization.downloadToken,
          session: sessions[2].session,
          ipAddress: "127.0.0.1",
          offset: 0
        })
      ]);
      assert.deepEqual(concurrentCommit.sort(), [true, true]);
      assert.ok(
        await ticketService.inspectDownloadChunk({
          downloadToken: authorization.downloadToken,
          session: sessions[2].session,
          ipAddress: "127.0.0.1",
          offset: 0
        })
      );
      assert.ok(
        await ticketService.inspectDownloadChunk({
          downloadToken: authorization.downloadToken,
          session: sessions[2].session,
          ipAddress: "127.0.0.1",
          offset: 1024
        })
      );
      assert.equal(
        await ticketService.commitDownloadChunk({
          downloadToken: authorization.downloadToken,
          session: sessions[2].session,
          ipAddress: "127.0.0.1",
          offset: 1024
        }),
        true
      );
      assert.equal(
        await ticketService.commitDownloadChunk({
          downloadToken: authorization.downloadToken,
          session: sessions[2].session,
          ipAddress: "127.0.0.1",
          offset: 1024
        }),
        true
      );
      assert.ok(
        await ticketService.inspectDownloadChunk({
          downloadToken: authorization.downloadToken,
          session: sessions[2].session,
          ipAddress: "127.0.0.1",
          offset: 1024
        })
      );

      assert.equal(
        await sessionService.rebindCoreSessionToken(
          sessions[2].session,
          "core-session-rebound"
        ),
        true
      );
      const reboundValidation =
        await sessionService.validateSessionTokenDetailed(
          sessions[2].rawToken
        );
      assert.ok(reboundValidation.session);
      assert.equal(
        sessionService.getRageAuthSessionToken(
          reboundValidation.session
        ),
        "core-session-rebound"
      );
      const preparedReplacement = sessionService.prepareSession({
        absoluteExpiresAt: sessionService.rotationDeadline(reboundValidation.session),
        rageAuthUserId: "redis-test-user",
        hardwareId: "hw2_test-machine",
        gpuHardwareId: "gpu2_test-gpu",
        rageAuthSessionToken: "core-session-replacement",
        loaderVersion: "2.0.0-test",
        ipAddress: "127.0.0.1",
        protocolVersion: 2,
        applicationId: APP_ID,
        deviceSnapshotDigest: V2_SNAPSHOT,
        deviceKeyId: "d".repeat(64)
      });
      const mismatchedReplacement = sessionService.prepareSession({
        absoluteExpiresAt: sessionService.rotationDeadline(reboundValidation.session),
        rageAuthUserId: "redis-test-user",
        hardwareId: "hw2_different-machine",
        gpuHardwareId: "gpu2_test-gpu",
        rageAuthSessionToken: "core-session-mismatched",
        loaderVersion: "2.0.0-test",
        ipAddress: "127.0.0.1",
        protocolVersion: 2,
        applicationId: APP_ID,
        deviceSnapshotDigest: V2_SNAPSHOT,
        deviceKeyId: "d".repeat(64)
      });
      const rotationRecovery = {
        rotationId: crypto.randomBytes(32).toString("base64url"),
        requestDigest: "f".repeat(64),
        grant: `rotation-grant-${"g".repeat(64)}`
      };
      await assert.rejects(
        sessionService.replaceSession(
          reboundValidation.session,
          mismatchedReplacement,
          rotationRecovery
        ),
        /replacement binding is invalid/
      );
      await assert.rejects(
        sessionService.replaceSession(
          sessions[2].session,
          preparedReplacement,
          rotationRecovery
        ),
        /changed before replacement/
      );
      const delayedReplace = delayNextEvalResult(
        sessionService.redis,
        3_200
      );
      let replacement;
      try {
        replacement = await sessionService.replaceSession(
          reboundValidation.session,
          preparedReplacement,
          rotationRecovery
        );
      } finally {
        delayedReplace.restore();
      }
      assert.equal(delayedReplace.wasDelayed(), true);
      assert.equal(replacement.evictedSessions.length, 0);
      assert.equal(
        (
          await sessionService.validateSessionTokenDetailed(
            sessions[2].rawToken
          )
        ).failure,
        "session_revoked"
      );
      assert.ok(
        (
          await sessionService.validateSessionTokenDetailed(
            replacement.rawToken
          )
        ).session
      );
      assert.equal(
        sessionService.getRageAuthSessionToken(replacement.session),
        "core-session-replacement"
      );
      const recoveredRotation =
        await sessionService.getRotationResult({
          oldSession: reboundValidation.session,
          rotationId: rotationRecovery.rotationId,
          requestDigest: rotationRecovery.requestDigest
        });
      assert.equal(
        recoveredRotation?.grant,
        rotationRecovery.grant
      );
      assert.equal(
        await sessionService.getRotationResult({
          oldSession: reboundValidation.session,
          rotationId: rotationRecovery.rotationId,
          requestDigest: "e".repeat(64)
        }),
        null
      );

      const identity = createDeviceIdentity();
      assert.equal(
        await firstBindingService.bindOrVerify({
          applicationId: APP_ID,
          rageAuthUserId: "redis-test-user",
          identity
        }),
        "bound"
      );
      assert.equal(
        await secondBindingService.verifyExistingBinding({
          applicationId: APP_ID,
          rageAuthUserId: "redis-test-user",
          deviceKeyId: identity.key_id
        }),
        true
      );
      assert.equal(
        await secondBindingService.bindOrVerify({
          applicationId: APP_ID,
          rageAuthUserId: "redis-test-user",
          identity: {
            ...identity,
            storage: "hardware"
          }
        }),
        "verified",
        "the self-reported provider label is telemetry, not device identity"
      );

      const rotationLease = await sessionService.beginRotation(
        replacement.session,
        5
      );
      assert.ok(rotationLease);
      assert.equal(
        await secondSessionService.beginRotation(replacement.session, 5),
        null
      );
      assert.equal(
        await secondSessionService.releaseRotation(replacement.session, {
          owner: crypto.randomBytes(24).toString("base64url")
        }),
        false
      );
      assert.equal(
        await secondSessionService.beginRotation(replacement.session, 5),
        null
      );
      assert.equal(
        await secondSessionService.releaseRotation(
          replacement.session,
          rotationLease
        ),
        true
      );
      const reacquiredRotationLease =
        await secondSessionService.beginRotation(replacement.session, 5);
      assert.ok(reacquiredRotationLease);
      assert.equal(
        await sessionService.releaseRotation(
          replacement.session,
          reacquiredRotationLease
        ),
        true
      );

      const order = [];
      let notifyFirstEntered;
      const firstEntered = new Promise((resolve) => {
        notifyFirstEntered = resolve;
      });
      const firstOperation = firstBindingService.withUserLock(
        APP_ID,
        "redis-test-user",
        async (assertLock) => {
          order.push("first-start");
          notifyFirstEntered();
          await delay(1_100);
          await assertLock();
          order.push("first-end");
        }
      );
      await firstEntered;
      await delay(850);
      const secondOperation = secondBindingService.withUserLock(
        APP_ID,
        "redis-test-user",
        async (assertLock) => {
          await assertLock();
          order.push("second");
        }
      );
      await Promise.all([firstOperation, secondOperation]);
      assert.deepEqual(order, ["first-start", "first-end", "second"]);

      const revoked = await sessionService.revokeUserSessions({
        applicationId: APP_ID,
        rageAuthUserId: "redis-test-user"
      });
      assert.equal(revoked.length, 3);
      assert.equal(
        (await sessionService.validateSessionTokenDetailed(
          sessions[2].rawToken
        )).failure,
        "session_invalid"
      );
      assert.equal(
        (await sessionService.validateSessionTokenDetailed(
          replacement.rawToken
        )).failure,
        "session_invalid"
      );

      await stopRedis(adminClient, redisProcess);
      adminClient = null;
      redisProcess = null;
      await waitFor(async () => !(await sessionService.healthCheck()), 5_000);

      redisProcess = startRedis(port, dataDirectory, password);
      adminClient = await connectRedis(redisUrl, redisProcess);
      await waitFor(() => sessionService.healthCheck(), 10_000);
      const recovered = await sessionService.createSession({
        rageAuthUserId: "redis-recovered-user",
        hardwareId: "hw2_test-machine",
        gpuHardwareId: "gpu2_test-gpu",
        rageAuthSessionToken: "core-session-recovered",
        loaderVersion: "2.0.0-test",
        ipAddress: "127.0.0.1"
      });
      assert.ok(
        (await sessionService.validateSessionTokenDetailed(
          recovered.rawToken
        )).session
      );
    } finally {
      await Promise.all(
        services.map((service) =>
          service.disconnect().catch(() => undefined)
        )
      );
      if (adminClient || redisProcess) {
        await stopRedis(adminClient, redisProcess).catch(() => undefined);
      }
      const target = realpathSync(dataDirectory);
      assert.equal(target, dataDirectory);
      assert.equal(path.dirname(target), tempRoot);
      assert.ok(path.basename(target).startsWith("rageauth-redis-integration-"));
      rmSync(target, { recursive: true });
    }
  }
);

function createDeviceIdentity() {
  const keys = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1"
  });
  const publicJwk = keys.publicKey.export({ format: "jwk" });
  const x = Buffer.from(publicJwk.x, "base64url");
  const y = Buffer.from(publicJwk.y, "base64url");
  return {
    algorithm: "ecdsa-p256-sha256",
    key_id: crypto
      .createHash("sha256")
      .update(Buffer.concat([Buffer.from([0x04]), x, y]))
      .digest("hex"),
    x: publicJwk.x,
    y: publicJwk.y,
    storage: "software"
  };
}

async function reservePort() {
  const server = net.createServer();
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  await new Promise((resolve) => server.close(resolve));
  return port;
}

function startRedis(port, dataDirectory, password) {
  const child = spawn(
    REDIS_SERVER,
    [
      "--bind",
      "127.0.0.1",
      "--protected-mode",
      "yes",
      "--port",
      String(port),
      "--requirepass",
      password,
      "--dir",
      dataDirectory,
      "--save",
      "",
      "--appendonly",
      "no",
      "--maxmemory",
      "64mb",
      "--maxmemory-policy",
      "noeviction",
      "--loglevel",
      "warning"
    ],
    {
      cwd: dataDirectory,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"]
    }
  );
  const process = { child, startupError: null, logs: "" };
  for (const stream of [child.stdout, child.stderr]) {
    stream.on("data", (chunk) => {
      process.logs = (process.logs + chunk.toString()).slice(-4_096);
    });
  }
  process.stopped = new Promise((resolve) => {
    child.once("exit", resolve);
    child.on("error", (error) => {
      process.startupError = error;
      if (!child.pid) resolve();
    });
  });
  process.diagnostic = () =>
    (process.startupError?.message ?? process.logs).replaceAll(password, "[redacted]");
  return process;
}

async function connectRedis(url, process) {
  if (!process.child.pid) await process.stopped;
  for (let attempt = 0; attempt < 50; attempt++) {
    const { child } = process;
    if (!child.pid || child.exitCode !== null || child.signalCode !== null) break;
    const client = createClient({
      url,
      socket: { connectTimeout: 500, reconnectStrategy: false }
    });
    client.on("error", () => undefined);
    const timer = setTimeout(() => {
      if (client.isOpen) void client.disconnect().catch(() => undefined);
    }, 500);
    try {
      await client.connect();
      assert.equal(await client.ping(), "PONG");
      const serverInfo = await client.info("server");
      const serverPid = /^process_id:(\d+)\r?$/m.exec(serverInfo)?.[1];
      assert.equal(serverPid, String(child.pid));
      return client;
    } catch {
      if (client.isOpen) await client.disconnect().catch(() => undefined);
    } finally {
      clearTimeout(timer);
    }
    await delay(100);
  }
  throw new Error(`Isolated Redis did not start: ${process.diagnostic()}`);
}

async function stopRedis(client, process) {
  if (client?.isOpen) {
    await client.disconnect().catch(() => undefined);
  }
  if (!process) return;
  const { child, stopped } = process;
  if (child.pid && child.exitCode === null && child.signalCode === null) {
    child.kill("SIGKILL");
  }
  await stopped;
}

async function waitFor(check, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      if (await check()) {
        return;
      }
    } catch (error) {
      lastError = error;
    }
    await delay(50);
  }
  if (lastError) {
    throw lastError;
  }
  throw new Error(`Condition was not met within ${timeoutMs}ms`);
}

function delay(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function delayNextEvalResult(client, milliseconds) {
  assert.ok(client);
  const original = client.eval.bind(client);
  let delayed = false;
  client.eval = async (...args) => {
    const result = await original(...args);
    if (!delayed) {
      delayed = true;
      await delay(milliseconds);
    }
    return result;
  };
  return {
    wasDelayed: () => delayed,
    restore: () => {
      client.eval = original;
    }
  };
}
