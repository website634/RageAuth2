import assert from "node:assert/strict";
import crypto from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { test } from "node:test";

Object.assign(process.env, {
  NODE_ENV: "test",
  RAGEAUTH_BASE_URL: "https://auth.example.invalid/api/integration",
  RAGEAUTH_API_KEY: "redis-resilience-api-key",
  RAGEAUTH_API_SECRET: "redis-resilience-api-secret",
  BACKEND_SESSION_SECRET: "b".repeat(64),
  SESSION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("base64")
});

const {
  RedisCommandTimeoutError,
  closeRedisClient,
  createHardenedRedisClient,
  runRedisCommand
} = await import("../dist/utils/redis.js");

test("Redis clients disable offline queuing and bound queued commands", async () => {
  const client = createHardenedRedisClient({
    url: "redis://127.0.0.1:6379",
    label: "test"
  });
  assert.equal(client.options.disableOfflineQueue, true);
  assert.equal(client.options.commandsQueueMaxLength, 1_000);
});

test("a stalled Redis command times out and triggers connection recovery", async () => {
  const calls = [];
  const client = {
    isOpen: true,
    disconnect: async () => {
      calls.push("disconnect");
      client.isOpen = false;
    },
    connect: async () => {
      calls.push("connect");
      client.isOpen = true;
    }
  };

  await assert.rejects(
    runRedisCommand(
      client,
      "test operation",
      () => new Promise(() => undefined),
      20
    ),
    (error) => {
      assert.equal(error instanceof RedisCommandTimeoutError, true);
      assert.equal(error.code, "REDIS_COMMAND_TIMEOUT");
      return true;
    }
  );
  await delay(10);
  assert.deepEqual(calls, ["disconnect", "connect"]);
});

test("Redis recovery cannot reconnect after graceful close begins", async () => {
  const calls = [];
  let releaseConnect;
  let markConnectStarted;
  const connectStarted = new Promise((resolve) => {
    markConnectStarted = resolve;
  });
  const connectGate = new Promise((resolve) => {
    releaseConnect = resolve;
  });
  const client = {
    isOpen: true,
    disconnect: async () => {
      calls.push("disconnect");
      client.isOpen = false;
    },
    connect: async () => {
      calls.push("connect");
      markConnectStarted();
      await connectGate;
      client.isOpen = true;
    },
    quit: async () => {
      calls.push("quit");
      client.isOpen = false;
    }
  };

  await assert.rejects(
    runRedisCommand(
      client,
      "shutdown race",
      () => new Promise(() => undefined),
      20
    ),
    RedisCommandTimeoutError
  );
  await connectStarted;
  const close = closeRedisClient(client);
  releaseConnect();
  await close;
  await delay(10);

  assert.equal(client.isOpen, false);
  assert.deepEqual(calls, ["disconnect", "connect", "disconnect"]);
});
