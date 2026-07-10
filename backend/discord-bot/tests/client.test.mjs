import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";

process.env.DISCORD_BOT_TOKEN = "discord-token-" + "x".repeat(40);
process.env.DISCORD_APPLICATION_ID = "123456789012345678";
process.env.DISCORD_GUILD_ID = "234567890123456789";
process.env.RAGEAUTH_HOST_HEADER = "api.example.com";
process.env.DISCORD_BOT_SERVICE_TOKEN = "t".repeat(32);
process.env.DISCORD_BOT_SIGNING_KEY = "s".repeat(32);

const { RageAuthClient } = await import("../dist/rageauth-client.js");

test("RageAuth client preserves trusted host checks on a private connection", async () => {
  const received = new Promise(resolve => {
    const server = createServer((request, response) => {
      let body = "";
      request.setEncoding("utf8");
      request.on("data", chunk => (body += chunk));
      request.on("end", () => {
        response.writeHead(200, { "Content-Type": "application/json" });
        response.end('{"authenticated":true}');
        server.close();
        resolve({
          host: request.headers.host,
          authorization: request.headers.authorization,
          signature: request.headers["x-rageauth-signature"],
          path: request.url,
          body
        });
      });
    });
    server.listen(0, "127.0.0.1", async () => {
      const address = server.address();
      assert.equal(typeof address, "object");
      const client = new RageAuthClient({
        backendUrl: `http://127.0.0.1:${address.port}/bot`,
        hostHeader: "api.example.com",
        serviceToken: "t".repeat(32),
        signingKey: "s".repeat(32),
        requestTimeoutMs: 2000
      });
      const result = await client.request("/session/status", { test: true });
      assert.deepEqual(result, { authenticated: true });
    });
  });

  const request = await received;
  assert.equal(request.host, "api.example.com");
  assert.equal(request.authorization, `Bearer ${"t".repeat(32)}`);
  assert.match(request.signature, /^[0-9a-f]{64}$/);
  assert.equal(request.path, "/bot/session/status");
  assert.equal(request.body, '{"test":true}');
});
