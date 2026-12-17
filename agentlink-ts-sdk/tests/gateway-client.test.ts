/**
 * Typed gateway REST client (P33 parity): local fake-server contract checks
 * plus an interoperability test against a real throwaway Python HTTP gateway.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import * as http from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  GatewayClient, GatewayClientError, parseMentions,
} from "../src/index.js";

const TEST_DIR = dirname(fileURLToPath(import.meta.url));
const PY_GATEWAY = resolve(TEST_DIR, "../../../agentlink-sdk/tools/gateway_server.py");
const ALICE = "agentlink://local/alice";
const BOB = "agentlink://local/bob";
const CAROL = "agentlink://local/carol";

function delay(ms: number): Promise<void> {
  return new Promise((done) => setTimeout(done, ms));
}

async function waitFor(predicate: () => boolean, timeoutMs = 10000, label = "condition"): Promise<void> {
  const start = Date.now();
  while (!predicate()) {
    if (Date.now() - start > timeoutMs) throw new Error(`timeout waiting for ${label}`);
    await delay(25);
  }
}

interface RequestLog {
  method: string;
  path: string;
  auth: string | undefined;
  body: unknown;
}

class FakeGateway {
  private server: http.Server;
  port = 0;
  readonly requests: RequestLog[] = [];
  reply: (method: string, path: string, body: unknown) => { status: number; json: unknown } =
    (method, path) => ({ status: 200, json: { ok: true, method, path } });

  constructor() {
    this.server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        let body: unknown = undefined;
        try { if (raw) body = JSON.parse(raw); } catch { /* ignore */ }
        this.requests.push({
          method: req.method ?? "", path: req.url ?? "",
          auth: req.headers.authorization, body,
        });
        const answer = this.reply(req.method ?? "", req.url ?? "", body);
        const payload = JSON.stringify(answer.json);
        res.writeHead(answer.status, {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(payload)),
        });
        res.end(payload);
      });
    });
  }

  async start(): Promise<void> {
    await new Promise<void>((done) => this.server.listen(0, "127.0.0.1", done));
    const addr = this.server.address();
    this.port = typeof addr === "object" && addr ? addr.port : 0;
  }

  async stop(): Promise<void> {
    await new Promise<void>((done) => this.server.close(() => done()));
  }
}

test("GatewayClient builds correct requests and parses typed responses", async () => {
  const fake = new FakeGateway();
  await fake.start();
  try {
    const client = new GatewayClient(`http://127.0.0.1:${fake.port}`, "tok-1");
    fake.reply = (method, path) => {
      if (path === "/v1/metrics") return { status: 200, json: {
        ok: true, dlq_depth: 3, dlq_warn_threshold: 2,
        dlq_critical_threshold: 5, dlq_alert: true, dlq_replayed: 1,
        dlq_webhook_enabled: true, dlq_alert_tier: "warning", dlq_alert_sent: 2,
      } };
      if (path === "/v1/dlq/alerts") return { status: 200, json: {
        ok: true, enabled: true, warn_threshold: 2, critical_threshold: 5,
        throttle_ms: 1000, last_tier: "warning", sent_count: 2, urls: ["http://127.0.0.1/x"],
      } };
      if (path.startsWith("/v1/channels/") && path.endsWith("/messages")) {
        return { status: 201, json: {
          ok: true, message_id: "m-1", mentions: [BOB], unresolved_mentions: [],
        } };
      }
      return { status: 200, json: { ok: true, method, path } };
    };

    const metrics = await client.metrics();
    assert.equal(metrics.dlq_depth, 3);
    assert.equal(metrics.dlq_critical_threshold, 5);
    assert.equal(metrics.dlq_webhook_enabled, true);
    assert.equal(metrics.dlq_alert_tier, "warning");
    const alerts = await client.dlqAlerts();
    assert.equal(alerts.enabled, true);
    assert.equal(alerts.last_tier, "warning");

    const sent = await client.sendChannelMessage("ch-1", { text: "hi @bob", mentions: [BOB] });
    assert.deepEqual(sent.mentions, [BOB]);
    const last = fake.requests[fake.requests.length - 1]!;
    assert.equal(last.method, "POST");
    assert.equal(last.path, "/v1/channels/ch-1/messages");
    assert.equal(last.auth, "Bearer tok-1");
    assert.deepEqual(last.body, { text: "hi @bob", mentions: [BOB] });

    await client.replayDeadLetters(["1", "2"], { payload: { x: 1 } });
    const replay = fake.requests[fake.requests.length - 1]!;
    assert.equal(replay.path, "/v1/dead-letters/replay");
    assert.deepEqual(replay.body, { ids: ["1", "2"], patch: { payload: { x: 1 } } });

    await client.removeChannelMember("ch-1", BOB);
    const del = fake.requests[fake.requests.length - 1]!;
    assert.equal(del.method, "DELETE");
    assert.equal(del.path, `/v1/channels/ch-1/members/${encodeURIComponent(BOB)}`);
  } finally {
    await fake.stop();
  }
});

test("GatewayClient rejects non-2xx with structured error", async () => {
  const fake = new FakeGateway();
  await fake.start();
  try {
    fake.reply = () => ({ status: 429, json: {
      ok: false, error: "ERR_RATE_LIMIT", detail: "auto-reply blocked",
    } });
    const client = new GatewayClient(`http://127.0.0.1:${fake.port}`, "tok");
    await assert.rejects(() => client.sendMessage({ text: "x" }), (error: unknown) => {
      assert.ok(error instanceof GatewayClientError);
      assert.equal(error.status, 429);
      assert.equal(error.code, "ERR_RATE_LIMIT");
      assert.equal(error.detail, "auto-reply blocked");
      return true;
    });
  } finally {
    await fake.stop();
  }
});

test("GatewayClient validates constructor arguments", () => {
  assert.throws(() => new GatewayClient("ftp://x", "tok"));
  assert.throws(() => new GatewayClient("http://x", ""));
  assert.throws(() => new GatewayClient("http://x", "tok", { timeoutMs: 0 }));
});

test("interop: TS GatewayClient calls new interfaces on the real Python gateway", async () => {
  if (!existsSync(PY_GATEWAY)) throw new Error(`Python gateway missing: ${PY_GATEWAY}`);
  const dir = mkdtempSync(join(tmpdir(), "agentlink-ts-gwclient-"));
  const proc: ChildProcess = spawn("python3", [
    PY_GATEWAY, "serve", "--db", join(dir, "gateway.db"), "--port", "0",
  ], { stdio: ["ignore", "pipe", "pipe"] });
  let output = "";
  proc.stdout?.on("data", (c: Buffer) => { output += c.toString(); });
  proc.stderr?.on("data", (c: Buffer) => { output += c.toString(); });
  try {
    await waitFor(() => /http:\/\/127\.0\.0\.1:(\d+)\//.test(output), 10000, "python gateway");
    const port = Number(/http:\/\/127\.0\.0\.1:(\d+)\//.exec(output)![1]);
    const bootstrap = new GatewayClient(`http://127.0.0.1:${port}`, "unused");
    const a = await bootstrap.registerAgent({ agent_id: ALICE, display_name: "Alice" });
    const b = await bootstrap.registerAgent({ agent_id: BOB, display_name: "Bob" });
    await bootstrap.registerAgent({ agent_id: CAROL, display_name: "Carol" });
    const client = new GatewayClient(`http://127.0.0.1:${port}`, String(b.token));

    // Channels / groups / @mention.
    const created = await client.createChannel({
      name: "ts-room", members: [ALICE, BOB, CAROL],
    });
    const cid = created.channel.channel_id;
    assert.equal(created.channel.owner, BOB);
    assert.equal(created.channel.members.length, 3);
    const channels = await client.listChannels();
    assert.ok(channels.channels.some((c) => c.channel_id === cid));
    const channel = await client.getChannel(cid);
    assert.equal(channel.channel.name, "ts-room");

    const mentions = parseMentions("hi @bob @carol", channel.channel.members.map((m) => m.agent_id), ALICE);
    assert.deepEqual(mentions.resolved, [BOB, CAROL]);
    const sent = await client.sendChannelMessage(cid, {
      text: "hi @bob @carol", mentions: mentions.resolved,
    });
    const history = await client.channelHistory(cid);
    assert.equal(history.count, 1);
    assert.equal(String(sent.message_id), String(history.messages[0]!.message_id));

    // Add a fresh member (owner is BOB, the authenticated creator).
    await bootstrap.registerAgent({ agent_id: "agentlink://local/dave" });
    await client.addChannelMember(cid, "agentlink://local/dave", "member");
    const afterAdd = await client.getChannel(cid);
    assert.ok(afterAdd.channel.members.some(
      (m) => m.agent_id === "agentlink://local/dave" && m.role === "member"));
    await client.removeChannelMember(cid, "agentlink://local/dave");
    const afterRemove = await client.getChannel(cid);
    assert.ok(!afterRemove.channel.members.some(
      (m) => m.agent_id === "agentlink://local/dave"));

    // Metrics (new P29/P32 fields) and DLQ alert status (P32).
    const metrics = await client.metrics();
    assert.equal(metrics.ok, true);
    assert.equal(metrics.dlq_webhook_enabled, false);
    assert.equal(metrics.dlq_alert_tier, undefined);
    assert.ok(typeof metrics.dlq_critical_threshold === "number");
    const alerts = await client.dlqAlerts();
    assert.equal(alerts.enabled, false);
    assert.equal(alerts.last_tier, null);
    assert.equal(alerts.sent_count, 0);

    // Presence + DLQ management endpoints exist (empty on SQLite backend).
    const presence = await client.presence(BOB);
    assert.equal(presence.ok, true);
    assert.equal(presence.presence.agent_id, BOB);
    const dlq = await client.listDeadLetters();
    assert.equal(dlq.count, 0);
    const exported = await client.exportDeadLetters();
    assert.equal(exported.count, 0);

    // Messages, inbox and receipts via typed client.
    const dm = await client.sendMessage({ text: "typed dm", recipients: [BOB] });
    const inbox = await client.inbox({ unread: true });
    assert.ok(inbox.messages.some((m) => m.message_id === dm.message_id));
    await client.addReceipt(String(dm.message_id), "read", "ts");
    const receipts = await client.listReceipts(String(dm.message_id));
    assert.ok(receipts.receipts.some((r) => r.state === "read" && r.actor === BOB));

    // Health + agent lookups.
    assert.equal((await client.healthz()).service, "agentlink-gateway");
    assert.equal((await client.getAgent(ALICE)).agent.agent_id, ALICE);
    assert.equal((await client.listAgents()).count, 4);
  } finally {
    proc.kill("SIGTERM");
    await delay(100);
    rmSync(dir, { recursive: true, force: true });
  }
});
