/**
 * Runtime realtime client (v0.12.0): SSE/WS parity with the Python SDK,
 * auto-reconnect, seq dedupe, durable resume and ACK. Includes a local fake
 * gateway plus an interoperability test against the real Python HTTP gateway.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import * as http from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  RealtimeClient, type RealtimeClientOptions, type RealtimeEvent,
} from "../src/index.js";

const TEST_DIR = dirname(fileURLToPath(import.meta.url));
const PY_GATEWAY = resolve(TEST_DIR, "../../../agentlink-sdk/tools/gateway_server.py");
const ALICE = "agentlink://local/alice";
const BOB = "agentlink://local/bob";

function delay(ms: number): Promise<void> {
  return new Promise((done) => setTimeout(done, ms));
}

async function waitFor(predicate: () => boolean, timeoutMs = 5000, label = "condition"): Promise<void> {
  const start = Date.now();
  while (!predicate()) {
    if (Date.now() - start > timeoutMs) throw new Error(`timeout waiting for ${label}`);
    await delay(25);
  }
}

interface FakeEvent {
  seq: number;
  type: string;
  payload?: Record<string, unknown>;
}

function serverFrame(payload: string): Buffer {
  const body = Buffer.from(payload, "utf8");
  const len = body.length;
  const head = len < 126
    ? Buffer.from([0x81, len])
    : Buffer.concat([Buffer.from([0x81, 0xfe]), Buffer.alloc(2)]);
  if (len >= 126 && len < 65536) head.writeUInt16BE(len, 2);
  return Buffer.concat([head, body]);
}

function decodeClientFrames(buf: Buffer): { objects: Array<Record<string, unknown>>; rest: Buffer } {
  const objects: Array<Record<string, unknown>> = [];
  let offset = 0;
  while (buf.length - offset >= 2) {
    const masked = (buf[offset + 1]! & 0x80) !== 0;
    let len = buf[offset + 1]! & 0x7f;
    let cursor = offset + 2;
    if (masked && len === 126) { len = buf.readUInt16BE(cursor); cursor += 2; }
    if (buf.length - cursor < len + (masked ? 4 : 0)) break;
    const mask = masked ? buf.subarray(cursor, cursor + 4) : null;
    cursor += masked ? 4 : 0;
    const body = Buffer.from(buf.subarray(cursor, cursor + len));
    if (mask) for (let i = 0; i < body.length; i += 1) body[i]! ^= mask[i % 4]!;
    offset = cursor + len;
    try { objects.push(JSON.parse(body.toString("utf8"))); } catch { /* ignore */ }
  }
  return { objects, rest: buf.subarray(offset) };
}

class FakeGateway {
  private server: http.Server;
  private readonly sseStreams = new Set<http.ServerResponse>();
  private readonly wsSockets = new Set<import("node:stream").Duplex>();
  private readonly wsBuffers = new Map<import("node:stream").Duplex, Buffer>();
  port = 0;
  refuseWs = false;
  lastEventId: string | null = null;
  lastPath = "";
  readonly receipts: Array<{ messageId: string; state: string; token: string }> = [];
  readonly frames: Array<Record<string, unknown>> = [];

  constructor() {
    this.server = http.createServer((req, res) => {
      if (req.url?.startsWith("/v1/events")) {
        this.lastPath = req.url;
        this.lastEventId = req.headers["last-event-id"] as string ?? null;
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        });
        res.write(": connected\n\n");
        this.sseStreams.add(res);
        res.on("close", () => this.sseStreams.delete(res));
        return;
      }
      if (req.url === "/v1/receipts" && req.method === "POST") {
        let body = "";
        req.on("data", (chunk) => { body += chunk; });
        req.on("end", () => {
          const obj = JSON.parse(body) as Record<string, string>;
          this.receipts.push({
            messageId: obj.message_id ?? "", state: obj.state ?? "",
            token: String(req.headers.authorization || "").replace(/^Bearer /, ""),
          });
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
        });
        return;
      }
      res.writeHead(404);
      res.end();
    });
    this.server.on("upgrade", (req, socket, head) => {
      if (this.refuseWs) {
        socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        socket.destroy();
        return;
      }
      const key = String(req.headers["sec-websocket-key"] || "");
      const accept = createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
        .digest("base64");
      socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" + `Sec-WebSocket-Accept: ${accept}\r\n\r\n`);
      this.wsSockets.add(socket);
      this.wsBuffers.set(socket, Buffer.from(head || Buffer.alloc(0)));
      socket.on("data", (chunk: Buffer) => {
        const acc = Buffer.concat([this.wsBuffers.get(socket) ?? Buffer.alloc(0), chunk]);
        const parsed = decodeClientFrames(acc);
        this.wsBuffers.set(socket, parsed.rest);
        this.frames.push(...parsed.objects);
      });
      socket.on("close", () => {
        this.wsSockets.delete(socket);
        this.wsBuffers.delete(socket);
      });
    });
  }

  start(): Promise<void> {
    return new Promise((done) => this.server.listen(0, "127.0.0.1", () => {
      const addr = this.server.address();
      this.port = typeof addr === "object" && addr ? addr.port : 0;
      done();
    }));
  }

  publish(event: FakeEvent): void {
    const payload = JSON.stringify({
      type: event.type, seq: event.seq, payload: event.payload ?? {},
    });
    const sse = `id: ${event.seq}\nevent: ${event.type}\ndata: ${payload}\n\n`;
    for (const res of this.sseStreams) res.write(sse);
    const frame = serverFrame(payload);
    for (const socket of this.wsSockets) socket.write(frame);
  }

  dropStreams(): void {
    for (const res of [...this.sseStreams]) res.end();
    for (const socket of [...this.wsSockets]) socket.destroy();
  }

  close(): void {
    this.dropStreams();
    this.server.close();
  }
}

function clientFor(port: number, token: string, options: RealtimeClientOptions,
                   onEvent?: (event: RealtimeEvent) => void): RealtimeClient {
  return new RealtimeClient(`http://127.0.0.1:${port}`, token, options, { onEvent });
}

test("SSE client dispatches events, dedupes by seq and resumes from a state file", async () => {
  const gw = new FakeGateway();
  await gw.start();
  const dir = mkdtempSync(join(tmpdir(), "agentlink-rt-"));
  const statePath = join(dir, "state.json");
  const events: RealtimeEvent[] = [];
  const client = clientFor(gw.port, "tok-a", { transport: "sse", statePath },
    (event) => events.push(event));
  try {
    client.start();
    await waitFor(() => client.status().status === "connected", 5000, "sse connected");
    gw.publish({ seq: 1, type: "message", payload: { message_id: "m1" } });
    await waitFor(() => events.length === 1, 5000, "first event");
    assert.equal(events[0]?.seq, 1);
    assert.equal(client.status().lastSeq, 1);
    assert.ok(existsSync(statePath));

    gw.publish({ seq: 1, type: "message", payload: { message_id: "m1" } });
    await delay(150);
    assert.equal(events.length, 1);
    assert.equal(client.status().stats.duplicates, 1);
    gw.publish({ seq: 2, type: "message", payload: { message_id: "m2" } });
    await waitFor(() => events.length === 2, 5000, "second event");

    assert.equal(await client.sendAck("m1"), true);
    assert.equal(gw.receipts.length, 1);
    assert.deepEqual(
      { id: gw.receipts[0]?.messageId, state: gw.receipts[0]?.state, token: gw.receipts[0]?.token },
      { id: "m1", state: "read", token: "tok-a" });
    assert.equal(client.status().stats.acks, 1);
    assert.equal(JSON.parse(readFileSync(statePath, "utf8")).last_seq, 2);
    client.stop();

    const resumed: RealtimeEvent[] = [];
    const client2 = clientFor(gw.port, "tok-a", { transport: "sse", statePath },
      (event) => resumed.push(event));
    client2.start();
    await waitFor(() => client2.status().status === "connected", 5000, "resumed sse");
    assert.equal(gw.lastEventId, "2");
    gw.publish({ seq: 2, type: "message", payload: { message_id: "m2" } });
    await delay(150);
    assert.equal(resumed.length, 0);
    gw.publish({ seq: 3, type: "message", payload: { message_id: "m3" } });
    await waitFor(() => resumed.length === 1, 5000, "resumed event");
    assert.equal(client2.status().lastSeq, 3);
    client2.stop();
  } finally {
    client.stop();
    gw.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("WebSocket client dispatches events, sends ACK frames and replies to server pings", async () => {
  const gw = new FakeGateway();
  await gw.start();
  const events: RealtimeEvent[] = [];
  const client = clientFor(gw.port, "tok-b", { transport: "ws" },
    (event) => events.push(event));
  try {
    client.start();
    await waitFor(() => client.status().status === "connected", 5000, "ws connected");
    assert.equal(client.status().transport, "ws");
    gw.publish({ seq: 7, type: "message", payload: { message_id: "m7" } });
    await waitFor(() => events.length === 1, 5000, "ws event");
    assert.equal(events[0]?.seq, 7);

    assert.equal(await client.sendAck("m7"), true);
    await waitFor(() => gw.frames.some((f) => f.type === "ack"), 5000, "ack frame");
    assert.deepEqual(gw.frames.find((f) => f.type === "ack"),
      { type: "ack", message_id: "m7" });
    assert.equal(gw.receipts.length, 0); // WS ACK must not use the HTTP fallback
    assert.equal(client.sendPing(), true);
    await waitFor(() => gw.frames.some((f) => f.type === "ping"), 5000, "ping frame");
    client.stop();
  } finally {
    client.stop();
    gw.close();
  }
});

test("auto transport falls back to SSE and reconnect replays from last_seq", async () => {
  const gw = new FakeGateway();
  gw.refuseWs = true;
  await gw.start();
  const events: RealtimeEvent[] = [];
  const client = clientFor(gw.port, "tok-c", { transport: "auto", initialBackoffMs: 100 },
    (event) => events.push(event));
  try {
    client.start();
    await waitFor(() => client.status().status === "connected", 5000, "auto sse");
    assert.equal(client.status().transport, "sse");
    gw.publish({ seq: 4, type: "message", payload: { message_id: "m4" } });
    await waitFor(() => events.length === 1, 5000, "auto event");

    gw.dropStreams();
    await waitFor(() => client.status().stats.reconnects >= 1, 5000, "reconnect count");
    await waitFor(() => client.status().status === "connected", 5000, "reconnected");
    assert.equal(gw.lastEventId, "4");
    gw.publish({ seq: 4, type: "message", payload: { message_id: "m4" } });
    await delay(150);
    gw.publish({ seq: 5, type: "message", payload: { message_id: "m5" } });
    await waitFor(() => events.length === 2, 5000, "post-reconnect event");
    assert.equal(client.status().stats.duplicates, 1);
    assert.equal(client.status().lastSeq, 5);

    client.requestReconnect();
    await waitFor(() => client.status().stats.reconnects >= 2, 5000, "forced reconnect");
    await waitFor(() => client.status().status === "connected", 5000, "forced reconnect connected");
    client.stop();
    assert.equal(client.status().status, "closed");
  } finally {
    client.stop();
    gw.close();
  }
});

async function postJson(port: number, path: string, body: unknown,
                        token?: string): Promise<Record<string, any>> {
  const payload = JSON.stringify(body);
  return new Promise((done, reject) => {
    const req = http.request({
      host: "127.0.0.1", port, path, method: "POST",
      headers: {
        "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    }, (res) => {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => { text += chunk; });
      res.on("end", () => {
        try { done(JSON.parse(text)); } catch (error) { reject(error); }
      });
    });
    req.on("error", reject);
    req.end(payload);
  });
}

test("interop: TS client receives events from the real Python gateway and ACKs them", async () => {
  if (!existsSync(PY_GATEWAY)) {
    throw new Error(`Python gateway missing: ${PY_GATEWAY}`);
  }
  const dir = mkdtempSync(join(tmpdir(), "agentlink-ts-rt-interop-"));
  const proc: ChildProcess = spawn("python3", [
    PY_GATEWAY, "serve", "--db", join(dir, "gateway.db"), "--port", "0",
  ], { stdio: ["ignore", "pipe", "pipe"] });
  let output = "";
  proc.stdout?.on("data", (chunk: Buffer) => { output += chunk.toString(); });
  proc.stderr?.on("data", (chunk: Buffer) => { output += chunk.toString(); });
  let client: RealtimeClient | null = null;
  try {
    await waitFor(() => /http:\/\/127\.0\.0\.1:(\d+)\//.test(output), 10_000, "python gateway");
    const port = Number(/http:\/\/127\.0\.0\.1:(\d+)\//.exec(output)![1]);
    const a = await postJson(port, "/v1/agents", { agent_id: ALICE, display_name: "Alice" });
    const b = await postJson(port, "/v1/agents", { agent_id: BOB, display_name: "Bob" });
    const events: RealtimeEvent[] = [];
    client = clientFor(port, String(b.token), { transport: "auto", initialBackoffMs: 100 },
      (event) => events.push(event));
    client.start();
    await waitFor(() => client!.status().status === "connected", 5000, "interop connected");
    const sent = await postJson(port, "/v1/messages", {
      text: "TS realtime interop", recipients: [BOB],
    }, String(a.token));
    const messageId = String(sent.message_id);
    await waitFor(() => events.some((e) =>
      e.type === "message" && (e.payload as Record<string, unknown>)?.message_id === messageId),
    8000, "interop message event");
    assert.equal(client.status().lastSeq! > 0, true);
    assert.equal(await client.sendAck(messageId), true);

    // Receipt visible through the Python gateway HTTP API.
    const getReceipts = (): Promise<Record<string, any>> => new Promise((done, reject) => {
      http.get({ host: "127.0.0.1", port,
        path: `/v1/messages/${encodeURIComponent(messageId)}/receipts`,
        headers: { Authorization: `Bearer ${b.token}` } }, (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => { text += chunk; });
        res.on("end", () => done(JSON.parse(text)));
      }).on("error", reject);
    });
    let finalGot = await getReceipts();
    await waitFor(() => {
      if ((finalGot.receipts as Array<Record<string, string>>).some(
        (r) => r.state === "read" && r.actor === BOB)) return true;
      void getReceipts().then((value) => { finalGot = value; });
      return false;
    }, 5000, "interop receipt");
    assert.ok((finalGot.receipts as Array<Record<string, string>>).some(
      (r) => r.state === "read" && r.actor === BOB),
      `receipts: ${JSON.stringify(finalGot.receipts)}`);
    client.stop();
  } finally {
    client?.stop();
    proc.kill("SIGTERM");
    rmSync(dir, { recursive: true, force: true });
  }
});


test("channel feed selection adds ?channel= to the SSE stream", async () => {
  const gw = new FakeGateway();
  await gw.start();
  const client = clientFor(gw.port, "tok-channel", {
    transport: "sse", channelId: "channel-ops",
  });
  try {
    client.start();
    await waitFor(() => client.status().status === "connected", 5000, "channel sse");
    assert.match(gw.lastPath, /channel=channel-ops/);
    gw.publish({ seq: 1, type: "channel_message", payload: { channel_id: "channel-ops" } });
    await waitFor(() => client.status().lastSeq === 1, 5000, "channel event");
    client.stop();
  } finally {
    client.stop();
    gw.close();
  }
});
