/**
 * Runtime realtime client for the AgentLink gateway (SSE / WebSocket).
 *
 * Zero runtime third-party dependencies (Node >= 20). Mirrors the Python SDK
 * `RealtimeClient`: one API for both transports, exponential-backoff reconnect,
 * `seq` de-duplication, durable resume point and ACK (WS frame / HTTP fallback).
 */
import * as http from "node:http";
import * as https from "node:https";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

export const RT_CONNECTING = "connecting";
export const RT_CONNECTED = "connected";
export const RT_RECONNECTING = "reconnecting";
export const RT_CLOSED = "closed";

export type RealtimeStatusValue =
  | typeof RT_CONNECTING | typeof RT_CONNECTED
  | typeof RT_RECONNECTING | typeof RT_CLOSED;
export type RealtimeTransport = "auto" | "sse" | "ws";
export type ActiveTransport = "sse" | "ws" | null;

export interface RealtimeClientOptions {
  /** "auto" tries WebSocket first and falls back to SSE (default "auto"). */
  transport?: RealtimeTransport;
  reconnect?: boolean;
  initialBackoffMs?: number;
  maxBackoffMs?: number;
  timeoutMs?: number;
  /** Initial resume sequence; a statePath file, when present, takes precedence. */
  since?: number;
  /** Optional JSON file {"last_seq": N}; atomically updated for cross-process resume. */
  statePath?: string;
  /** Optional channel feed filter; the gateway checks channel membership. */
  channelId?: string;
}

export interface RealtimeEvent {
  type: string;
  seq?: number;
  [key: string]: unknown;
}

export interface RealtimeClientStatus {
  status: RealtimeStatusValue;
  transport: ActiveTransport;
  lastSeq: number;
  stats: {
    events: number;
    duplicates: number;
    reconnects: number;
    errors: number;
    acks: number;
  };
}

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function validateOptions(options: RealtimeClientOptions): Required<RealtimeClientOptions> {
  const out: Required<RealtimeClientOptions> = {
    transport: options.transport ?? "auto",
    reconnect: options.reconnect ?? true,
    initialBackoffMs: options.initialBackoffMs ?? 500,
    maxBackoffMs: options.maxBackoffMs ?? 10_000,
    timeoutMs: options.timeoutMs ?? 15_000,
    since: options.since ?? 0,
    statePath: options.statePath ?? "",
    channelId: options.channelId ?? "",
  };
  if (!["auto", "sse", "ws"].includes(out.transport)) {
    throw new Error("transport must be auto, sse or ws");
  }
  if (!Number.isFinite(out.since) || out.since < 0 || !Number.isInteger(out.since)) {
    throw new Error("since must be a non-negative integer");
  }
  if (!Number.isFinite(out.initialBackoffMs) || out.initialBackoffMs <= 0 ||
      !Number.isFinite(out.maxBackoffMs) || out.maxBackoffMs < out.initialBackoffMs) {
    throw new Error("invalid backoff settings");
  }
  if (!Number.isFinite(out.timeoutMs) || out.timeoutMs <= 0) {
    throw new Error("timeoutMs must be positive");
  }
  return out;
}

function maskedFrame(opcode: number, payload: Buffer): Buffer {
  const mask = randomBytes(4);
  const len = payload.length;
  let head: Buffer;
  if (len < 126) {
    head = Buffer.from([0x80 | opcode, 0x80 | len]);
  } else if (len < 65_536) {
    head = Buffer.alloc(4);
    head[0] = 0x80 | opcode;
    head[1] = 0xfe;
    head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10);
    head[0] = 0x80 | opcode;
    head[1] = 0xff;
    head.writeBigUInt64BE(BigInt(len), 2);
  }
  const body = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i += 1) body[i] = payload[i]! ^ mask[i % 4]!;
  return Buffer.concat([head, mask, body]);
}

function parseFrames(buf: Buffer): {
  frames: Array<{ opcode: number; payload: Buffer }>;
  rest: Buffer;
} {
  const frames: Array<{ opcode: number; payload: Buffer }> = [];
  let offset = 0;
  while (buf.length - offset >= 2) {
    const opcode = buf[offset]! & 0x0f;
    const masked = (buf[offset + 1]! & 0x80) !== 0;
    let len = buf[offset + 1]! & 0x7f;
    let cursor = offset + 2;
    if (len === 126) {
      if (buf.length - cursor < 2) break;
      len = buf.readUInt16BE(cursor);
      cursor += 2;
    } else if (len === 127) {
      if (buf.length - cursor < 8) break;
      const big = buf.readBigUInt64BE(cursor);
      if (big > BigInt(Number.MAX_SAFE_INTEGER)) break;
      len = Number(big);
      cursor += 8;
    }
    if (masked) cursor += 4; // defensive: server frames must be unmasked
    if (buf.length - cursor < len) break;
    frames.push({ opcode, payload: buf.subarray(cursor, cursor + len) });
    offset = cursor + len;
  }
  return { frames, rest: buf.subarray(offset) };
}

/** Unified SSE/WebSocket client with reconnect, dedupe, resume and ACK. */
export class RealtimeClient {
  private readonly options: Required<RealtimeClientOptions>;
  private readonly onEvent?: (event: RealtimeEvent) => void;
  private readonly onStatus?: (status: RealtimeStatusValue) => void;
  private readonly onError?: (error: unknown) => void;
  private readonly baseUrl: URL;
  private readonly token: string;

  private statusValue: RealtimeStatusValue = RT_CLOSED;
  private active: ActiveTransport = null;
  private lastSeq: number;
  private readonly stats: RealtimeClientStatus["stats"] = {
    events: 0, duplicates: 0, reconnects: 0, errors: 0, acks: 0,
  };
  private stopped = true;
  private forceReconnect = false;
  private currentSocket: import("node:stream").Duplex | null = null;
  private currentRequest: http.ClientRequest | null = null;

  constructor(baseUrl: string, token: string, options: RealtimeClientOptions = {},
              callbacks: {
                onEvent?: (event: RealtimeEvent) => void;
                onStatus?: (status: RealtimeStatusValue) => void;
                onError?: (error: unknown) => void;
              } = {}) {
    if (typeof baseUrl !== "string" || !/^https?:\/\//.test(baseUrl)) {
      throw new Error("baseUrl must be http:// or https://");
    }
    if (typeof token !== "string" || !token) throw new Error("token is required");
    this.baseUrl = new URL(baseUrl);
    this.token = token;
    this.options = validateOptions(options);
    this.onEvent = callbacks.onEvent;
    this.onStatus = callbacks.onStatus;
    this.onError = callbacks.onError;
    this.lastSeq = this.options.since;
    this.loadState();
  }

  /** Start the receive loop in the background. Safe to call repeatedly. */
  start(): void {
    if (!this.stopped) return;
    this.stopped = false;
    void this.runForever();
  }

  /** Stop the loop and close streams; status becomes "closed". */
  stop(): void {
    this.stopped = true;
    this.forceReconnect = true;
    this.closeStreams();
    this.setStatus(RT_CLOSED);
  }

  /** Drop the current stream and reconnect immediately using the resume point. */
  requestReconnect(): void {
    this.forceReconnect = true;
    this.closeStreams();
  }

  status(): RealtimeClientStatus {
    return {
      status: this.statusValue,
      transport: this.active,
      lastSeq: this.lastSeq,
      stats: { ...this.stats },
    };
  }

  /** ACK via a WS frame when online; otherwise POST /v1/receipts. */
  sendAck(messageId: string): Promise<boolean> {
    if (typeof messageId !== "string" || !messageId) {
      throw new Error("messageId is required");
    }
    if (this.active === "ws" && this.currentSocket && !this.forceReconnect) {
      try {
        this.currentSocket.write(maskedFrame(
          0x1, Buffer.from(JSON.stringify({ type: "ack", message_id: messageId }), "utf8")));
        this.stats.acks += 1;
        return Promise.resolve(true);
      } catch (error) {
        this.recordError(error);
      }
    }
    return this.postReceipt(messageId);
  }

  /** Application-level ping (WS only). */
  sendPing(): boolean {
    if (this.active !== "ws" || !this.currentSocket) return false;
    try {
      this.currentSocket.write(maskedFrame(
        0x1, Buffer.from(JSON.stringify({ type: "ping" }), "utf8")));
      return true;
    } catch (error) {
      this.recordError(error);
      return false;
    }
  }

  // ---- state / callbacks ----
  private loadState(): void {
    const path = this.options.statePath;
    if (!path || !existsSync(path)) return;
    try {
      const data = JSON.parse(readFileSync(path, "utf8")) as { last_seq?: unknown };
      const seq = Number(data?.last_seq ?? 0);
      if (Number.isInteger(seq) && seq > this.lastSeq) this.lastSeq = seq;
    } catch (error) {
      this.recordError(error);
    }
  }

  private saveState(): void {
    const path = this.options.statePath;
    if (!path) return;
    try {
      const absolute = resolve(path);
      const parent = dirname(absolute);
      mkdirSync(parent, { recursive: true });
      const tmp = `${absolute}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
      writeFileSync(tmp, JSON.stringify({ last_seq: this.lastSeq }), "utf8");
      renameSync(tmp, absolute);
    } catch (error) {
      this.recordError(error);
    }
  }

  private setStatus(value: RealtimeStatusValue): void {
    const changed = this.statusValue !== value;
    this.statusValue = value;
    if (changed && this.onStatus) {
      try { this.onStatus(value); } catch (error) { this.recordError(error); }
    }
  }

  private recordError(error: unknown): void {
    this.stats.errors += 1;
    if (this.onError) {
      try { this.onError(error); } catch { /* callback isolation */ }
    }
  }

  private dispatch(event: RealtimeEvent): void {
    if (!event || typeof event !== "object") return;
    const raw = event.seq;
    const seq = typeof raw === "number" && Number.isInteger(raw) && raw > 0 ? raw : 0;
    if (seq && seq <= this.lastSeq) {
      this.stats.duplicates += 1;
      return;
    }
    if (seq) this.lastSeq = seq;
    this.stats.events += 1;
    if (seq) this.saveState();
    if (this.onEvent) {
      try { this.onEvent(event); } catch (error) { this.recordError(error); }
    }
  }

  private closeStreams(): void {
    const socket = this.currentSocket;
    const req = this.currentRequest;
    this.currentSocket = null;
    this.currentRequest = null;
    this.active = null;
    try { socket?.destroy(); } catch { /* ignore */ }
    try { req?.destroy(); } catch { /* ignore */ }
  }

  // ---- HTTP helpers ----
  private module(): typeof http | typeof https {
    return this.baseUrl.protocol === "https:" ? https : http;
  }

  private request(path: string, headers: Record<string, string>,
                  method = "GET"): http.ClientRequest {
    const url = new URL(path, this.baseUrl);
    const req = this.module().request(url, {
      method,
      headers,
      timeout: this.options.timeoutMs,
      agent: false,
    });
    req.on("error", (error) => this.recordError(error));
    this.currentRequest = req;
    return req;
  }

  private postReceipt(messageId: string): Promise<boolean> {
    const body = JSON.stringify({ message_id: messageId, state: "read" });
    return new Promise<boolean>((resolve) => {
      const req = this.request("/v1/receipts", {
        "Content-Type": "application/json",
        Authorization: `Bearer ${this.token}`,
        "Content-Length": String(Buffer.byteLength(body)),
      }, "POST");
      let settled = false;
      const finish = (ok: boolean): void => {
        if (settled) return;
        settled = true;
        if (ok) this.stats.acks += 1;
        resolve(ok);
      };
      req.on("response", (res) => {
        res.resume();
        finish(res.statusCode === 200 || res.statusCode === 201);
      });
      req.on("error", (error) => {
        this.recordError(error);
        finish(false);
      });
      req.end(body);
    });
  }

  // ---- receive loops ----
  private async runForever(): Promise<void> {
    let delay = this.options.initialBackoffMs;
    while (!this.stopped) {
      this.forceReconnect = false;
      this.setStatus(RT_CONNECTING);
      try {
        if (this.options.transport === "auto") {
          if (!(await this.tryWsOnce())) await this.sseLoop();
        } else if (this.options.transport === "ws") {
          await this.tryWsOnce();
        } else {
          await this.sseLoop();
        }
      } catch (error) {
        this.recordError(error);
      }
      if (this.stopped || !this.options.reconnect) break;
      this.stats.reconnects += 1;
      this.setStatus(RT_RECONNECTING);
      // Jitter avoids reconnect storms when several clients are restarted together.
      const wait = Math.round(delay * (0.8 + Math.random() * 0.4));
      await new Promise<void>((resolveWait) => setTimeout(resolveWait, wait));
      delay = Math.min(delay * 2, this.options.maxBackoffMs);
    }
    this.closeStreams();
  }

  private tryWsOnce(): Promise<boolean> {
    return new Promise<boolean>((resolve, reject) => {
      const key = randomBytes(16).toString("base64");
      const url = new URL("/v1/ws", this.baseUrl);
      url.searchParams.set("token", this.token);
      url.searchParams.set("since", String(this.lastSeq));
      if (this.options.channelId) url.searchParams.set("channel", this.options.channelId);
      const req = this.module().request(url, {
        method: "GET",
        headers: {
          Connection: "Upgrade",
          Upgrade: "websocket",
          "Sec-WebSocket-Key": key,
          "Sec-WebSocket-Version": "13",
          Authorization: `Bearer ${this.token}`,
        },
        timeout: this.options.timeoutMs,
        agent: false,
      });
      this.currentRequest = req;
      let finished = false;
      const done = (ok: boolean, error?: unknown): void => {
        if (finished) return;
        finished = true;
        if (error && this.options.transport === "ws") {
          reject(error);
        } else {
          resolve(ok);
        }
      };
      req.on("error", (error) => done(false, error));
      req.on("timeout", () => req.destroy(new Error("websocket handshake timeout")));
      req.on("response", (res) => {
        res.resume();
        done(false, new Error(`websocket upgrade refused: HTTP ${res.statusCode}`));
      });
      req.on("upgrade", (res, socket, head) => {
        const accept = createHash("sha1").update(key + WS_GUID).digest("base64");
        if (res.headers["sec-websocket-accept"] !== accept) {
          socket.destroy();
          done(false, new Error("websocket accept mismatch"));
          return;
        }
        this.currentSocket = socket;
        this.currentRequest = null;
        this.active = "ws";
        this.setStatus(RT_CONNECTED);
        let buf: Buffer = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
        socket.setTimeout(0);
        socket.on("data", (chunk: Buffer) => {
          buf = Buffer.concat([buf, chunk]);
          const parsed = parseFrames(buf);
          buf = parsed.rest;
          for (const frame of parsed.frames) {
            if (frame.opcode === 0x8) {
              done(true);
              return;
            }
            if (frame.opcode === 0x9) {
              try { socket.write(maskedFrame(0xa, frame.payload)); } catch { /* ignore */ }
              continue;
            }
            if (frame.opcode !== 0x1) continue;
            try {
              const obj = JSON.parse(frame.payload.toString("utf8")) as RealtimeEvent;
              if (obj && typeof obj === "object" && "type" in obj) this.dispatch(obj);
            } catch { /* ignore malformed frames */ }
          }
        });
        const cleanup = (): void => {
          if (this.currentSocket === socket) {
            this.currentSocket = null;
            this.active = null;
          }
          done(true);
        };
        socket.on("close", cleanup);
        socket.on("error", (error) => {
          this.recordError(error);
          cleanup();
        });
      });
      req.end();
    });
  }

  private sseLoop(): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      const headers: Record<string, string> = {
        Accept: "text/event-stream",
        Authorization: `Bearer ${this.token}`,
      };
      if (this.lastSeq) headers["Last-Event-ID"] = String(this.lastSeq);
      const url = new URL("/v1/events", this.baseUrl);
      url.searchParams.set("token", this.token);
      if (this.options.channelId) url.searchParams.set("channel", this.options.channelId);
      const req = this.module().request(url, {
        method: "GET", headers, timeout: this.options.timeoutMs, agent: false,
      });
      req.on("error", (error) => this.recordError(error));
      this.currentRequest = req;
      let finished = false;
      const done = (error?: unknown): void => {
        if (finished) return;
        finished = true;
        if (error) reject(error);
        else resolve();
      };
      req.on("error", (error) => done(error));
      req.on("response", (res) => {
        if (res.statusCode !== 200) {
          res.resume();
          done(new Error(`SSE stream refused: HTTP ${res.statusCode}`));
          return;
        }
        this.currentSocket = res.socket;
        this.active = "sse";
        this.setStatus(RT_CONNECTED);
        let buf = "";
        let eventId: number | null = null;
        let eventType: string | null = null;
        let data: string | null = null;
        res.setEncoding("utf8");
        res.on("data", (chunk: string) => {
          buf += chunk;
          while (buf.includes("\n")) {
            const index = buf.indexOf("\n");
            const line = buf.slice(0, index).replace(/\r$/, "");
            buf = buf.slice(index + 1);
            if (line === "") {
              if (data !== null) {
                try {
                  const obj = JSON.parse(data) as RealtimeEvent;
                  if (obj && typeof obj === "object") {
                    if (!("type" in obj)) (obj as Record<string, unknown>).type = eventType || "message";
                    if (eventId !== null && !("seq" in obj)) obj.seq = eventId;
                    this.dispatch(obj);
                  }
                } catch { /* ignore malformed payload */ }
              }
              eventId = null;
              eventType = null;
              data = null;
            } else if (line.startsWith("id: ")) {
              const value = Number(line.slice(4));
              eventId = Number.isInteger(value) && value > 0 ? value : null;
            } else if (line.startsWith("event: ")) {
              eventType = line.slice(7);
            } else if (line.startsWith("data: ")) {
              data = line.slice(6);
            }
          }
        });
        res.on("close", () => {
          if (this.currentSocket === res.socket) {
            this.currentSocket = null;
            this.active = null;
          }
          done();
        });
        res.on("error", (error) => {
          this.recordError(error);
          done(error);
        });
      });
      req.end();
    });
  }
}
