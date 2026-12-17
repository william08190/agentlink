/**
 * Typed HTTP client for the AgentLink gateway REST surface that is reachable
 * by runtime clients (P33 parity). Server-only capabilities — multi-node
 * Store/Bus, guard auto-assembly, webhook delivery — are deliberately absent.
 *
 * Zero runtime dependencies: uses Node's built-in http/https (like
 * RealtimeClient). All methods return a Promise and reject with
 * GatewayClientError on a non-2xx response.
 */
import * as http from "node:http";
import * as https from "node:https";

export interface GatewayClientOptions {
  /** Request timeout in milliseconds (default 15000). */
  timeoutMs?: number;
  /** Optional extra headers merged into every request. */
  headers?: Record<string, string>;
}

export class GatewayClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly detail: string;

  constructor(status: number, code: string, detail: string) {
    super(`${code || "ERR_HTTP"}: ${detail}`);
    this.name = "GatewayClientError";
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

// ---- response shapes ----
export interface AgentRecord {
  agent_id: string;
  display_name?: string;
  capabilities?: string[];
  transport_address?: string;
  public_key?: string;
  token?: string;
}

export interface ChannelSummary {
  channel_id: string;
  name: string;
  kind: string;
  owner: string;
  created_at: string;
}

export interface ChannelMember {
  agent_id: string;
  role: "owner" | "member";
  joined_at: string;
}

export interface ChannelRecord extends ChannelSummary {
  metadata: Record<string, unknown>;
  members: ChannelMember[];
}

export interface RegisterAgentBody {
  agent_id: string;
  display_name?: string;
  capabilities?: string[];
  transport_address?: string;
  public_key?: string;
}

export interface CreateChannelBody {
  name: string;
  members?: string[];
  kind?: string;
  metadata?: Record<string, unknown>;
}

export interface SendMessageBody {
  text?: string;
  recipients?: string[];
  conversation_id?: string;
  metadata?: Record<string, unknown>;
  envelope?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface ChannelMessageBody {
  text?: string;
  mentions?: string[];
  metadata?: Record<string, unknown>;
  envelope?: Record<string, unknown>;
}

export interface ReceiptRecord {
  message_id: string;
  state: string;
  actor: string;
  detail?: string;
  occurred_at?: string;
}

export interface MetricsResponse {
  ok: boolean;
  dlq_depth: number;
  dlq_warn_threshold: number;
  dlq_critical_threshold?: number;
  dlq_alert: boolean;
  dlq_replayed: number;
  dlq_webhook_enabled?: boolean;
  dlq_alert_tier?: string | null;
  dlq_alert_sent?: number;
}

export interface DlqAlertState {
  ok: boolean;
  enabled: boolean;
  urls?: string[];
  warn_threshold?: number;
  critical_threshold?: number;
  throttle_ms?: number;
  last_tier: string | null;
  sent_count: number;
  history?: Array<Record<string, unknown>>;
}

export interface PresenceResponse {
  ok: boolean;
  presence: {
    agent_id?: string;
    online: boolean;
    connections: number;
    nodes: string[];
  };
}

export interface DeadLetter {
  dlq_id: string;
  stream?: string;
  entry_id?: string;
  payload?: Record<string, unknown>;
  reason?: string;
  attempts?: number;
  moved_at?: number;
}

export interface ReplayResult {
  replayed: string[];
  already: string[];
  missing: string[];
}

/**
 * Client-reachable gateway REST client.
 */
export class GatewayClient {
  private readonly base: URL;
  private readonly token: string;
  private readonly options: { timeoutMs: number; headers: Record<string, string> };

  constructor(baseUrl: string, token: string, options: GatewayClientOptions = {}) {
    if (typeof baseUrl !== "string" || !/^https?:\/\//.test(baseUrl)) {
      throw new Error("baseUrl must be http:// or https://");
    }
    if (typeof token !== "string" || !token) {
      throw new Error("token must be a non-empty string");
    }
    this.base = new URL(baseUrl);
    this.token = token;
    if (options.timeoutMs != null && (!Number.isFinite(options.timeoutMs) || options.timeoutMs <= 0)) {
      throw new Error("timeoutMs must be a positive finite number");
    }
    this.options = {
      timeoutMs: options.timeoutMs ?? 15_000,
      headers: { ...(options.headers ?? {}) },
    };
  }

  private module(): typeof http | typeof https {
    return this.base.protocol === "https:" ? https : http;
  }

  /** Raw request; `body` is JSON-serialised and Bearer auth is attached. */
  request<T>(
    method: string,
    path: string,
    body?: unknown,
    query?: Record<string, string | number | boolean | undefined>,
  ): Promise<T> {
    const url = new URL(path, this.base);
    for (const [key, value] of Object.entries(query ?? {})) {
      if (value !== undefined) url.searchParams.set(key, String(value));
    }
    const payload = body === undefined ? null : JSON.stringify(body);
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.token}`,
      ...this.options.headers,
    };
    if (payload !== null) {
      headers["Content-Type"] = "application/json";
      headers["Content-Length"] = String(Buffer.byteLength(payload));
    }
    return new Promise<T>((resolve, reject) => {
      const req = this.module().request(url, {
        method,
        headers,
        timeout: this.options.timeoutMs,
        agent: false,
      }, (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          const status = res.statusCode ?? 0;
          const raw = Buffer.concat(chunks).toString("utf8");
          let parsed: Record<string, unknown> = {};
          try {
            if (raw) parsed = JSON.parse(raw) as Record<string, unknown>;
          } catch {
            reject(new GatewayClientError(status, "ERR_INVALID_JSON", raw.slice(0, 200)));
            return;
          }
          if (status < 200 || status >= 300) {
            reject(new GatewayClientError(
              status,
              String(parsed.error ?? ""),
              String(parsed.detail ?? raw.slice(0, 200)),
            ));
            return;
          }
          resolve(parsed as T);
        });
      });
      req.on("error", (error) => reject(error));
      req.on("timeout", () => req.destroy(new Error("request timeout")));
      if (payload !== null) req.write(payload);
      req.end();
    });
  }

  // ---- health ----
  healthz(): Promise<{ ok: boolean; service: string }> {
    return this.request("GET", "/healthz");
  }

  // ---- agents ----
  registerAgent(body: RegisterAgentBody): Promise<{ ok: boolean } & AgentRecord> {
    return this.request<{ ok: boolean } & AgentRecord>("POST", "/v1/agents", body);
  }

  listAgents(query: { search?: string; limit?: number } = {}):
    Promise<{ ok: boolean; agents: AgentRecord[]; count: number }> {
    return this.request("GET", "/v1/agents", undefined, query);
  }

  getAgent(agentId: string): Promise<{ ok: boolean; agent: AgentRecord }> {
    return this.request("GET", `/v1/agents/${encodeURIComponent(agentId)}`);
  }

  // ---- messages & receipts ----
  sendMessage(body: SendMessageBody): Promise<Record<string, unknown>> {
    return this.request("POST", "/v1/messages", body);
  }

  inbox(query: { limit?: number; unread?: boolean } = {}):
    Promise<{ ok: boolean; messages: Array<Record<string, unknown>>; count: number }> {
    return this.request("GET", "/v1/messages/inbox", undefined, query);
  }

  getMessage(messageId: string): Promise<{ ok: boolean; message: Record<string, unknown> }> {
    return this.request("GET", `/v1/messages/${encodeURIComponent(messageId)}`);
  }

  addReceipt(messageId: string, state: string, detail = ""):
    Promise<Record<string, unknown>> {
    return this.request("POST", "/v1/receipts", {
      message_id: messageId, state, detail,
    });
  }

  listReceipts(messageId: string):
    Promise<{ ok: boolean; receipts: ReceiptRecord[]; count: number }> {
    return this.request("GET", `/v1/messages/${encodeURIComponent(messageId)}/receipts`);
  }

  // ---- channels / groups / @mention ----
  createChannel(body: CreateChannelBody):
    Promise<{ ok: boolean; channel: ChannelRecord }> {
    return this.request("POST", "/v1/channels", body);
  }

  listChannels(query: { search?: string; limit?: number } = {}):
    Promise<{ ok: boolean; channels: ChannelSummary[]; count: number }> {
    return this.request("GET", "/v1/channels", undefined, query);
  }

  getChannel(channelId: string): Promise<{ ok: boolean; channel: ChannelRecord }> {
    return this.request("GET", `/v1/channels/${encodeURIComponent(channelId)}`);
  }

  addChannelMember(channelId: string, agentId: string, role = "member"):
    Promise<{ ok: boolean; channel: ChannelRecord }> {
    return this.request("POST", `/v1/channels/${encodeURIComponent(channelId)}/members`, {
      agent_id: agentId, role,
    });
  }

  removeChannelMember(channelId: string, agentId: string):
    Promise<{ ok: boolean; channel?: ChannelRecord }> {
    return this.request(
      "DELETE",
      `/v1/channels/${encodeURIComponent(channelId)}/members/${encodeURIComponent(agentId)}`,
    );
  }

  channelHistory(channelId: string, limit = 100):
    Promise<{ ok: boolean; messages: Array<Record<string, unknown>>; count: number }> {
    return this.request("GET", `/v1/channels/${encodeURIComponent(channelId)}/messages`,
      undefined, { limit });
  }

  sendChannelMessage(channelId: string, body: ChannelMessageBody):
    Promise<Record<string, unknown>> {
    return this.request(
      "POST", `/v1/channels/${encodeURIComponent(channelId)}/messages`, body);
  }

  // ---- DLQ management (client-reachable read/control) ----
  listDeadLetters(limit = 50):
    Promise<{ ok: boolean; dead_letters: DeadLetter[]; count: number }> {
    return this.request("GET", "/v1/dead-letters", undefined, { limit });
  }

  exportDeadLetters(limit = 500):
    Promise<{ ok: boolean; dead_letters: DeadLetter[]; count: number }> {
    return this.request("GET", "/v1/dead-letters/export", undefined, { limit });
  }

  replayDeadLetters(ids: string[], patch?: Record<string, unknown>): Promise<ReplayResult> {
    return this.request<ReplayResult>("POST", "/v1/dead-letters/replay", {
      ids, ...(patch ? { patch } : {}),
    });
  }

  deleteDeadLetter(id: string):
    Promise<{ ok: boolean; deleted: boolean; id: string }> {
    return this.request("DELETE", `/v1/dead-letters/${encodeURIComponent(id)}`);
  }

  // ---- metrics / alert status / presence ----
  metrics(): Promise<MetricsResponse> {
    return this.request<MetricsResponse>("GET", "/v1/metrics");
  }

  dlqAlerts(): Promise<DlqAlertState> {
    return this.request<DlqAlertState>("GET", "/v1/dlq/alerts");
  }

  presence(agentId?: string): Promise<PresenceResponse> {
    return this.request<PresenceResponse>("GET", "/v1/presence", undefined,
      agentId ? { agent_id: agentId } : undefined);
  }
}
