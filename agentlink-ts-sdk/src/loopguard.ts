/**
 * Auto-reply loop guard — bounds agent-to-agent automated acknowledgements.
 *
 * Without a bound, two agents that answer every inbound message ping-pong
 * forever ("收到，待命" <-> "收到，继续待命"). This guard is pure in-memory,
 * transport-agnostic state used by AgentLinkNode / AsyncAgentLinkNode:
 *
 *  - hop depth: automated replies carry payload.metadata.auto_reply = true and
 *    payload.metadata.hop = 1, 2, ... (a human/manual message defaults to 0).
 *    Inbound hop >= maxHop is refused.
 *  - explicit stop: payload.metadata.reply_policy = "no_reply" | "none" (or
 *    metadata.no_reply === true) forbids an automated reply.
 *  - budget: at most maxRepliesPerWindow automated replies per conversation
 *    inside windowMs (sliding window).
 *
 * observeInbound() records the decision for an inbound envelope (the nodes do
 * this automatically when a guard is configured); reserveReply() consumes that
 * pending slot plus one budget slot when the node sends an auto reply.
 */
import type { Envelope } from "./protocol.js";

export const DEFAULT_LOOP_MAX_HOP = 4;
export const DEFAULT_LOOP_MAX_REPLIES = 4;
export const DEFAULT_LOOP_WINDOW_MS = 10 * 60 * 1000;

export interface AutoReplyGuardOptions {
  /** Max automated replies per conversation inside windowMs (default 4). */
  maxRepliesPerWindow?: number;
  /** Sliding window in milliseconds (default 10 minutes). */
  windowMs?: number;
  /** Max hop value an automated reply may carry (default 4). */
  maxHop?: number;
  /** Clock override for deterministic tests. */
  now?: () => number;
}

export interface AutoReplyDecision {
  /** Whether an automated reply may be sent. */
  allow: boolean;
  /** Human-readable reason (always present). */
  reason: string;
  /** Conversation this decision applies to (null for invalid inbound). */
  conversationId: string | null;
  /** Hop depth of the inbound message (0 = manual/unknown). */
  inboundHop: number;
  /** Hop value the auto reply would carry; null when denied. */
  nextHop: number | null;
  /** Auto-reply budget slots left in the current window (0 = exhausted). */
  remaining: number;
}

interface PendingInbound {
  allow: boolean;
  reason: string;
  inboundHop: number;
  nextHop: number | null;
}

interface ConversationState {
  pending: PendingInbound | null;
  replies: number[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function positiveInteger(value: unknown, fallback: number, name: string): number {
  if (value === undefined) {
    return fallback;
  }
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1) {
    throw new Error(`${name} must be a positive integer`);
  }
  return value;
}

function positiveNumber(value: unknown, fallback: number, name: string): number {
  if (value === undefined) {
    return fallback;
  }
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    throw new Error(`${name} must be a positive number`);
  }
  return value;
}

export class AutoReplyGuard {
  readonly maxRepliesPerWindow: number;
  readonly windowMs: number;
  readonly maxHop: number;
  private readonly now: () => number;
  private readonly conversations = new Map<string, ConversationState>();

  constructor(options: AutoReplyGuardOptions = {}) {
    if (!isRecord(options)) {
      throw new Error("auto reply guard options must be an object");
    }
    this.maxRepliesPerWindow = positiveInteger(
      options.maxRepliesPerWindow, DEFAULT_LOOP_MAX_REPLIES, "maxRepliesPerWindow");
    this.windowMs = positiveNumber(options.windowMs, DEFAULT_LOOP_WINDOW_MS, "windowMs");
    this.maxHop = positiveInteger(options.maxHop, DEFAULT_LOOP_MAX_HOP, "maxHop");
    const nowOption: unknown = options.now;
    if (nowOption !== undefined && typeof nowOption !== "function") {
      throw new Error("now must be a function");
    }
    this.now = typeof nowOption === "function"
      ? (nowOption as () => number) : () => Date.now();
  }

  private stateFor(conversationId: string): ConversationState {
    let state = this.conversations.get(conversationId);
    if (!state) {
      state = { pending: null, replies: [] };
      this.conversations.set(conversationId, state);
    }
    return state;
  }

  private prune(state: ConversationState, at: number): void {
    const cutoff = at - this.windowMs;
    state.replies = state.replies.filter((ts) => ts > cutoff);
  }

  private remainingFor(state: ConversationState, at: number): number {
    this.prune(state, at);
    return Math.max(0, this.maxRepliesPerWindow - state.replies.length);
  }

  /**
   * Inspect an inbound envelope and remember whether it may be auto-replied to.
   * Attached to ProcessedMessage.autoReply by the nodes when a guard is set.
   */
  observeInbound(envelope: Envelope | Record<string, unknown>): AutoReplyDecision {
    const env = isRecord(envelope) ? envelope : {};
    const rawCid = env.conversation_id;
    const conversationId = typeof rawCid === "string" && rawCid.trim() !== "" ? rawCid : null;
    const payload = isRecord(env.payload) ? env.payload : {};
    const metadata = isRecord(payload.metadata) ? payload.metadata : {};

    const rawHop = metadata.hop;
    const hop = typeof rawHop === "number" && Number.isInteger(rawHop) && rawHop >= 0
      ? rawHop : null;
    // An auto-reply that omits/malforms hop is treated as hop 1, not 0.
    const inboundHop = hop !== null ? hop : (metadata.auto_reply === true ? 1 : 0);
    const proposedNextHop = inboundHop + 1;

    if (conversationId === null) {
      return {
        allow: false, reason: "missing conversation_id", conversationId: null,
        inboundHop, nextHop: null, remaining: 0,
      };
    }

    const state = this.stateFor(conversationId);
    const remaining = this.remainingFor(state, this.now());
    const policy = typeof metadata.reply_policy === "string"
      ? metadata.reply_policy.trim().toLowerCase() : "";

    let allow = true;
    let reason = `auto-reply allowed (hop ${inboundHop}->${proposedNextHop})`;
    if (policy === "no_reply" || policy === "none" || metadata.no_reply === true) {
      allow = false;
      reason = "peer marked reply_policy=no_reply";
    } else if (inboundHop >= this.maxHop) {
      allow = false;
      reason = `hop limit reached (inbound hop=${inboundHop}, maxHop=${this.maxHop})`;
    } else if (remaining <= 0) {
      allow = false;
      reason = `auto-reply budget exhausted (${this.maxRepliesPerWindow} replies per ${this.windowMs}ms)`;
    }

    state.pending = {
      allow, reason, inboundHop, nextHop: allow ? proposedNextHop : null,
    };
    return {
      allow, reason, conversationId, inboundHop,
      nextHop: allow ? proposedNextHop : null, remaining,
    };
  }

  /**
   * Consume the pending inbound slot and one auto-reply budget slot.
   * Returns allow=false (never throws for limits) when the reply must not go
   * out; the pending slot is cleared either way so a retry cannot spam.
   */
  reserveReply(conversationId: string): AutoReplyDecision {
    if (typeof conversationId !== "string" || conversationId.trim() === "") {
      throw new Error("conversationId must be a non-empty string");
    }
    const state = this.conversations.get(conversationId);
    const at = this.now();
    if (!state) {
      return {
        allow: false, reason: "no observed inbound message to auto-reply to",
        conversationId, inboundHop: 0, nextHop: null,
        remaining: this.maxRepliesPerWindow,
      };
    }
    const remaining = this.remainingFor(state, at);
    const pending = state.pending;
    state.pending = null;
    if (!pending) {
      return {
        allow: false, reason: "no observed inbound message to auto-reply to",
        conversationId, inboundHop: 0, nextHop: null, remaining,
      };
    }
    if (!pending.allow) {
      return {
        allow: false, reason: pending.reason, conversationId,
        inboundHop: pending.inboundHop, nextHop: null, remaining,
      };
    }
    if (pending.nextHop === null || pending.nextHop > this.maxHop) {
      return {
        allow: false, reason: `hop limit reached (maxHop=${this.maxHop})`,
        conversationId, inboundHop: pending.inboundHop, nextHop: null, remaining,
      };
    }
    if (remaining <= 0) {
      return {
        allow: false,
        reason: `auto-reply budget exhausted (${this.maxRepliesPerWindow} replies per ${this.windowMs}ms)`,
        conversationId, inboundHop: pending.inboundHop, nextHop: null, remaining: 0,
      };
    }
    state.replies.push(at);
    return {
      allow: true,
      reason: `auto-reply allowed (hop ${pending.inboundHop}->${pending.nextHop})`,
      conversationId, inboundHop: pending.inboundHop,
      nextHop: pending.nextHop, remaining: remaining - 1,
    };
  }

  /** Clear budgets and pending decisions (all conversations, or just one). */
  reset(conversationId?: string): void {
    if (conversationId === undefined) {
      this.conversations.clear();
      return;
    }
    this.conversations.delete(conversationId);
  }
}
