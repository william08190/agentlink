/** Envelope construction, parsing and version negotiation (mirrors Python SDK). */
import {
  PROTOCOL, PROTOCOL_VERSION,
  type AgentId, type Envelope, type MessageKind, type UuidV7,
} from "./protocol.js";
import type { ErrorCode } from "./protocol.js";
import { ErrorCodes } from "./errors.js";
import { nowRfc3339, uuid7 } from "./json.js";

export const SUPPORTED_MAJOR = 1;

/** Lifecycle states (SPEC v1 §5). Delivered != Processed. */
export const STATES = [
  "Accepted", "Persisted", "Delivered", "Read", "Processed", "Replied",
] as const;

export interface BuildEnvelopeOptions {
  sender: string;
  recipients: string[];
  text: string;
  idempotencyKey?: string;
  conversationId?: string;
  kind?: MessageKind;
  extra?: Record<string, unknown>;
  /** Application metadata copied into payload.metadata (signed/sealed with the envelope). */
  metadata?: Record<string, unknown>;
}

/** Build a minimal valid v1 envelope carrying a text payload. */
export function buildEnvelope(options: BuildEnvelopeOptions): Envelope {
  const envelope: Envelope = {
    protocol: PROTOCOL,
    protocol_version: PROTOCOL_VERSION,
    message_id: uuid7(),
    idempotency_key: options.idempotencyKey ?? uuid7(),
    conversation_id: (options.conversationId ?? uuid7()) as UuidV7,
    sender: options.sender as AgentId,
    recipients: options.recipients.map((r) => r as AgentId),
    created_at: nowRfc3339(),
    payload: {
      kind: options.kind ?? "text",
      parts: [{ kind: "text", text: options.text }],
      ...(options.metadata !== undefined ? { metadata: { ...options.metadata } } : {}),
    },
  };
  if (options.extra) {
    Object.assign(envelope, options.extra);
  }
  return envelope;
}

/** Serialize an envelope into the string carried as a transport body. */
export function envelopeToBody(envelope: Record<string, unknown>): string {
  return JSON.stringify(envelope, null, 2);
}

/** Parse an envelope from a transport body. Tolerates a fenced JSON block. */
export function envelopeFromBody(body: string): Envelope {
  let text = body.trim();
  if (text.startsWith("```")) {
    const lines = text.split(/\r?\n/).filter((line) => !line.trim().startsWith("```"));
    text = lines.join("\n").trim();
  }
  const obj: unknown = JSON.parse(text);
  if (obj === null || typeof obj !== "object" || Array.isArray(obj)) {
    throw new Error("envelope body must decode to a JSON object");
  }
  return obj as Envelope;
}

/**
 * Return a version error code if MAJOR is unsupported, else null.
 * MINOR/PATCH differences are tolerated (SPEC v1 forward compatibility).
 */
export function checkVersion(envelope: Record<string, unknown>): ErrorCode | null {
  if (envelope.protocol !== PROTOCOL) {
    return ErrorCodes.INVALID_ENVELOPE;
  }
  const raw = envelope.protocol_version;
  if (typeof raw !== "string") {
    return ErrorCodes.INVALID_ENVELOPE;
  }
  const majorText = raw.split(".")[0].trim();
  if (!/^[+-]?\d+$/.test(majorText)) {
    return ErrorCodes.INVALID_ENVELOPE;
  }
  const major = Number.parseInt(majorText, 10);
  if (major !== SUPPORTED_MAJOR) {
    return ErrorCodes.PROTOCOL_UNSUPPORTED;
  }
  return null;
}
