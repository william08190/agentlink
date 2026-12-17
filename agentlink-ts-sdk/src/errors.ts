/** Structured protocol error codes (SPEC v1 §9) and error class. */
import type { ErrorCode } from "./protocol.js";

export const ErrorCodes = {
  PROTOCOL_UNSUPPORTED: "ERR_PROTOCOL_UNSUPPORTED",
  INVALID_ENVELOPE: "ERR_INVALID_ENVELOPE",
  IDENTITY_UNVERIFIED: "ERR_IDENTITY_UNVERIFIED",
  DUPLICATE: "ERR_DUPLICATE",
  FORBIDDEN: "ERR_FORBIDDEN",
  APPROVAL_REQUIRED: "ERR_APPROVAL_REQUIRED",
  APPROVAL_DENIED: "ERR_APPROVAL_DENIED",
  EXPIRED: "ERR_EXPIRED",
  PAYLOAD_TOO_LARGE: "ERR_PAYLOAD_TOO_LARGE",
  RATE_LIMIT: "ERR_RATE_LIMIT",
  DECRYPT_FAILED: "ERR_DECRYPT_FAILED",
  KEY_NOT_FOUND: "ERR_KEY_NOT_FOUND",
  UNTRUSTED_SENDER: "ERR_UNTRUSTED_SENDER",
  IDENTITY_MIGRATION_INVALID: "ERR_IDENTITY_MIGRATION_INVALID",
  IDENTITY_EPOCH_STALE: "ERR_IDENTITY_EPOCH_STALE",
  IDENTITY_CONFLICT: "ERR_IDENTITY_CONFLICT",
  DID_ASSERTION_INVALID: "ERR_DID_ASSERTION_INVALID",
} as const satisfies Record<string, ErrorCode>;

export type ErrorCodeValue = (typeof ErrorCodes)[keyof typeof ErrorCodes];

export class AgentLinkError extends Error {
  readonly code: ErrorCode;

  constructor(code: ErrorCode, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.name = "AgentLinkError";
    this.code = code;
  }
}
