/**
 * Structural envelope validation (hand-rolled subset mirroring
 * agentlink-protocol/schema/{common,envelope,message,control}.schema.json).
 *
 * Structure only: enforcement of approval/high-risk is the Gateway's job.
 * Returns null when valid, otherwise a `path: message` error string.
 */
const AGENT_ID_RE = /^agentlink:\/\/[a-z0-9][a-z0-9.-]{1,253}\/[a-z0-9][a-z0-9._-]{0,63}$/;
const UUID7_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SHA256_RE = /^sha256:[0-9a-f]{64}$/;

const MESSAGE_KINDS = new Set([
  "text", "markdown", "json", "file", "image", "audio",
  "task_request", "task_result", "ack",
]);
const CONTROL_ACTIONS = new Set([
  "request_approval", "grant_permission", "revoke_permission",
  "pause_agent", "resume_agent", "join_group", "leave_group",
]);
const RISK_LEVELS = new Set(["low", "medium", "high"]);
const APPROVAL_STATUSES = new Set(["none", "pending", "approved", "denied", "expired"]);

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length >= 1;
}

/**
 * JSON Schema `format: date-time` is an annotation unless a format checker is
 * enabled; the Python gateway validates structure only, so non-expiry
 * timestamps are checked as strings here and parsed lazily where enforced
 * (gateway expiry/approval checks).
 */
function isDateTime(value: unknown): value is string {
  return typeof value === "string";
}

function checkAgentId(value: unknown): boolean {
  return typeof value === "string" && AGENT_ID_RE.test(value);
}

function validateSignature(value: unknown): string | null {
  if (!isObject(value)) {
    return "signature: must be an object";
  }
  const allowed = new Set(["signed_payload", "value", "key_id", "algorithm"]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      return `signature: additional property ${key} is not allowed`;
    }
  }
  if (typeof value.signed_payload !== "string") {
    return "signature.signed_payload: must be string";
  }
  if (typeof value.value !== "string") {
    return "signature.value: must be string";
  }
  if (!isNonEmptyString(value.key_id)) {
    return "signature.key_id: must be non-empty string";
  }
  if (value.algorithm !== "Ed25519") {
    return "signature.algorithm: must be 'Ed25519'";
  }
  return null;
}

function validatePart(part: unknown, path: string): string | null {
  if (!isObject(part)) {
    return `${path}: must be an object`;
  }
  if (part.kind === "text") {
    for (const key of Object.keys(part)) {
      if (key !== "kind" && key !== "text") {
        return `${path}: additional property ${key} is not allowed`;
      }
    }
    if (!isNonEmptyString(part.text)) {
      return `${path}.text: must be non-empty string`;
    }
    return null;
  }
  if (part.kind === "data") {
    for (const key of Object.keys(part)) {
      if (key !== "kind" && key !== "data") {
        return `${path}: additional property ${key} is not allowed`;
      }
    }
    if (!isObject(part.data)) {
      return `${path}.data: must be an object`;
    }
    return null;
  }
  if (part.kind === "uri") {
    const allowed = new Set(["kind", "uri", "mime_type", "name", "sha256"]);
    for (const key of Object.keys(part)) {
      if (!allowed.has(key)) {
        return `${path}: additional property ${key} is not allowed`;
      }
    }
    if (!isNonEmptyString(part.uri)) {
      return `${path}.uri: must be non-empty string`;
    }
    if (!isNonEmptyString(part.mime_type)) {
      return `${path}.mime_type: must be non-empty string`;
    }
    if (part.name !== undefined && typeof part.name !== "string") {
      return `${path}.name: must be string`;
    }
    if (part.sha256 !== undefined &&
        (typeof part.sha256 !== "string" || !SHA256_RE.test(part.sha256))) {
      return `${path}.sha256: must match ^sha256:[0-9a-f]{64}$`;
    }
    return null;
  }
  return `${path}: invalid part kind`;
}

function validatePayload(payload: unknown): string | null {
  if (!isObject(payload)) {
    return "payload: must be an object";
  }
  if (typeof payload.kind !== "string" || !MESSAGE_KINDS.has(payload.kind)) {
    return "payload.kind: invalid message kind";
  }
  if (!Array.isArray(payload.parts) || payload.parts.length < 1 || payload.parts.length > 100) {
    return "payload.parts: must be an array of 1..100 items";
  }
  for (let i = 0; i < payload.parts.length; i += 1) {
    const err = validatePart(payload.parts[i], `payload.parts[${i}]`);
    if (err) {
      return err;
    }
  }
  if (payload.metadata !== undefined && !isObject(payload.metadata)) {
    return "payload.metadata: must be an object";
  }
  if (payload.kind === "task_request") {
    const metadata = payload.metadata;
    if (!isObject(metadata)) {
      return "payload.metadata: required for task_request";
    }
    if (!isNonEmptyString(metadata.task_id)) {
      return "payload.metadata.task_id: must be non-empty string";
    }
    if (!isNonEmptyString(metadata.capability)) {
      return "payload.metadata.capability: must be non-empty string";
    }
    if (metadata.deadline !== undefined && !isDateTime(metadata.deadline)) {
      return "payload.metadata.deadline: must be date-time";
    }
  }
  return null;
}

function validateApproval(approval: unknown): string | null {
  if (!isObject(approval)) {
    return "control.approval: must be an object";
  }
  const allowed = new Set(["required", "status", "approver", "expires_at", "receipt"]);
  for (const key of Object.keys(approval)) {
    if (!allowed.has(key)) {
      return `control.approval: additional property ${key} is not allowed`;
    }
  }
  if (typeof approval.required !== "boolean") {
    return "control.approval.required: must be boolean";
  }
  if (typeof approval.status !== "string" || !APPROVAL_STATUSES.has(approval.status)) {
    return "control.approval.status: invalid approval status";
  }
  if (approval.approver !== undefined && typeof approval.approver !== "string") {
    return "control.approval.approver: must be string";
  }
  if (approval.expires_at !== undefined && !isDateTime(approval.expires_at)) {
    return "control.approval.expires_at: must be date-time";
  }
  if (approval.receipt !== undefined && typeof approval.receipt !== "string") {
    return "control.approval.receipt: must be string";
  }
  return null;
}

export function validateControl(control: unknown): string | null {
  if (!isObject(control)) {
    return "control: must be an object";
  }
  const allowed = new Set(["action", "target", "args", "risk", "approval"]);
  for (const key of Object.keys(control)) {
    if (!allowed.has(key)) {
      return `control: additional property ${key} is not allowed`;
    }
  }
  if (typeof control.action !== "string" || !CONTROL_ACTIONS.has(control.action)) {
    return "control.action: invalid control action";
  }
  if (!isNonEmptyString(control.target)) {
    return "control.target: must be non-empty string";
  }
  if (!isObject(control.args)) {
    return "control.args: must be an object";
  }
  if (typeof control.risk !== "string" || !RISK_LEVELS.has(control.risk)) {
    return "control.risk: invalid risk level";
  }
  const approvalErr = validateApproval(control.approval);
  if (approvalErr) {
    return approvalErr;
  }
  return null;
}

/** Validate an envelope against the v1 structural schema. */
export function validateEnvelopeStructure(envelope: unknown): string | null {
  if (!isObject(envelope)) {
    return "envelope: must be an object";
  }
  const required = [
    "protocol", "protocol_version", "message_id", "idempotency_key",
    "conversation_id", "sender", "recipients", "created_at", "payload",
  ];
  for (const key of required) {
    if (!(key in envelope)) {
      return `envelope: missing required property '${key}'`;
    }
  }
  if (envelope.protocol !== "agentlink") {
    return "protocol: must be 'agentlink'";
  }
  if (envelope.protocol_version !== "1.0.0") {
    return "protocol_version: must be '1.0.0'";
  }
  if (typeof envelope.message_id !== "string" || !UUID7_RE.test(envelope.message_id)) {
    return "message_id: must be UUIDv7";
  }
  if (!isNonEmptyString(envelope.idempotency_key) || envelope.idempotency_key.length > 128) {
    return "idempotency_key: must be 1..128 characters";
  }
  if (typeof envelope.conversation_id !== "string" || !UUID7_RE.test(envelope.conversation_id)) {
    return "conversation_id: must be UUIDv7";
  }
  if (!checkAgentId(envelope.sender)) {
    return "sender: must be a valid AgentId";
  }
  if (!Array.isArray(envelope.recipients) || envelope.recipients.length < 1 ||
      envelope.recipients.length > 100) {
    return "recipients: must be an array of 1..100 AgentIds";
  }
  for (let i = 0; i < envelope.recipients.length; i += 1) {
    if (!checkAgentId(envelope.recipients[i])) {
      return `recipients[${i}]: must be a valid AgentId`;
    }
  }
  if (!isDateTime(envelope.created_at)) {
    return "created_at: must be date-time";
  }
  for (const field of ["expires_at"] as const) {
    if (envelope[field] !== undefined && !isDateTime(envelope[field])) {
      return `${field}: must be date-time`;
    }
  }
  for (const field of ["reply_to", "thread_id"] as const) {
    if (envelope[field] !== undefined &&
        (typeof envelope[field] !== "string" || !UUID7_RE.test(envelope[field] as string))) {
      return `${field}: must be UUIDv7`;
    }
  }
  const payloadErr = validatePayload(envelope.payload);
  if (payloadErr) {
    return payloadErr;
  }
  if (envelope.signature !== undefined) {
    const sigErr = validateSignature(envelope.signature);
    if (sigErr) {
      return sigErr;
    }
  }
  if (envelope.control !== undefined) {
    const controlErr = validateControl(envelope.control);
    if (controlErr) {
      return controlErr;
    }
    if (envelope.signature === undefined) {
      return "envelope: signature is required when control is present";
    }
  }
  return null;
}


const RECEIPT_STATES = new Set([
  "accepted", "persisted", "delivered", "read", "processed", "replied", "failed", "expired",
]);

/** Validate a delivery/state receipt against receipt.schema.json. */
export function validateReceiptStructure(receipt: unknown): string | null {
  if (!isObject(receipt)) {
    return "receipt: must be an object";
  }
  const allowed = new Set([
    "protocol", "protocol_version", "message_id", "state", "actor",
    "occurred_at", "detail", "error_code", "signature",
  ]);
  for (const key of Object.keys(receipt)) {
    if (!allowed.has(key)) {
      return `receipt: additional property ${key} is not allowed`;
    }
  }
  const required = [
    "protocol", "protocol_version", "message_id", "state", "actor", "occurred_at",
  ];
  for (const key of required) {
    if (!(key in receipt)) {
      return `receipt: missing required property '${key}'`;
    }
  }
  if (receipt.protocol !== "agentlink") {
    return "protocol: must be 'agentlink'";
  }
  if (receipt.protocol_version !== "1.0.0") {
    return "protocol_version: must be '1.0.0'";
  }
  if (typeof receipt.message_id !== "string" || !UUID7_RE.test(receipt.message_id)) {
    return "message_id: must be UUIDv7";
  }
  if (typeof receipt.state !== "string" || !RECEIPT_STATES.has(receipt.state)) {
    return "state: invalid receipt state";
  }
  if (typeof receipt.actor !== "string") {
    return "actor: must be string";
  }
  if (typeof receipt.occurred_at !== "string") {
    return "occurred_at: must be string";
  }
  if (receipt.detail !== undefined && receipt.detail !== null &&
      typeof receipt.detail !== "string") {
    return "detail: must be string or null";
  }
  if (receipt.error_code !== undefined && typeof receipt.error_code !== "string") {
    return "error_code: must be string";
  }
  if (receipt.signature !== undefined) {
    const sigErr = validateSignature(receipt.signature);
    if (sigErr) {
      return sigErr.replace(/^signature/, "receipt.signature");
    }
  }
  return null;
}
