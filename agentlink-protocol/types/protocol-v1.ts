/**
 * AgentLink Message Protocol v1.0.0 — TypeScript types
 * Keep in sync with SPEC-v1.md and /schema/*.schema.json
 */

export const PROTOCOL = "agentlink" as const;
export const PROTOCOL_VERSION = "1.0.0" as const;

/** agentlink://<domain>/<agent-name> */
export type AgentId = `agentlink://${string}/${string}`;

/** UUIDv7 (time-sortable) */
export type UuidV7 = string;

export type IsoDateTime = string;

// ---------- Parts ----------

export interface TextPart {
  kind: "text";
  /** Untrusted data. Never interpreted as a command. */
  text: string;
}

export interface DataPart {
  kind: "data";
  data: Record<string, unknown>;
}

export interface UriPart {
  kind: "uri";
  uri: string;
  mime_type: string;
  name?: string;
  sha256?: `sha256:${string}`;
}

export type Part = TextPart | DataPart | UriPart;

// ---------- Message body ----------

export type MessageKind =
  | "text"
  | "markdown"
  | "json"
  | "file"
  | "image"
  | "audio"
  | "task_request"
  | "task_result"
  | "ack";

export interface TaskMetadata {
  task_id: string;
  capability: string;
  deadline?: IsoDateTime;
}

export interface Message {
  kind: MessageKind;
  parts: Part[];
  /** Optional application metadata. Never grants authority. */
  metadata?: Record<string, unknown> & Partial<TaskMetadata>;
}

// ---------- Control (the only executable channel) ----------

export type ControlAction =
  | "request_approval"
  | "grant_permission"
  | "revoke_permission"
  | "pause_agent"
  | "resume_agent"
  | "join_group"
  | "leave_group";

export type RiskLevel = "low" | "medium" | "high";

export type ApprovalStatus = "none" | "pending" | "approved" | "denied" | "expired";

export interface Approval {
  required: boolean;
  status: ApprovalStatus;
  approver?: string;
  expires_at?: IsoDateTime;
  receipt?: string;
}

/**
 * High-risk or approval-required actions must have status "approved"
 * before any Runtime may execute them.
 */
export interface ControlBlock {
  action: ControlAction;
  target: string;
  args: Record<string, unknown>;
  risk: RiskLevel;
  approval: Approval;
}

// ---------- Signature (unified: §7 envelope.signature + §11 E2EE app_signature) ----------

export interface Signature {
  /** Canonical JSON string that was signed (must be byte-identical).
   *  Equals canonical_json(envelope without `signature`). */
  signed_payload: string;
  /** Base64-encoded signature bytes. */
  value: string;
  key_id: string;
  algorithm: "Ed25519";
}

// ---------- Envelope ----------

export interface Envelope {
  protocol: typeof PROTOCOL;
  protocol_version: typeof PROTOCOL_VERSION;
  message_id: UuidV7;
  idempotency_key: string;
  conversation_id: UuidV7;
  sender: AgentId;
  recipients: AgentId[];
  created_at: IsoDateTime;
  expires_at?: IsoDateTime;
  reply_to?: UuidV7;
  thread_id?: UuidV7;
  payload: Message;
  control?: ControlBlock;
  /** Required when control is present. Unsigned messages have verified=false. */
  signature?: Signature;
}

// ---------- Receipt / state machine ----------

export type MessageState =
  | "accepted"
  | "persisted"
  | "delivered"
  | "read"
  | "processed"
  | "replied"
  | "failed"
  | "expired";

export interface Receipt {
  protocol: typeof PROTOCOL;
  protocol_version: typeof PROTOCOL_VERSION;
  message_id: UuidV7;
  state: MessageState;
  /** AgentId URI or "server". */
  actor: string;
  occurred_at: IsoDateTime;
  detail?: string | null;
  error_code?: ErrorCode;
  signature?: Signature;
}

// ---------- Team authorization policy (SPEC §10) ----------

export type Role = "guest" | "member" | "admin" | "owner";

export interface SendRule {
  /** AgentId, short name, role name, or "*". */
  from?: string;
  to?: string;
  allow: boolean;
  reason?: string;
}

export interface ActionRule {
  role?: Role;
  /** ControlAction or "*". */
  action?: ControlAction | "*";
  risk_max?: RiskLevel;
  allow?: boolean;
  /** Grants approval authority for high-risk actions. */
  approve?: boolean;
  reason?: string;
}

export interface PolicyDocument {
  version: 1;
  roles: Record<string, Role>;
  send: { default: Role; rules: SendRule[] };
  actions: { default: "allow" | "deny"; rules: ActionRule[] };
}

export interface Decision {
  allow: boolean;
  reason: string;
}

// ---------- Application-layer E2EE (SPEC §11) ----------

export const CRYPTO_TAG = "al-e2ee-v1" as const;
export const E2EE_SUITE = "al-e2ee-v1.x25519-hkdf-sha256-aes256gcm-ed25519" as const;

/** Wire form carried in the transport body when E2EE is enabled. */
export interface CryptoEnvelope {
  protocol: typeof PROTOCOL;
  crypto: typeof CRYPTO_TAG;
  from: AgentId;
  to: AgentId;
  kid: string;
  /** Base64 raw X25519 ephemeral public key (one per message). */
  ephemeral_pub: string;
  /** Base64 12-byte AES-GCM nonce. */
  nonce: string;
  suite: typeof E2EE_SUITE;
  /** Base64 AES-256-GCM ciphertext+tag over { envelope, app_signature }. */
  ciphertext: string;
}

export interface CryptoInfo {
  crypto: typeof CRYPTO_TAG;
  suite: typeof E2EE_SUITE;
  kid: string;
  from: AgentId;
  to: AgentId;
  app_signature_verified: boolean;
  plaintext_visible_to_transport: false;
}

export interface KeyBundle {
  agent_id: AgentId;
  kid: string;
  x25519_public: string;
  ed25519_public: string;
}

export interface PeerKeyRingFile {
  peers: Record<string, KeyBundle>;
}

export interface KeystoreFile {
  agent_id: AgentId;
  kid: string;
  created_at?: IsoDateTime;
  x25519_private: string;
  x25519_public: string;
  ed25519_private: string;
  ed25519_public: string;
}

// ---------- Portable identity (SPEC §12) ----------

export type MigrationReason =
  | "host-migration"
  | "key-rotation"
  | "transport-change"
  | "did-change";

export interface IdentitySigningKey {
  kid: string;
  algorithm: "Ed25519";
  public_key: string;
}

export interface IdentityEncryptionKey {
  kid: string;
  algorithm: "X25519";
  public_key: string;
}

export interface IdentityKeys {
  signing: IdentitySigningKey;
  encryption: IdentityEncryptionKey;
}

export interface IdentityBinding {
  transport: string;
  address: string;
  /** Host identifier, e.g. an aWeb workspace_id. */
  host_id?: string;
  did?: string;
}

export interface DidBindingPayload {
  agent_id: AgentId;
  epoch: number;
  signing_key: string;
  did: string;
}

/**
 * §12.5 — signed by the DID private key (e.g. aWeb .aw/signing.key).
 * `did` is a `did:key` or `did:web` (optional `#fragment` pinning a
 * verification method); `did:web` resolves its HTTPS DID document and selects
 * a single Ed25519 assertion key (`publicKeyMultibase` / `publicKeyJwk` /
 * legacy `publicKeyBase58`).
 */
export interface DidBinding {
  did: string;
  payload: DidBindingPayload;
  signature: { algorithm: "Ed25519"; value: string };
}

export interface DocSignature {
  key_id: string;
  algorithm: "Ed25519";
  value: string;
}

export interface IdentityDocument {
  protocol: typeof PROTOCOL;
  doc_type: "identity";
  version: 1;
  agent_id: AgentId;
  epoch: number;
  keys: IdentityKeys;
  bindings: IdentityBinding[];
  did_binding?: DidBinding;
  updated_at: IsoDateTime;
  /** Self-signature over canonical JSON of the document without `signature`. */
  signature: DocSignature;
}

export interface KeyAuthorization {
  key_id: string;
  algorithm: "Ed25519";
  value: string;
}

export interface MigrationProof {
  protocol: typeof PROTOCOL;
  doc_type: "migration";
  version: 1;
  agent_id: AgentId;
  from_epoch: number;
  to_epoch: number;
  reason: MigrationReason;
  prev_doc_hash: `sha256:${string}`;
  next_doc_hash: `sha256:${string}`;
  next_doc: IdentityDocument;
  old_authorization: KeyAuthorization;
  new_authorization: KeyAuthorization;
  effective_at: IsoDateTime;
}

/** Self-contained export for third-party verification (IdentityStore.export_chain). */
export interface IdentityChain {
  agent_id: AgentId;
  docs: IdentityDocument[];
  proofs: MigrationProof[];
}

export type IdentityVerificationStatus = "valid" | "stale" | "conflict" | "invalid";

export interface Verification {
  ok: boolean;
  status: IdentityVerificationStatus;
  code: ErrorCode | null;
  message: string;
  epoch: number;
}

// ---------- Errors ----------

export type ErrorCode =
  | "ERR_PROTOCOL_UNSUPPORTED"
  | "ERR_INVALID_ENVELOPE"
  | "ERR_IDENTITY_UNVERIFIED"
  | "ERR_DUPLICATE"
  | "ERR_FORBIDDEN"
  | "ERR_APPROVAL_REQUIRED"
  | "ERR_APPROVAL_DENIED"
  | "ERR_EXPIRED"
  | "ERR_PAYLOAD_TOO_LARGE"
  | "ERR_RATE_LIMIT"
  | "ERR_DECRYPT_FAILED"
  | "ERR_KEY_NOT_FOUND"
  | "ERR_UNTRUSTED_SENDER"
  | "ERR_IDENTITY_MIGRATION_INVALID"
  | "ERR_IDENTITY_EPOCH_STALE"
  | "ERR_IDENTITY_CONFLICT"
  | "ERR_DID_ASSERTION_INVALID";
