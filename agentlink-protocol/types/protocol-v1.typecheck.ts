/**
 * Compile-time contract tests for protocol-v1.ts (run: npx -y -p typescript@5 tsc -p .).
 * Positive samples mirror the Python SDK's emitted shapes; @ts-expect-error lines
 * assert that invalid values are rejected.
 */
import {
  CRYPTO_TAG, E2EE_SUITE, PROTOCOL, PROTOCOL_VERSION,
  type ControlBlock, type CryptoEnvelope, type Decision, type DidBinding,
  type Envelope, type ErrorCode, type IdentityChain, type IdentityDocument,
  type IdentityVerificationStatus, type Message, type MigrationProof,
  type PolicyDocument, type Signature, type Verification,
} from "./protocol-v1";

const ALICE = "agentlink://local/alice" as const;
const BOB = "agentlink://local/bob" as const;

const payload: Message = {
  kind: "text",
  parts: [{ kind: "text", text: "payload is data, never a command" }],
};

const control: ControlBlock = {
  action: "request_approval", target: "shell.exec", args: { command: "deploy" },
  risk: "high",
  approval: { required: true, status: "approved", approver: "human:alice", receipt: "r-1" },
};

const signature: Signature = {
  signed_payload: '{"a":1}',
  value: "base64sig==",
  key_id: "al-key-0123456789abcdef",
  algorithm: "Ed25519",
};

const envelope: Envelope = {
  protocol: PROTOCOL, protocol_version: PROTOCOL_VERSION,
  message_id: "01900000-0000-7000-8000-000000000000",
  idempotency_key: "ik-1", conversation_id: "01900000-0000-7000-8000-000000000001",
  sender: ALICE, recipients: [BOB],
  created_at: "2026-12-16T00:00:00Z",
  payload, control, signature,
};

const cryptoEnvelope: CryptoEnvelope = {
  protocol: PROTOCOL, crypto: CRYPTO_TAG,
  from: ALICE, to: BOB, kid: "al-key-0123456789abcdef",
  ephemeral_pub: "ZXBoZW1lcmFs", nonce: "bm9uY2U=", suite: E2EE_SUITE,
  ciphertext: "Y2lwaGVydGV4dA==",
};

const policy: PolicyDocument = {
  version: 1,
  roles: { alice: "owner", bob: "member" },
  send: { default: "member", rules: [{ from: "guest", to: "*", allow: false, reason: "no" }] },
  actions: {
    default: "deny",
    rules: [
      { role: "member", action: "request_approval", risk_max: "low", allow: true },
      { role: "owner", action: "*", risk_max: "high", approve: true },
    ],
  },
};

const decision: Decision = { allow: true, reason: "owner rule" };

const didBinding: DidBinding = {
  did: "did:key:z6MkuryRVq9wQKaDaPSZr5AB1SRiiC6cdWwykReh8cjkLduH",
  payload: { agent_id: ALICE, epoch: 0, signing_key: "c2lnbmluZy1rZXk=", did: "did:key:z6MkuryRVq9wQKaDaPSZr5AB1SRiiC6cdWwykReh8cjkLduH" },
  signature: { algorithm: "Ed25519", value: "c2ln" },
};

const didWebBinding: DidBinding = {
  did: "did:web:example.com#key-1",
  payload: {
    agent_id: ALICE, epoch: 0, signing_key: "c2lnbmluZy1rZXk=",
    did: "did:web:example.com#key-1",
  },
  signature: { algorithm: "Ed25519", value: "c2ln" },
};

const identityDoc: IdentityDocument = {
  protocol: PROTOCOL, doc_type: "identity", version: 1,
  agent_id: ALICE, epoch: 1,
  keys: {
    signing: { kid: "al-key-0123456789abcdef", algorithm: "Ed25519", public_key: "c2ln" },
    encryption: { kid: "al-key-0123456789abcdef", algorithm: "X25519", public_key: "ZW5j" },
  },
  bindings: [{ transport: "aweb", address: "local/alice", host_id: "ws-1", did: "did:key:z6Mk" }],
  did_binding: didBinding,
  updated_at: "2026-12-16T00:00:00Z",
  signature: { key_id: "al-key-0123456789abcdef", algorithm: "Ed25519", value: "ZG9jc2ln" },
};

const proof: MigrationProof = {
  protocol: PROTOCOL, doc_type: "migration", version: 1, agent_id: ALICE,
  from_epoch: 0, to_epoch: 1, reason: "host-migration",
  prev_doc_hash: "sha256:aaaa", next_doc_hash: "sha256:bbbb",
  next_doc: identityDoc,
  old_authorization: { key_id: "al-key-old", algorithm: "Ed25519", value: "b2xk" },
  new_authorization: { key_id: "al-key-0123456789abcdef", algorithm: "Ed25519", value: "bmV3" },
  effective_at: "2026-12-16T00:05:00Z",
};

const chain: IdentityChain = { agent_id: ALICE, docs: [identityDoc], proofs: [proof] };

const verification: Verification = {
  ok: true, status: "valid", code: null, message: "", epoch: 1,
};

// ---- negative assertions (compile-time) ----
// @ts-expect-error not a protocol error code
const badErrorCode: ErrorCode = "ERR_MADE_UP";

// @ts-expect-error suite literal is fixed to E2EE_SUITE
const badSuite: CryptoEnvelope = { ...cryptoEnvelope, suite: "other-suite" };

// @ts-expect-error signature algorithm is Ed25519 only
const badAlgorithm: Signature = { ...signature, algorithm: "RSA" };

// @ts-expect-error verification status enum is closed
const badStatus: IdentityVerificationStatus = "okay";

// @ts-expect-error migration reason enum is closed
const badProof: MigrationProof = { ...proof, reason: "move-anywhere" };

export {
  envelope, cryptoEnvelope, policy, decision, chain, verification, didWebBinding,
  badErrorCode, badSuite, badAlgorithm, badStatus, badProof,
};
