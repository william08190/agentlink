/**
 * AgentLinkNode / AsyncAgentLinkNode — high-level API combining protocol core
 * + transport. E2EE (§11) and portable identity (§12) live here, not in
 * ProtocolGateway: receive -> open crypto -> verify sender identity chain ->
 * gateway pipeline.
 *
 * The two node classes share outbound envelope preparation and inbound message
 * processing so sync and async paths cannot drift; only the transport call
 * differs (sync return vs `await`).
 */
import { KeyStore, kidForPublicKey, signEnvelope, verifyEnvelopeSignature } from "./crypto.js";
import { CryptoContext, CryptoError, isCryptoEnvelope } from "./e2ee.js";
import {
  buildEnvelope, envelopeFromBody, envelopeToBody,
} from "./envelope.js";
import { ErrorCodes } from "./errors.js";
import type { ErrorCode, CryptoInfo } from "./protocol.js";
import { ProtocolGateway, Verdict } from "./gateway.js";
import { IdentityRegistry, IdentityStore } from "./identity.js";
import type { AutoReplyDecision, AutoReplyGuard } from "./loopguard.js";
import { PolicyEngine } from "./policy.js";
import {
  type AsyncTransportAdapter, type ReceivedMessage, type SendOptions,
  type SendReceipt, type TransportAdapter,
} from "./transport.js";
import { b64decode } from "./json.js";

export function defaultAddress(agentId: string): string {
  const prefix = "agentlink://";
  return agentId.startsWith(prefix) ? agentId.slice(prefix.length) : agentId;
}

export interface AgentLinkNodeOptions {
  stateDir?: string;
  addressBook?: Record<string, string>;
  resolver?: (agentId: string) => string;
  policyEngine?: PolicyEngine;
  /** When supplied, outgoing plaintext envelopes are signed with §7 Ed25519. */
  keystore?: KeyStore;
  /** Verify incoming plaintext §7 signatures against `peerKeys`. */
  verifySignatures?: boolean;
  /** Map of sender AgentId -> base64 raw Ed25519 public key. */
  peerKeys?: Record<string, string>;
  /** Enables application-layer E2EE (§11); send seals, receive opens. */
  crypto?: CryptoContext;
  /** Reject plaintext envelopes (fail-closed anti-downgrade). */
  requireE2ee?: boolean;
  /** Local identity store (validated to match this node's AgentId). */
  identity?: IdentityStore;
  /** Registry used to verify incoming senders' identity chains. */
  identityRegistry?: IdentityRegistry;
  /** Require a verifiable identity chain for incoming senders. */
  requireIdentity?: boolean;
  /**
   * Optional auto-reply loop guard. When set, sendText({autoReply:true}) is
   * gated/stamped and each accepted inbound message exposes autoReply.
   */
  autoReplyGuard?: AutoReplyGuard;
}

export type AsyncAgentLinkNodeOptions = AgentLinkNodeOptions;

export interface SendTextOptions {
  idempotencyKey?: string;
  conversationId?: string;
  extra?: Record<string, unknown>;
  sign?: boolean;
  /** Mark this send as an automated reply (requires autoReplyGuard + conversationId). */
  autoReply?: boolean;
  /** Application metadata copied into payload.metadata (signed/sealed with envelope). */
  metadata?: Record<string, unknown>;
}

export interface ProcessedMessage {
  message: ReceivedMessage;
  verdict: Verdict;
  /** Auto-reply guard decision; present when the node has autoReplyGuard and verdict.ok. */
  autoReply?: AutoReplyDecision;
}

/** Shared state used by the sync and async inbound pipelines. */
interface NodeShared {
  gateway: ProtocolGateway;
  crypto: CryptoContext | null;
  requireE2ee: boolean;
  identityRegistry: IdentityRegistry | null;
  requireIdentity: boolean;
  verifySignatures: boolean;
  peerKeys: Record<string, string>;
  autoReplyGuard: AutoReplyGuard | null;
}

interface OutboundCore {
  agentId: string;
  keystore: KeyStore | null;
  crypto: CryptoContext | null;
  autoReplyGuard: AutoReplyGuard | null;
}

type PreparedOutbound =
  | { ok: true; body: string; sendOptions: SendOptions }
  | { ok: false; receipt: SendReceipt };

function validateNodeOptions(agentId: string, options: AgentLinkNodeOptions): void {
  if (options.keystore && options.keystore.agentId !== agentId) {
    throw new Error(`keystore is for ${options.keystore.agentId}, node is ${agentId}`);
  }
  if (options.crypto && options.crypto.agentId !== agentId) {
    throw new Error(`crypto keystore is for ${options.crypto.agentId}, node is ${agentId}`);
  }
  if (options.identity && options.identity.agentId !== agentId) {
    throw new Error(`identity store is for ${options.identity.agentId}, node is ${agentId}`);
  }
  const guard = options.autoReplyGuard;
  if (guard !== undefined && guard !== null &&
      (typeof guard !== "object" || typeof guard.observeInbound !== "function" ||
       typeof guard.reserveReply !== "function")) {
    throw new Error("autoReplyGuard must be an AutoReplyGuard");
  }
}

function failedReceipt(error: ErrorCode, detail: string,
                       transportMeta: Record<string, unknown> = {}): PreparedOutbound {
  return {
    ok: false,
    receipt: {
      ok: false, transportMessageId: null, status: null, error,
      transportMeta: { detail, ...transportMeta },
    },
  };
}

/** Build the transport body + send options (signed/sealed) for sendText. */
function prepareOutbound(core: OutboundCore, toAgent: string, text: string,
                         options: SendTextOptions): PreparedOutbound {
  let metadata: Record<string, unknown> | undefined;
  if (options.metadata !== undefined) {
    if (options.metadata === null || typeof options.metadata !== "object" ||
        Array.isArray(options.metadata)) {
      return failedReceipt(ErrorCodes.INVALID_ENVELOPE, "metadata must be an object");
    }
    metadata = { ...options.metadata };
  }
  if (options.autoReply === true) {
    const guard = core.autoReplyGuard;
    if (!guard) {
      return failedReceipt(ErrorCodes.FORBIDDEN,
        "autoReply requires autoReplyGuard on the node");
    }
    const conversationId = options.conversationId;
    if (typeof conversationId !== "string" || conversationId.trim() === "") {
      return failedReceipt(ErrorCodes.INVALID_ENVELOPE,
        "autoReply requires conversationId");
    }
    const decision = guard.reserveReply(conversationId);
    if (!decision.allow) {
      return failedReceipt(ErrorCodes.RATE_LIMIT, decision.reason,
        { loop_guard: decision });
    }
    metadata = { ...(metadata ?? {}), auto_reply: true, hop: decision.nextHop };
  }
  const envelope = buildEnvelope({
    sender: core.agentId,
    recipients: [toAgent],
    text,
    idempotencyKey: options.idempotencyKey,
    conversationId: options.conversationId,
    extra: options.extra,
    metadata,
  });
  const subject = `AgentLink ${envelope.message_id.slice(0, 8)}`;
  const sendOptions: SendOptions = {
    subject,
    agentlinkMessageId: envelope.message_id,
  };
  if (core.crypto) {
    const inner = core.keystore && options.sign !== false
      ? signEnvelope(envelope as unknown as Record<string, unknown>, core.keystore)
      : envelope;
    let body: string;
    try {
      body = core.crypto.sealEnvelope(inner as unknown as Record<string, unknown>, toAgent);
    } catch (ex) {
      if (ex instanceof CryptoError) {
        // Fail closed: never silently downgrade an E2EE intent to plaintext.
        return {
          ok: false,
          receipt: {
            ok: false, transportMessageId: null, status: null,
            error: ex.code, transportMeta: { detail: ex.detail },
          },
        };
      }
      throw ex;
    }
    return { ok: true, body, sendOptions };
  }
  const outbound = core.keystore && options.sign !== false
    ? signEnvelope(envelope as unknown as Record<string, unknown>, core.keystore)
    : envelope;
  return {
    ok: true,
    body: envelopeToBody(outbound as unknown as Record<string, unknown>),
    sendOptions,
  };
}

function verifyPlaintextSignature(core: NodeShared, envelope: Record<string, unknown>,
                                  message: ReceivedMessage): ProcessedMessage | null {
  const sender = typeof envelope.sender === "string" ? envelope.sender : "";
  const publicKey = core.peerKeys[sender];
  if (!publicKey) {
    return {
      message,
      verdict: new Verdict({
        error: ErrorCodes.IDENTITY_UNVERIFIED,
        notes: [`no peer public key configured for ${sender}`],
      }),
    };
  }
  const sig = envelope.signature as Record<string, unknown> | undefined;
  if (!sig || typeof sig !== "object") {
    return {
      message,
      verdict: new Verdict({
        error: ErrorCodes.IDENTITY_UNVERIFIED,
        notes: ["incoming envelope has no signature"],
      }),
    };
  }
  let expectedKid: string;
  try {
    expectedKid = kidForPublicKey(b64decode(publicKey));
  } catch {
    return {
      message,
      verdict: new Verdict({
        error: ErrorCodes.IDENTITY_UNVERIFIED,
        notes: [`invalid peer public key for ${sender}`],
      }),
    };
  }
  const check = verifyEnvelopeSignature(envelope, publicKey, { keyId: expectedKid });
  if (!check.ok) {
    return {
      message,
      verdict: new Verdict({
        error: ErrorCodes.IDENTITY_UNVERIFIED,
        notes: [`envelope signature invalid: ${check.reason}`],
      }),
    };
  }
  return null;
}

/** Validate/decrypt one incoming transport message and run the gateway. */
function processIncomingMessage(core: NodeShared,
                                message: ReceivedMessage): ProcessedMessage {
  let envelope: Record<string, unknown>;
  let cryptoInfo: CryptoInfo | null = null;

  if (isCryptoEnvelope(message.body)) {
    if (!core.crypto) {
      return {
        message,
        verdict: new Verdict({
          error: ErrorCodes.KEY_NOT_FOUND,
          notes: ["encrypted message but node has no crypto context; "
            + "no plaintext downgrade performed"],
        }),
      };
    }
    try {
      const opened = core.crypto.openEnvelope(message.body);
      envelope = opened.envelope;
      cryptoInfo = opened.info;
    } catch (ex) {
      if (ex instanceof CryptoError) {
        return {
          message,
          verdict: new Verdict({
            error: ex.code as ErrorCode,
            notes: [ex.detail],
          }),
        };
      }
      return {
        message,
        verdict: new Verdict({
          error: ErrorCodes.INVALID_ENVELOPE,
          notes: [String(ex)],
        }),
      };
    }
  } else {
    if (core.requireE2ee) {
      return {
        message,
        verdict: new Verdict({
          error: ErrorCodes.INVALID_ENVELOPE,
          notes: ["plaintext downgrade rejected: E2EE required by policy"],
        }),
      };
    }
    try {
      envelope = envelopeFromBody(message.body) as unknown as Record<string, unknown>;
    } catch (ex) {
      return {
        message,
        verdict: new Verdict({
          error: ErrorCodes.INVALID_ENVELOPE,
          notes: [`body is not a valid envelope JSON: ${String(ex)}`],
        }),
      };
    }
    if (core.verifySignatures) {
      const failure = verifyPlaintextSignature(core, envelope, message);
      if (failure) {
        return failure;
      }
    }
  }

  let identityNote: string | null = null;
  if (core.identityRegistry) {
    const sender = typeof envelope.sender === "string" ? envelope.sender : "";
    const ver = core.identityRegistry.verify(sender);
    if (ver === null) {
      if (core.requireIdentity) {
        return {
          message,
          verdict: new Verdict({
            error: ErrorCodes.IDENTITY_UNVERIFIED,
            notes: [`no identity document for ${sender} (identity required)`],
          }),
        };
      }
    } else if (!ver.ok) {
      return {
        message,
        verdict: new Verdict({
          error: ver.code ?? ErrorCodes.IDENTITY_MIGRATION_INVALID,
          notes: [`identity chain ${ver.status} for ${sender}: ${ver.message}`],
        }),
      };
    } else {
      identityNote = `identity chain verified: epoch=${ver.epoch}`;
      message.transportMeta.agentlink_identity = { ...ver };
    }
  }

  const verdict = core.gateway.process(envelope, {
    transportVerified: message.transportVerified,
  });
  if (cryptoInfo) {
    message.transportMeta.agentlink_crypto = cryptoInfo;
    verdict.notes.push(`E2EE opened: ${cryptoInfo.suite}; app signature verified`);
  }
  if (identityNote) {
    verdict.notes.push(identityNote);
  }
  if (verdict.ok) {
    ProtocolGateway.markReplied(verdict.statesVisited);
  }
  if (core.autoReplyGuard && verdict.ok) {
    const autoReply = core.autoReplyGuard.observeInbound(envelope);
    return { message, verdict, autoReply };
  }
  return { message, verdict };
}

export class AgentLinkNode {
  readonly agentId: string;
  readonly transport: TransportAdapter;
  readonly gateway: ProtocolGateway;
  readonly keystore: KeyStore | null;
  readonly crypto: CryptoContext | null;
  readonly requireE2ee: boolean;
  readonly identity: IdentityStore | null;
  readonly identityRegistry: IdentityRegistry | null;
  readonly requireIdentity: boolean;
  readonly autoReplyGuard: AutoReplyGuard | null;
  private readonly shared: NodeShared;
  private readonly addressBook: Record<string, string>;
  private readonly resolver: ((agentId: string) => string) | null;

  constructor(agentId: string, transport: TransportAdapter,
              options: AgentLinkNodeOptions = {}) {
    validateNodeOptions(agentId, options);
    this.agentId = agentId;
    this.transport = transport;
    this.keystore = options.keystore ?? null;
    this.crypto = options.crypto ?? null;
    this.requireE2ee = options.requireE2ee ?? false;
    this.identity = options.identity ?? null;
    this.identityRegistry = options.identityRegistry ?? null;
    this.requireIdentity = options.requireIdentity ?? false;
    this.autoReplyGuard = options.autoReplyGuard ?? null;
    this.addressBook = options.addressBook ?? {};
    this.resolver = options.resolver ?? null;
    this.gateway = new ProtocolGateway(agentId, {
      stateDir: options.stateDir,
      policyEngine: options.policyEngine,
    });
    this.shared = {
      gateway: this.gateway,
      crypto: this.crypto,
      requireE2ee: this.requireE2ee,
      identityRegistry: this.identityRegistry,
      requireIdentity: this.requireIdentity,
      verifySignatures: options.verifySignatures ?? false,
      peerKeys: options.peerKeys ?? {},
      autoReplyGuard: this.autoReplyGuard,
    };
  }

  resolve(agentId: string): string {
    if (Object.prototype.hasOwnProperty.call(this.addressBook, agentId)) {
      return this.addressBook[agentId];
    }
    if (this.resolver) {
      return this.resolver(agentId);
    }
    if (this.identityRegistry) {
      const address = this.identityRegistry.resolveAddress(agentId);
      if (address) {
        return address;
      }
    }
    return defaultAddress(agentId);
  }

  sendText(toAgent: string, text: string,
           options: SendTextOptions = {}): SendReceipt {
    const prepared = prepareOutbound({
      agentId: this.agentId, keystore: this.keystore, crypto: this.crypto,
      autoReplyGuard: this.autoReplyGuard,
    }, toAgent, text, options);
    if (!prepared.ok) {
      return prepared.receipt;
    }
    return this.transport.send(
      this.resolve(toAgent), prepared.body, prepared.sendOptions);
  }

  receiveAndProcess(options: { limit?: number } = {}): ProcessedMessage[] {
    return this.transport.receive(options.limit ?? 50, true).map((message) =>
      processIncomingMessage(this.shared, message));
  }
}

/**
 * Promise-based node using an AsyncTransportAdapter (e.g. AsyncAwebAdapter).
 * Same options, crypto/E2EE, identity, policy/gateway behavior and verdicts as
 * AgentLinkNode; only `sendText`/`receiveAndProcess` return Promises.
 */
export class AsyncAgentLinkNode {
  readonly agentId: string;
  readonly transport: AsyncTransportAdapter;
  readonly gateway: ProtocolGateway;
  readonly keystore: KeyStore | null;
  readonly crypto: CryptoContext | null;
  readonly requireE2ee: boolean;
  readonly identity: IdentityStore | null;
  readonly identityRegistry: IdentityRegistry | null;
  readonly requireIdentity: boolean;
  readonly autoReplyGuard: AutoReplyGuard | null;
  private readonly shared: NodeShared;
  private readonly addressBook: Record<string, string>;
  private readonly resolver: ((agentId: string) => string) | null;

  constructor(agentId: string, transport: AsyncTransportAdapter,
              options: AgentLinkNodeOptions = {}) {
    if (!transport || typeof transport.send !== "function" ||
        typeof transport.receive !== "function") {
      throw new Error("transport must implement AsyncTransportAdapter");
    }
    validateNodeOptions(agentId, options);
    this.agentId = agentId;
    this.transport = transport;
    this.keystore = options.keystore ?? null;
    this.crypto = options.crypto ?? null;
    this.requireE2ee = options.requireE2ee ?? false;
    this.identity = options.identity ?? null;
    this.identityRegistry = options.identityRegistry ?? null;
    this.requireIdentity = options.requireIdentity ?? false;
    this.autoReplyGuard = options.autoReplyGuard ?? null;
    this.addressBook = options.addressBook ?? {};
    this.resolver = options.resolver ?? null;
    this.gateway = new ProtocolGateway(agentId, {
      stateDir: options.stateDir,
      policyEngine: options.policyEngine,
    });
    this.shared = {
      gateway: this.gateway,
      crypto: this.crypto,
      requireE2ee: this.requireE2ee,
      identityRegistry: this.identityRegistry,
      requireIdentity: this.requireIdentity,
      verifySignatures: options.verifySignatures ?? false,
      peerKeys: options.peerKeys ?? {},
      autoReplyGuard: this.autoReplyGuard,
    };
  }

  resolve(agentId: string): string {
    if (Object.prototype.hasOwnProperty.call(this.addressBook, agentId)) {
      return this.addressBook[agentId];
    }
    if (this.resolver) {
      return this.resolver(agentId);
    }
    if (this.identityRegistry) {
      const address = this.identityRegistry.resolveAddress(agentId);
      if (address) {
        return address;
      }
    }
    return defaultAddress(agentId);
  }

  async sendText(toAgent: string, text: string,
                 options: SendTextOptions = {}): Promise<SendReceipt> {
    const prepared = prepareOutbound({
      agentId: this.agentId, keystore: this.keystore, crypto: this.crypto,
      autoReplyGuard: this.autoReplyGuard,
    }, toAgent, text, options);
    if (!prepared.ok) {
      return prepared.receipt;
    }
    return await this.transport.send(
      this.resolve(toAgent), prepared.body, prepared.sendOptions);
  }

  async receiveAndProcess(options: { limit?: number } = {}): Promise<ProcessedMessage[]> {
    const messages = await this.transport.receive(options.limit ?? 50, true);
    return messages.map((message) => processIncomingMessage(this.shared, message));
  }
}
