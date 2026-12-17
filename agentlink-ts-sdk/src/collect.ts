/**
 * Evidence auto-collection for verification bundles (SPEC §12.6).
 *
 * Gathers identity chains (identity stores, registries, exported chains),
 * AgentLink messages from a transport inbox (plaintext, or E2EE envelopes
 * decrypted with a CryptoContext), receipts from JSON/JSONL files or
 * directories, and unsigned receipts synthesized from local gateway audit
 * logs — then builds a manifest-signed verification bundle.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join } from "node:path";
import type { IdentityChain } from "./protocol.js";
import type { BundleMessage, DidSnapshotSource, VerificationBundle } from "./bundle.js";
import { buildVerificationBundle } from "./bundle.js";
import type { KeyStore } from "./crypto.js";
import type { CryptoContext } from "./e2ee.js";
import { isCryptoEnvelope } from "./e2ee.js";
import {
  DidWebTrustAnchorError, SnapshotDidResolver, listDidWebAssertions,
  matchDidWebTrustAnchor, normalizeAllowedDomains,
} from "./did.js";
import type {
  DidWebAssertion, DidWebTrustAnchorOptions, DidWebTlsOptions,
} from "./did.js";
export { listDidWebAssertions };
export type { DidWebAssertion };
import { envelopeFromBody } from "./envelope.js";
import { verifyChain } from "./identity.js";
import { canonicalJson } from "./json.js";
import type { TransportAdapter } from "./transport.js";
import { validateReceiptStructure } from "./validate.js";

const RECEIPT_STATES = new Set([
  "accepted", "persisted", "delivered", "read", "processed", "replied",
  "failed", "expired",
]);
const RECEIPT_FILE_EXTS = new Set([".json", ".jsonl", ".ndjson"]);
const MAX_WARNINGS = 100;

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function pushWarning(warnings: string[], message: string): void {
  if (warnings.length < MAX_WARNINGS) {
    warnings.push(message);
  }
}

// --------------------------------------------------------------------------
// Identity chains
// --------------------------------------------------------------------------

export interface CollectChainsOptions {
  /** Pre-loaded chains (exported chain or identity document shape). */
  chains?: Array<Record<string, unknown> | IdentityChain>;
  /** IdentityStore JSON files ({agent_id, docs, proofs}). */
  identityPaths?: string[];
  /** IdentityRegistry JSON files ({chains: {agentId: chain}}). */
  registryPaths?: string[];
  /** Exported chain files (single chain, or an array of chains). */
  chainPaths?: string[];
}

export interface ChainCollectResult {
  chains: Array<Record<string, unknown>>;
  warnings: string[];
}

function normalizeChain(raw: unknown): Record<string, unknown> | null {
  if (!isObject(raw)) {
    return null;
  }
  const agentId = raw.agent_id;
  if (typeof agentId !== "string" || !agentId) {
    return null;
  }
  if (!Array.isArray(raw.docs)) {
    return null;
  }
  const proofs = raw.proofs === undefined ? [] : raw.proofs;
  if (!Array.isArray(proofs)) {
    return null;
  }
  return {
    agent_id: agentId,
    docs: structuredClone(raw.docs),
    proofs: structuredClone(proofs),
  };
}

function latestEpoch(chain: Record<string, unknown>): number {
  const docs = chain.docs;
  if (!Array.isArray(docs) || docs.length === 0) {
    return -1;
  }
  const last = docs[docs.length - 1];
  if (!isObject(last) || typeof last.epoch !== "number") {
    return -1;
  }
  return last.epoch;
}

function readJson(path: string, label: string): unknown {
  try {
    return JSON.parse(readFileSync(path, "utf8")) as unknown;
  } catch (ex) {
    throw new Error(`cannot read ${label} ${path}: ${(ex as Error).message}`);
  }
}

export function collectIdentityChains(
  options: CollectChainsOptions = {},
): ChainCollectResult {
  const warnings: string[] = [];
  const selected = new Map<string, { chain: Record<string, unknown>; source: string }>();

  const addChain = (raw: unknown, source: string): void => {
    const chain = normalizeChain(raw);
    if (!chain) {
      pushWarning(warnings, `${source}: not an identity chain (ignored)`);
      return;
    }
    const agentId = String(chain.agent_id);
    const existing = selected.get(agentId);
    if (!existing) {
      selected.set(agentId, { chain, source });
      return;
    }
    const prevEpoch = latestEpoch(existing.chain);
    const nextEpoch = latestEpoch(chain);
    if (nextEpoch > prevEpoch) {
      selected.set(agentId, { chain, source });
      pushWarning(warnings, `chain for ${agentId}: replaced epoch ${prevEpoch} `
        + `(${existing.source}) with epoch ${nextEpoch} (${source})`);
      return;
    }
    if (canonicalJson(existing.chain) === canonicalJson(chain)) {
      return; // identical duplicate
    }
    if (nextEpoch < prevEpoch) {
      pushWarning(warnings, `chain for ${agentId}: ignored older epoch ${nextEpoch} `
        + `from ${source} (kept epoch ${prevEpoch} from ${existing.source})`);
      return;
    }
    pushWarning(warnings, `chain for ${agentId} at epoch ${nextEpoch} from ${source} `
      + `conflicts with ${existing.source}; kept ${existing.source}`);
  };

  for (const [idx, chain] of (options.chains ?? []).entries()) {
    addChain(chain, `chains[${idx}]`);
  }
  for (const path of options.chainPaths ?? []) {
    const parsed = readJson(path, "chain file");
    if (Array.isArray(parsed)) {
      for (const [idx, item] of parsed.entries()) {
        addChain(item, `${path}[${idx}]`);
      }
    } else {
      addChain(parsed, path);
    }
  }
  for (const path of options.identityPaths ?? []) {
    addChain(readJson(path, "identity file"), path);
  }
  for (const path of options.registryPaths ?? []) {
    const parsed = readJson(path, "registry file");
    if (!isObject(parsed) || !isObject(parsed.chains)) {
      pushWarning(warnings, `${path}: registry has no chains object (ignored)`);
      continue;
    }
    for (const [agentId, rawChain] of Object.entries(parsed.chains)) {
      if (isObject(rawChain) && rawChain.agent_id === undefined) {
        addChain({ ...rawChain, agent_id: agentId }, `${path}:${agentId}`);
      } else {
        addChain(rawChain, `${path}:${agentId}`);
      }
    }
  }
  return { chains: [...selected.values()].map((entry) => entry.chain), warnings };
}

// --------------------------------------------------------------------------
// Messages from a transport inbox
// --------------------------------------------------------------------------

export interface MessageCollectStats {
  seen: number;
  included: number;
  skippedNonAgentLink: number;
  skippedEncrypted: number;
  skippedUndecryptable: number;
  skippedUnsigned: number;
  skippedMalformed: number;
  skippedDuplicate: number;
  skippedNoChain: number;
  warnings: string[];
}

export interface CollectMessagesOptions {
  /** Opens E2EE envelopes; without it encrypted messages are skipped. */
  crypto?: CryptoContext | null;
  /** Max messages pulled from the transport (default 200). */
  limit?: number;
  /** Default false: pass onlyUnread=false so read history is included. */
  onlyUnread?: boolean;
  /** When given, only envelopes from these senders are collected. */
  knownSenders?: Set<string> | string[];
}

export interface MessageCollectResult {
  messages: BundleMessage[];
  stats: MessageCollectStats;
}

function emptyMessageStats(): MessageCollectStats {
  return {
    seen: 0, included: 0, skippedNonAgentLink: 0, skippedEncrypted: 0,
    skippedUndecryptable: 0, skippedUnsigned: 0, skippedMalformed: 0,
    skippedDuplicate: 0, skippedNoChain: 0, warnings: [],
  };
}

/**
 * Pull messages from `transport.receive(limit, onlyUnread)` and keep only
 * bundlable evidence: AgentLink §3 envelopes carrying a §7 signature.
 * Non-AgentLink mail, unsigned envelopes, duplicates and unknown senders are
 * counted and skipped; structural/signature tampering is left for verifyBundle.
 */
export function collectMessagesFromTransport(
  transport: TransportAdapter,
  options: CollectMessagesOptions = {},
): MessageCollectResult {
  const stats = emptyMessageStats();
  const limit = options.limit ?? 200;
  const onlyUnread = options.onlyUnread ?? false;
  const knownSenders = options.knownSenders instanceof Set
    ? options.knownSenders
    : options.knownSenders ? new Set(options.knownSenders) : null;
  const raw = transport.receive(limit, onlyUnread);
  const messages: BundleMessage[] = [];
  const seenIds = new Set<string>();
  stats.seen = raw.length;

  for (const message of raw) {
    let envelope: Record<string, unknown>;
    if (isCryptoEnvelope(message.body)) {
      if (!options.crypto) {
        stats.skippedEncrypted += 1;
        continue;
      }
      try {
        envelope = options.crypto.openEnvelope(message.body).envelope;
      } catch (ex) {
        stats.skippedUndecryptable += 1;
        pushWarning(stats.warnings,
          `undecryptable message skipped: ${(ex as Error).message}`);
        continue;
      }
    } else {
      let parsed: unknown;
      try {
        parsed = envelopeFromBody(message.body);
      } catch {
        stats.skippedNonAgentLink += 1;
        continue;
      }
      if (!isObject(parsed)) {
        stats.skippedNonAgentLink += 1;
        continue;
      }
      envelope = parsed;
    }
    if (envelope.protocol !== "agentlink") {
      stats.skippedNonAgentLink += 1;
      continue;
    }
    const messageId = envelope.message_id;
    const sender = envelope.sender;
    if (typeof messageId !== "string" || !messageId ||
        typeof sender !== "string" || !sender) {
      stats.skippedMalformed += 1;
      continue;
    }
    if (!isObject(envelope.signature)) {
      stats.skippedUnsigned += 1;
      continue;
    }
    if (seenIds.has(messageId)) {
      stats.skippedDuplicate += 1;
      continue;
    }
    if (knownSenders && !knownSenders.has(sender)) {
      stats.skippedNoChain += 1;
      continue;
    }
    seenIds.add(messageId);
    messages.push({ envelope: structuredClone(envelope), receipts: [] });
    stats.included += 1;
  }
  return { messages, stats };
}

// --------------------------------------------------------------------------
// Receipts from files and from gateway audit logs
// --------------------------------------------------------------------------

export interface CollectReceiptsResult {
  receipts: Array<Record<string, unknown>>;
  warnings: string[];
}

function parseReceiptsFile(path: string, warnings: string[]): Array<Record<string, unknown>> {
  const ext = extname(path).toLowerCase();
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (ex) {
    throw new Error(`cannot read receipts file ${path}: ${(ex as Error).message}`);
  }
  const out: Array<Record<string, unknown>> = [];
  if (ext === ".jsonl" || ext === ".ndjson") {
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const trimmed = lines[i].trim();
      if (!trimmed) {
        continue;
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        pushWarning(warnings, `${path}:${i + 1}: invalid JSON line (ignored)`);
        continue;
      }
      if (isObject(parsed)) {
        out.push(parsed);
      } else {
        pushWarning(warnings, `${path}:${i + 1}: receipt is not an object (ignored)`);
      }
    }
    return out;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (ex) {
    throw new Error(`cannot parse receipts file ${path}: ${(ex as Error).message}`);
  }
  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (isObject(item)) {
        out.push(item);
      } else {
        pushWarning(warnings, `${path}: non-object receipt ignored`);
      }
    }
  } else if (isObject(parsed)) {
    if (Array.isArray(parsed.receipts)) {
      for (const item of parsed.receipts) {
        if (isObject(item)) {
          out.push(item);
        } else {
          pushWarning(warnings, `${path}: non-object receipt ignored`);
        }
      }
    } else if ("protocol" in parsed || "message_id" in parsed) {
      out.push(parsed);
    } else {
      pushWarning(warnings, `${path}: no receipts found (ignored)`);
    }
  } else {
    pushWarning(warnings, `${path}: receipts file must be an array or object (ignored)`);
  }
  return out;
}

function walkReceiptFiles(root: string, out: string[]): void {
  const entries = readdirSync(root, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const full = join(root, entry.name);
    if (entry.isDirectory()) {
      walkReceiptFiles(full, out);
    } else if (entry.isFile() && RECEIPT_FILE_EXTS.has(extname(entry.name).toLowerCase())) {
      out.push(full);
    }
  }
}

/** Read receipts from JSON / JSONL files (or directories of them). */
export function collectReceiptsFromPaths(paths: string[] = []): CollectReceiptsResult {
  const receipts: Array<Record<string, unknown>> = [];
  const warnings: string[] = [];
  for (const path of paths) {
    if (!existsSync(path)) {
      throw new Error(`receipts path not found: ${path}`);
    }
    const info = statSync(path);
    if (info.isDirectory()) {
      const files: string[] = [];
      walkReceiptFiles(path, files);
      for (const file of files) {
        receipts.push(...parseReceiptsFile(file, warnings));
      }
    } else if (info.isFile()) {
      receipts.push(...parseReceiptsFile(path, warnings));
    } else {
      throw new Error(`receipts path is not a file or directory: ${path}`);
    }
  }
  return { receipts, warnings };
}

/**
 * Synthesize unsigned receipts from `<stateDir>/audit.jsonl` (gateway audit
 * records carry message_id + states_visited + ts). One receipt per distinct
 * (message_id, state), preserving first occurrence order.
 */
export function receiptsFromAuditLog(stateDir: string,
                                    actor: string): CollectReceiptsResult {
  const path = join(stateDir, "audit.jsonl");
  const receipts: Array<Record<string, unknown>> = [];
  const warnings: string[] = [];
  if (!existsSync(path)) {
    pushWarning(warnings, `no audit log at ${path}`);
    return { receipts, warnings };
  }
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (ex) {
    throw new Error(`cannot read audit log ${path}: ${(ex as Error).message}`);
  }
  const seen = new Set<string>();
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed) {
      continue;
    }
    let entry: unknown;
    try {
      entry = JSON.parse(trimmed);
    } catch {
      pushWarning(warnings, `${path}:${i + 1}: invalid JSON line (ignored)`);
      continue;
    }
    if (!isObject(entry)) {
      continue;
    }
    const messageId = entry.message_id;
    const ts = entry.ts;
    const states = entry.states_visited;
    if (typeof messageId !== "string" || !messageId ||
        typeof ts !== "string" || !ts || !Array.isArray(states)) {
      continue;
    }
    for (const rawState of states) {
      const state = String(rawState).toLowerCase();
      if (!RECEIPT_STATES.has(state)) {
        continue;
      }
      const key = `${messageId}|${state}`;
      if (seen.has(key)) {
        continue;
      }
      seen.add(key);
      receipts.push({
        protocol: "agentlink",
        protocol_version: "1.0.0",
        message_id: messageId,
        state,
        actor,
        occurred_at: ts,
        detail: "gateway audit",
      });
    }
  }
  return { receipts, warnings };
}

// --------------------------------------------------------------------------
// End-to-end auto collection
// --------------------------------------------------------------------------

export interface AutoCollectStateDir {
  dir: string;
  /** Receipt actor for audit-synthesized receipts (default keystore agent). */
  actor?: string;
}

export interface CollectionVerificationFailure {
  agentId: string;
  status: string;
  message: string;
}

/** Raised when collected identity chains fail verification before signing. */
export class CollectionVerificationError extends Error {
  readonly failures: CollectionVerificationFailure[];

  constructor(failures: CollectionVerificationFailure[]) {
    super("collected identity chain verification failed: "
      + failures.map((f) => `${f.agentId}: ${f.message}`).join("; "));
    this.name = "CollectionVerificationError";
    this.failures = failures;
  }
}

export interface CollectStats {
  chains: number;
  didWebAssertions: number;
  didWebAnchored: number;
  transportSeen: number;
  messagesIncluded: number;
  skippedNonAgentLink: number;
  skippedEncrypted: number;
  skippedUndecryptable: number;
  skippedUnsigned: number;
  skippedMalformed: number;
  skippedDuplicate: number;
  skippedNoChain: number;
  receiptsAttached: number;
  signedReceipts: number;
  auditReceipts: number;
  receiptsSkipped: number;
  warnings: string[];
}

export interface AutoCollectOptions {
  /** Exporter's current keystore (signs the manifest; also decrypts E2EE). */
  keystore: KeyStore;
  chains?: Array<Record<string, unknown> | IdentityChain>;
  identityPaths?: string[];
  registryPaths?: string[];
  chainPaths?: string[];
  /** Inbox source, e.g. an AwebAdapter (read with onlyUnread=false). */
  transport?: TransportAdapter;
  transportLimit?: number;
  transportOnlyUnread?: boolean;
  /** Needed to decrypt E2EE envelopes; without it they are skipped. */
  crypto?: CryptoContext;
  receiptsPaths?: string[];
  stateDirs?: Array<string | AutoCollectStateDir>;
  snapshotDidWeb?: boolean;
  didResolver?: DidSnapshotSource;
  /**
   * did:web trust-anchor host whitelist (exact domain or parent domain).
   * Also used to build a whitelisted DidWebResolver for snapshots when
   * `didResolver` is omitted.
   */
  allowedDomains?: string[];
  /**
   * TLS certificate pins / CA bundle for did:web snapshot fetching via the
   * built-in HTTPS fetcher (cannot be combined with a custom `didResolver`).
   */
  spkiPins?: DidWebTlsOptions["spkiPins"];
  ca?: DidWebTlsOptions["ca"];
  /**
   * Require every did:web assertion in the collected chains to be covered by
   * a trust anchor — an exact `expectedDids[agentId]` pin, a host under
   * `allowedDomains`, or the agent_id domain when `requireDidHostMatch` is
   * set. Default true (fail closed before any DID document is fetched).
   */
  requireDidWebTrust?: boolean;
  requireDidBinding?: boolean;
  expectedDids?: Record<string, string>;
  requireDidHostMatch?: boolean;
  /** Verify every collected chain with the collected DID snapshots (default true). */
  verifyChains?: boolean;
  createdAt?: string;
}

export interface AutoCollectResult {
  bundle: VerificationBundle;
  stats: CollectStats;
}

/**
 * Auto-collect chains + messages + receipts and build a signed bundle.
 * Skipped items are reported in `stats`; malformed/tampered messages that do
 * pass selection are kept so `verifyBundle` reports the integrity failure.
 */
export async function autoCollectVerificationBundle(
  options: AutoCollectOptions,
): Promise<AutoCollectResult> {
  const warnings: string[] = [];
  const chainResult = collectIdentityChains({
    chains: options.chains,
    identityPaths: options.identityPaths,
    registryPaths: options.registryPaths,
    chainPaths: options.chainPaths,
  });
  warnings.push(...chainResult.warnings);
  const chains = chainResult.chains;
  const knownSenders = new Set(chains.map((chain) => String(chain.agent_id)));

  const stats: CollectStats = {
    chains: chains.length,
    didWebAssertions: 0,
    didWebAnchored: 0,
    transportSeen: 0,
    messagesIncluded: 0,
    skippedNonAgentLink: 0,
    skippedEncrypted: 0,
    skippedUndecryptable: 0,
    skippedUnsigned: 0,
    skippedMalformed: 0,
    skippedDuplicate: 0,
    skippedNoChain: 0,
    receiptsAttached: 0,
    signedReceipts: 0,
    auditReceipts: 0,
    receiptsSkipped: 0,
    warnings,
  };

  const allowedDomains = options.allowedDomains === undefined
    ? undefined : normalizeAllowedDomains(options.allowedDomains);
  const anchorOptions: DidWebTrustAnchorOptions = {
    allowedDomains,
    expectedDids: options.expectedDids,
    requireDidHostMatch: Boolean(options.requireDidHostMatch),
  };
  const didWebAssertions = listDidWebAssertions(chains);
  const decisions = didWebAssertions.map((assertion) => ({
    assertion,
    decision: matchDidWebTrustAnchor(assertion.did, assertion.agentId, anchorOptions),
  }));
  stats.didWebAssertions = decisions.length;
  stats.didWebAnchored = decisions.filter((entry) => entry.decision.anchored).length;
  if (options.requireDidWebTrust !== false) {
    const unanchored = decisions.filter((entry) => !entry.decision.anchored);
    if (unanchored.length > 0) {
      const details = unanchored.map((entry) => entry.decision.detail).join("; ");
      throw new DidWebTrustAnchorError(
        `did:web trust anchor check failed before snapshot fetch: ${details}`,
        unanchored.map((entry) => entry.assertion.did));
    }
  }

  let messages: BundleMessage[] = [];
  if (options.transport) {
    const collected = collectMessagesFromTransport(options.transport, {
      crypto: options.crypto ?? null,
      limit: options.transportLimit ?? 200,
      onlyUnread: options.transportOnlyUnread ?? false,
      knownSenders,
    });
    messages = collected.messages;
    const ms = collected.stats;
    stats.transportSeen = ms.seen;
    stats.messagesIncluded = ms.included;
    stats.skippedNonAgentLink = ms.skippedNonAgentLink;
    stats.skippedEncrypted = ms.skippedEncrypted;
    stats.skippedUndecryptable = ms.skippedUndecryptable;
    stats.skippedUnsigned = ms.skippedUnsigned;
    stats.skippedMalformed = ms.skippedMalformed;
    stats.skippedDuplicate = ms.skippedDuplicate;
    stats.skippedNoChain = ms.skippedNoChain;
    for (const warning of ms.warnings) {
      pushWarning(warnings, warning);
    }
  }

  const byMessageId = new Map<string, BundleMessage>();
  for (const message of messages) {
    byMessageId.set(String(message.envelope.message_id), message);
  }

  const sourced: Array<{ receipt: Record<string, unknown>; source: "file" | "audit" }> = [];
  if (options.receiptsPaths && options.receiptsPaths.length > 0) {
    const fileResult = collectReceiptsFromPaths(options.receiptsPaths);
    for (const warning of fileResult.warnings) {
      pushWarning(warnings, warning);
    }
    for (const receipt of fileResult.receipts) {
      sourced.push({ receipt, source: "file" });
    }
  }
  for (const entry of options.stateDirs ?? []) {
    const dir = typeof entry === "string" ? entry : entry.dir;
    const actor = typeof entry === "string"
      ? options.keystore.agentId : (entry.actor ?? options.keystore.agentId);
    if (!existsSync(dir)) {
      throw new Error(`state dir not found: ${dir}`);
    }
    const auditResult = receiptsFromAuditLog(dir, actor);
    for (const warning of auditResult.warnings) {
      pushWarning(warnings, warning);
    }
    for (const receipt of auditResult.receipts) {
      sourced.push({ receipt, source: "audit" });
    }
  }

  const dedupe = new Map<string, Set<string>>();
  for (const { receipt, source } of sourced) {
    const err = validateReceiptStructure(receipt);
    if (err) {
      stats.receiptsSkipped += 1;
      pushWarning(warnings, `receipt skipped (${err})`);
      continue;
    }
    const messageId = String(receipt.message_id);
    const target = byMessageId.get(messageId);
    if (!target) {
      stats.receiptsSkipped += 1;
      continue;
    }
    if ("signature" in receipt) {
      const actor = String(receipt.actor ?? "");
      if (!knownSenders.has(actor)) {
        stats.receiptsSkipped += 1;
        pushWarning(warnings, `signed receipt for ${messageId} skipped: `
          + `actor ${JSON.stringify(actor)} has no collected identity chain`);
        continue;
      }
    }
    let seenSet = dedupe.get(messageId);
    if (!seenSet) {
      seenSet = new Set<string>();
      dedupe.set(messageId, seenSet);
    }
    const key = canonicalJson(receipt);
    if (seenSet.has(key)) {
      continue;
    }
    seenSet.add(key);
    target.receipts.push(structuredClone(receipt));
    stats.receiptsAttached += 1;
    if (isObject(receipt.signature)) {
      stats.signedReceipts += 1;
    }
    if (source === "audit") {
      stats.auditReceipts += 1;
    }
  }

  const bundle = await buildVerificationBundle(chains, {
    keystore: options.keystore,
    messages,
    snapshotDidWeb: options.snapshotDidWeb,
    didResolver: options.didResolver,
    allowedDomains,
    spkiPins: options.spkiPins,
    ca: options.ca,
    requireDidWebTrust: options.requireDidWebTrust,
    requireDidBinding: options.requireDidBinding,
    expectedDids: options.expectedDids,
    requireDidHostMatch: options.requireDidHostMatch,
    createdAt: options.createdAt,
  });

  if (options.verifyChains !== false) {
    const snapshots = bundle.did_documents;
    const snapshotResolver = Array.isArray(snapshots) && snapshots.length > 0
      ? new SnapshotDidResolver(snapshots) : undefined;
    const failures: CollectionVerificationFailure[] = [];
    for (const chain of chains) {
      const agentId = String(chain.agent_id ?? "");
      const docs = Array.isArray(chain.docs) ? chain.docs : [];
      const proofs = Array.isArray(chain.proofs) ? chain.proofs : [];
      const ver = verifyChain(
        docs as Array<Record<string, unknown>>,
        proofs as Array<Record<string, unknown>>,
        {
          requireDidBinding: Boolean(options.requireDidBinding),
          expectedDid: options.expectedDids?.[agentId],
          resolver: snapshotResolver,
          requireDidHostMatch: Boolean(options.requireDidHostMatch),
        },
      );
      if (!ver.ok) {
        failures.push({ agentId, status: ver.status, message: ver.message });
      }
    }
    if (failures.length > 0) {
      throw new CollectionVerificationError(failures);
    }
  }
  return { bundle, stats };
}
