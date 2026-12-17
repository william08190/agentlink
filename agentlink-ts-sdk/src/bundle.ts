/**
 * Self-contained, manifest-signed verification bundles (SPEC v1 §12.6),
 * wire-compatible with Python agentlink/bundle.py.
 *
 * `buildVerificationBundle` is async because it may fetch did:web snapshots;
 * `verifyBundle` is synchronous and offline by default (snapshots only).
 */
import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import type { ErrorCode, IdentityChain, Signature, Verification } from "./protocol.js";
import { ErrorCodes } from "./errors.js";
import { KeyStore, verifyEnvelopeSignature } from "./crypto.js";
import { CRYPTO_TAG } from "./e2ee.js";
import {
  DidWebResolver, DidWebTrustAnchorError, SnapshotDidResolver,
  didDocumentSha256, didWebUrl, listDidWebAssertions,
  matchDidWebTrustAnchor, normalizeAllowedDomains,
  type DidDocumentSnapshot, type DidPublicKeyResolver,
} from "./did.js";
import {
  b64decode, b64encode, canonicalJson, canonicalSha256, nowRfc3339,
} from "./json.js";
import {
  validateEnvelopeStructure, validateReceiptStructure,
} from "./validate.js";
import { verifyChain } from "./identity.js";

export const BUNDLE_TYPE = "verification";
export const BUNDLE_VERSION = 1;

export interface BundleMessage {
  envelope: Record<string, unknown>;
  receipts: Array<Record<string, unknown>>;
}

export interface VerificationBundle {
  protocol: "agentlink";
  bundle_type: "verification";
  version: 1;
  created_at: string;
  exporter: { agent_id: string; epoch: number; key_id: string };
  verification_policy: {
    require_did_binding: boolean;
    expected_dids: Record<string, string>;
    require_did_host_match: boolean;
  };
  identities: IdentityChain[];
  did_documents: DidDocumentSnapshot[];
  messages: BundleMessage[];
  manifest: {
    payload: {
      bundle_type: string;
      version: number;
      created_at: string;
      exporter_agent_id: string;
      content_digest: string;
    };
    signature: Signature;
  };
  [key: string]: unknown;
}

export function documentSha256(value: unknown): string {
  return canonicalSha256(value);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function asRecord(value: unknown): Record<string, unknown> {
  return isObject(value) ? value : {};
}

function isEncryptedEnvelope(value: unknown): boolean {
  return isObject(value) && value.crypto === CRYPTO_TAG;
}

export interface DidSnapshotSource {
  resolveDocument(did: string): Promise<Record<string, unknown>> | Record<string, unknown>;
}

export interface BuildVerificationBundleOptions {
  keystore: KeyStore;
  messages?: Array<Record<string, unknown> | {
    envelope: Record<string, unknown>;
    receipts?: Array<Record<string, unknown>>;
  }>;
  snapshotDidWeb?: boolean;
  didResolver?: DidSnapshotSource;
  /**
   * did:web trust-anchor host whitelist (exact domain or parent domain).
   * Also builds a whitelisted DidWebResolver when `didResolver` is omitted.
   */
  allowedDomains?: string[];
  /**
   * Require every did:web assertion in the chains to be covered by an exact
   * `expectedDids[agentId]` pin, a host under `allowedDomains`, or the
   * agent_id domain when `requireDidHostMatch` is set (default true,
   * checked before any snapshot is fetched).
   */
  requireDidWebTrust?: boolean;
  /** SPKI SHA-256 pin(s) for the built-in HTTPS did:web fetcher. */
  spkiPins?: string[];
  /** Optional CA bundle (PEM) for the built-in pinned HTTPS fetcher. */
  ca?: string | Buffer | Array<string | Buffer>;
  requireDidBinding?: boolean;
  expectedDids?: Record<string, string>;
  requireDidHostMatch?: boolean;
  createdAt?: string;
}

function collectDidWebDids(chains: Array<Record<string, unknown>>,
                           expectedDids: Record<string, string>): string[] {
  const found = new Set<string>();
  for (const chain of chains) {
    const docs = Array.isArray(chain.docs) ? chain.docs : [];
    for (const doc of docs) {
      if (!isObject(doc)) {
        continue;
      }
      const db = doc.did_binding;
      if (isObject(db) && typeof db.did === "string" && db.did.startsWith("did:web:")) {
        try {
          const base = db.did.split("#")[0];
          didWebUrl(base);
          found.add(base);
        } catch {
          // invalid DID syntax is reported later by verification, not snapshotting
        }
      }
    }
  }
  for (const did of Object.values(expectedDids)) {
    if (typeof did === "string" && did.startsWith("did:web:")) {
      found.add(did.split("#")[0]);
    }
  }
  return [...found].sort();
}

function normalizeMessage(input: unknown): BundleMessage {
  if (!isObject(input)) {
    throw new Error("message item must be an envelope or {envelope, receipts}");
  }
  let env: Record<string, unknown>;
  let receipts: unknown;
  if ("envelope" in input && isObject(input.envelope)) {
    env = input.envelope;
    receipts = input.receipts ?? [];
    if (receipts === null) {
      receipts = [];
    }
    if (!Array.isArray(receipts)) {
      throw new Error("message receipts must be a list");
    }
  } else {
    env = input;
    receipts = [];
  }
  if (isEncryptedEnvelope(env)) {
    throw new Error(
      "E2EE encrypted envelopes cannot be exported as verifiable evidence; " +
      "export the decrypted §3 envelope from the recipient instead");
  }
  return {
    envelope: structuredClone(env),
    receipts: (receipts as unknown[]).map((r) => structuredClone(asRecord(r))),
  };
}

/** Build and sign a self-contained verification bundle. */
export async function buildVerificationBundle(
  chains: IdentityChain | Record<string, unknown> | Array<IdentityChain | Record<string, unknown>>,
  options: BuildVerificationBundleOptions,
): Promise<VerificationBundle> {
  let chainList: unknown[];
  if (isObject(chains)) {
    chainList = [chains];
  } else if (Array.isArray(chains) && chains.length > 0) {
    chainList = [...chains];
  } else {
    throw new Error("chains must be an exported chain or a non-empty list of chains");
  }
  const exported: Array<Record<string, unknown>> = [];
  for (const chain of chainList) {
    if (!isObject(chain) || !Array.isArray(chain.docs) ||
        (chain.proofs !== undefined && !Array.isArray(chain.proofs)) ||
        typeof chain.agent_id !== "string" || !chain.agent_id) {
      throw new Error("each chain must be {agent_id, docs, proofs}");
    }
    exported.push({
      agent_id: chain.agent_id,
      docs: structuredClone(chain.docs),
      proofs: structuredClone(Array.isArray(chain.proofs) ? chain.proofs : []),
    });
  }
  const { keystore } = options;
  const exporterChain = exported.find((c) => c.agent_id === keystore.agentId);
  if (!exporterChain) {
    throw new Error(`no identity chain in bundle for exporter ${keystore.agentId}`);
  }
  const docs = exporterChain.docs as unknown[];
  if (docs.length === 0 || !isObject(docs[docs.length - 1])) {
    throw new Error("exporter chain has no documents");
  }
  const latest = docs[docs.length - 1] as Record<string, unknown>;
  const signing = asRecord(asRecord(latest.keys).signing);
  if (latest.agent_id !== keystore.agentId) {
    throw new Error("exporter chain document agent_id mismatch");
  }
  if (signing.kid !== keystore.kid ||
      signing.public_key !== b64encode(keystore.ed25519Public)) {
    throw new Error(
      "keystore does not match the latest identity document signing key " +
      "(rotate the chain or use the current epoch keystore)");
  }

  const expected: Record<string, string> = {};
  for (const [agent, did] of Object.entries(options.expectedDids ?? {})) {
    if (!agent || typeof did !== "string" || !did) {
      throw new Error("expectedDids must map agent_id -> did string");
    }
    expected[agent] = did;
  }

  if (options.didResolver !== undefined &&
      (options.spkiPins !== undefined || options.ca !== undefined)) {
    throw new Error(
      "spkiPins/ca require the built-in HTTPS did:web fetcher; " +
      "a custom didResolver must enforce its own TLS policy");
  }
  const allowedDomains = options.allowedDomains === undefined
    ? undefined : normalizeAllowedDomains(options.allowedDomains);
  const didWebAssertions = listDidWebAssertions(exported);
  if (options.requireDidWebTrust !== false) {
    const unanchored = didWebAssertions.map((assertion) => ({
      assertion,
      decision: matchDidWebTrustAnchor(assertion.did, assertion.agentId, {
        allowedDomains,
        expectedDids: expected,
        requireDidHostMatch: Boolean(options.requireDidHostMatch),
      }),
    })).filter((entry) => !entry.decision.anchored);
    if (unanchored.length > 0) {
      throw new DidWebTrustAnchorError(
        "did:web trust anchor check failed before snapshot fetch: " +
        unanchored.map((entry) => entry.decision.detail).join("; "),
        unanchored.map((entry) => entry.assertion.did),
      );
    }
  }

  const created = options.createdAt ?? nowRfc3339();
  const retrievedAt = created;
  const snapshots: DidDocumentSnapshot[] = [];
  if (options.snapshotDidWeb !== false) {
    const dids = collectDidWebDids(exported, expected);
    if (dids.length > 0) {
      const resolver: DidSnapshotSource = options.didResolver ?? new DidWebResolver({
        ...(allowedDomains !== undefined ? { allowedDomains } : {}),
        ...(options.spkiPins !== undefined ? { spkiPins: options.spkiPins } : {}),
        ...(options.ca !== undefined ? { ca: options.ca } : {}),
      });
      for (const did of dids) {
        const doc = await resolver.resolveDocument(did);
        if (!isObject(doc)) {
          throw new Error("DID document must be a JSON object");
        }
        snapshots.push({
          did,
          url: didWebUrl(did),
          retrieved_at: retrievedAt,
          sha256: didDocumentSha256(doc),
          document: structuredClone(doc),
        });
      }
    }
  }

  const messages = (options.messages ?? []).map(normalizeMessage);
  const bundle: Record<string, unknown> = {
    protocol: "agentlink",
    bundle_type: BUNDLE_TYPE,
    version: BUNDLE_VERSION,
    created_at: created,
    exporter: {
      agent_id: keystore.agentId,
      epoch: latest.epoch,
      key_id: keystore.kid,
    },
    verification_policy: {
      require_did_binding: Boolean(options.requireDidBinding),
      expected_dids: expected,
      require_did_host_match: Boolean(options.requireDidHostMatch),
    },
    identities: exported,
    did_documents: snapshots,
    messages,
  };
  const payload = {
    bundle_type: BUNDLE_TYPE,
    version: BUNDLE_VERSION,
    created_at: created,
    exporter_agent_id: keystore.agentId,
    content_digest: canonicalSha256(bundle),
  };
  const signedPayload = canonicalJson(payload);
  bundle.manifest = {
    payload,
    signature: {
      signed_payload: signedPayload,
      value: b64encode(keystore.signBytes(signedPayload)),
      key_id: keystore.kid,
      algorithm: "Ed25519",
    },
  };
  return bundle as unknown as VerificationBundle;
}

// --------------------------------------------------------------------------
// Verification report
// --------------------------------------------------------------------------

export interface BundleCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export interface AgentIdentityResult {
  ok: boolean;
  status: string;
  epoch: number;
  code: ErrorCode | null;
  message: string;
}

export interface BundleSummary {
  exporter: string | undefined;
  exporter_epoch: unknown;
  exporter_key_id: unknown;
  agents: Record<string, AgentIdentityResult>;
  did_documents: number;
  messages: number;
  receipts: number;
  signed_receipts: number;
}

export class BundleVerification {
  readonly ok: boolean;
  readonly checks: BundleCheck[];
  readonly summary: BundleSummary;
  readonly errors: string[];

  constructor(ok: boolean, checks: BundleCheck[], summary: BundleSummary,
              errors: string[]) {
    this.ok = ok;
    this.checks = checks;
    this.summary = summary;
    this.errors = errors;
  }

  toJSON(): { ok: boolean; checks: BundleCheck[]; summary: BundleSummary; errors: string[] } {
    return {
      ok: this.ok,
      checks: this.checks.map((c) => ({ ...c })),
      summary: this.summary,
      errors: [...this.errors],
    };
  }

  toText(): string {
    const lines = [
      `AgentLink Verification Bundle: ${this.ok ? "PASS" : "FAIL"}`,
    ];
    if (this.summary.exporter !== undefined) {
      lines.push(
        `Exporter: ${this.summary.exporter} (epoch=${String(this.summary.exporter_epoch)}, ` +
        `key=${String(this.summary.exporter_key_id)})`);
    }
    if (this.summary && Object.keys(this.summary).length > 0) {
      const agents = this.summary.agents ?? {};
      const bits = Object.entries(agents).map(([aid, info]) =>
        `${aid} epoch=${info.epoch} ${info.ok ? "valid" : info.status}`);
      let agentsText = `agents=${bits.length}`;
      if (bits.length > 0) {
        agentsText += ` (${bits.join("; ")})`;
      }
      lines.push(
        `Summary: ${agentsText}, did_documents=${this.summary.did_documents}, ` +
        `messages=${this.summary.messages}, receipts=${this.summary.receipts} ` +
        `(signed=${this.summary.signed_receipts})`);
    }
    lines.push("Checks:");
    for (const check of this.checks) {
      const detail = check.detail ? ` — ${check.detail}` : "";
      lines.push(`  [${check.ok ? "PASS" : "FAIL"}] ${check.name}${detail}`);
    }
    if (this.errors.length > 0) {
      lines.push("Errors:");
      for (const err of this.errors) {
        lines.push(`  - ${err}`);
      }
    }
    return lines.join("\n");
  }
}

export interface VerifyBundleOptions {
  /** Sync did:web resolver (e.g. SnapshotDidResolver); defaults to snapshots. */
  resolver?: DidPublicKeyResolver;
  expectedDids?: Record<string, string>;
  requireDidBinding?: boolean;
  requireDidHostMatch?: boolean;
}

function latestDoc(chain: unknown): Record<string, unknown> | undefined {
  if (!isObject(chain) || !Array.isArray(chain.docs) || chain.docs.length === 0) {
    return undefined;
  }
  const last = chain.docs[chain.docs.length - 1];
  return isObject(last) ? last : undefined;
}

function findDocByKeyId(chain: unknown, keyId: string): Record<string, unknown> | undefined {
  if (!isObject(chain) || !Array.isArray(chain.docs)) {
    return undefined;
  }
  for (const doc of chain.docs) {
    if (!isObject(doc)) {
      continue;
    }
    if (asRecord(asRecord(doc.keys).signing).kid === keyId) {
      return doc;
    }
  }
  return undefined;
}

function verifyEd25519B64(publicKeyB64: string, signatureB64: string,
                          payload: Buffer): boolean {
  try {
    const raw = b64decode(publicKeyB64);
    if (raw.length !== 32) {
      return false;
    }
    const pub = createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: raw.toString("base64url") },
      format: "jwk",
    });
    return cryptoVerify(null, payload, pub, b64decode(signatureB64));
  } catch {
    return false;
  }
}

function emptySummary(): BundleSummary {
  return {
    exporter: undefined, exporter_epoch: undefined, exporter_key_id: undefined,
    agents: {}, did_documents: 0, messages: 0, receipts: 0, signed_receipts: 0,
  };
}

/** Verify a bundle offline (or with an injected sync resolver). */
export function verifyBundle(input: unknown,
                             options: VerifyBundleOptions = {}): BundleVerification {
  const checks: BundleCheck[] = [];
  const errors: string[] = [];
  const add = (name: string, ok: boolean, detail: string = "") => {
    checks.push({ name, ok: Boolean(ok), detail });
    if (!ok) {
      errors.push(`${name}: ${detail}`);
    }
  };
  const finish = (summary: BundleSummary = emptySummary()): BundleVerification =>
    new BundleVerification(
      checks.length > 0 && checks.every((c) => c.ok) && errors.length === 0,
      checks, summary, errors);

  if (!isObject(input)) {
    add("format", false, "bundle must be a JSON object");
    return finish();
  }
  const bundle = input;
  const problems: string[] = [];
  if (bundle.protocol !== "agentlink") {
    problems.push("protocol must be 'agentlink'");
  }
  if (bundle.bundle_type !== BUNDLE_TYPE) {
    problems.push(`bundle_type must be '${BUNDLE_TYPE}'`);
  }
  if (bundle.version !== BUNDLE_VERSION) {
    problems.push(`version must be ${BUNDLE_VERSION}`);
  }
  if (typeof bundle.created_at !== "string" || !bundle.created_at) {
    problems.push("created_at must be a non-empty string");
  }
  if (!isObject(bundle.exporter)) {
    problems.push("exporter must be an object");
  }
  if (!isObject(bundle.verification_policy)) {
    problems.push("verification_policy must be an object");
  }
  if (!Array.isArray(bundle.identities) || bundle.identities.length === 0) {
    problems.push("identities must be a non-empty array");
  }
  if (!Array.isArray(bundle.did_documents)) {
    problems.push("did_documents must be an array");
  }
  if (!Array.isArray(bundle.messages)) {
    problems.push("messages must be an array");
  }
  if (!isObject(bundle.manifest)) {
    problems.push("manifest must be an object");
  }
  if (problems.length > 0) {
    add("format", false, problems.join("; "));
    return finish();
  }
  add("format", true, "protocol=agentlink bundle_type=verification version=1");

  const policy = bundle.verification_policy as Record<string, unknown>;
  const policyExpectedRaw = policy.expected_dids === undefined ? {} : policy.expected_dids;
  if (!isObject(policyExpectedRaw)) {
    add("format", false, "verification_policy.expected_dids must be an object");
    return finish();
  }
  const mergedExpected: Record<string, string> = {};
  for (const source of [policyExpectedRaw, options.expectedDids ?? {}]) {
    for (const [agent, did] of Object.entries(source)) {
      if (typeof agent === "string" && typeof did === "string" && agent && did) {
        mergedExpected[agent] = did;
      }
    }
  }
  const reqBinding = options.requireDidBinding === undefined
    ? Boolean(policy.require_did_binding) : Boolean(options.requireDidBinding);
  const reqHost = options.requireDidHostMatch === undefined
    ? Boolean(policy.require_did_host_match) : Boolean(options.requireDidHostMatch);

  const identities = bundle.identities as unknown[];
  const chainsByAgent = new Map<string, Record<string, unknown>>();
  for (const entry of identities) {
    if (isObject(entry) && typeof entry.agent_id === "string" &&
        !chainsByAgent.has(entry.agent_id)) {
      chainsByAgent.set(entry.agent_id, entry);
    }
  }

  // ---- did document snapshots ----------------------------------------
  const snapshotEntries: Record<string, unknown>[] = [];
  const snapshotProblems: string[] = [];
  const seenDids = new Set<string>();
  const didDocsInput = bundle.did_documents as unknown[];
  for (let i = 0; i < didDocsInput.length; i += 1) {
    const entry = didDocsInput[i];
    try {
      if (!isObject(entry)) {
        throw new Error("entry must be an object");
      }
      const did = entry.did;
      if (typeof did !== "string" || !did.startsWith("did:web:") || did.includes("#")) {
        throw new Error("did must be a base did:web DID");
      }
      if (seenDids.has(did)) {
        throw new Error(`duplicate snapshot for ${did}`);
      }
      const doc = entry.document;
      if (!isObject(doc)) {
        throw new Error(`${did}: document must be an object`);
      }
      if (doc.id !== did) {
        throw new Error(`${did}: document id ${JSON.stringify(doc.id)} does not match`);
      }
      const expectedUrl = didWebUrl(did);
      if (entry.url !== expectedUrl) {
        throw new Error(`${did}: url does not match did:web derivation`);
      }
      if (entry.sha256 !== didDocumentSha256(doc)) {
        throw new Error(`${did}: sha256 digest mismatch`);
      }
      if (typeof entry.retrieved_at !== "string" || !entry.retrieved_at) {
        throw new Error(`${did}: retrieved_at missing`);
      }
      seenDids.add(did);
      snapshotEntries.push(entry);
    } catch (ex) {
      snapshotProblems.push(`did_documents[${i}]: ${(ex as Error).message}`);
    }
  }
  if (snapshotProblems.length > 0) {
    add("did_documents", false, snapshotProblems.join("; ").slice(0, 600));
  } else {
    add("did_documents", true,
      `${snapshotEntries.length} did:web snapshot(s) integrity verified`);
  }
  const snapshotResolver = new SnapshotDidResolver(snapshotEntries);
  const effectiveResolver: DidPublicKeyResolver = options.resolver ?? snapshotResolver;

  // ---- manifest signature --------------------------------------------
  try {
    const manifest = bundle.manifest as Record<string, unknown>;
    const payload = manifest.payload;
    const sig = manifest.signature;
    const unsigned: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(bundle)) {
      if (key !== "manifest") {
        unsigned[key] = value;
      }
    }
    const digest = canonicalSha256(unsigned);
    if (!isObject(payload) || !isObject(sig)) {
      throw new Error("manifest must contain payload and signature objects");
    }
    const exporter = bundle.exporter as Record<string, unknown>;
    const expectedPayload = {
      bundle_type: bundle.bundle_type,
      version: bundle.version,
      created_at: bundle.created_at,
      exporter_agent_id: exporter.agent_id,
      content_digest: digest,
    };
    if (canonicalJson(payload) !== canonicalJson(expectedPayload)) {
      throw new Error("manifest payload does not match bundle content digest/fields");
    }
    if (sig.algorithm !== "Ed25519") {
      throw new Error("manifest signature algorithm must be Ed25519");
    }
    if (typeof sig.value !== "string" || typeof sig.key_id !== "string") {
      throw new Error("manifest signature malformed");
    }
    if (sig.signed_payload !== canonicalJson(payload)) {
      throw new Error("manifest signed_payload does not match canonical payload");
    }
    const exporterId = exporter.agent_id;
    const exporterChain = typeof exporterId === "string"
      ? chainsByAgent.get(exporterId) : undefined;
    const latest = latestDoc(exporterChain);
    if (!latest) {
      throw new Error(`exporter identity chain ${JSON.stringify(exporterId)} not found in bundle`);
    }
    const signing = asRecord(asRecord(latest.keys).signing);
    if (exporter.epoch !== latest.epoch) {
      throw new Error("exporter epoch does not match latest identity document");
    }
    if (exporter.key_id !== signing.kid || sig.key_id !== signing.kid) {
      throw new Error("manifest key_id does not match exporter's current signing key");
    }
    if (!verifyEd25519B64(String(signing.public_key ?? ""),
      sig.value, Buffer.from(sig.signed_payload as string, "utf8"))) {
      throw new Error("manifest signature invalid");
    }
    add("manifest", true,
      `Ed25519 signature valid over canonical content (${digest.slice(0, 24)}...)`);
  } catch (ex) {
    add("manifest", false, (ex as Error).message);
  }

  // ---- identity chains ------------------------------------------------
  const identityResults: Record<string, AgentIdentityResult> = {};
  const identityProblems: string[] = [];
  const seenAgents = new Set<string>();
  for (let i = 0; i < identities.length; i += 1) {
    try {
      const entry = identities[i];
      if (!isObject(entry)) {
        throw new Error("chain must be an object");
      }
      const agentId = entry.agent_id;
      if (typeof agentId !== "string" || !agentId) {
        throw new Error("chain agent_id missing");
      }
      if (seenAgents.has(agentId)) {
        throw new Error(`duplicate identity chain for ${agentId}`);
      }
      seenAgents.add(agentId);
      const docs = entry.docs;
      const proofs = entry.proofs === undefined ? [] : entry.proofs;
      if (!Array.isArray(docs) || docs.length === 0 || !isObject(docs[0])) {
        throw new Error(`${agentId}: docs must be a non-empty array`);
      }
      if (docs[0].agent_id !== agentId) {
        throw new Error(`${agentId}: genesis document agent_id mismatch`);
      }
      if (!Array.isArray(proofs)) {
        throw new Error(`${agentId}: proofs must be an array`);
      }
      const ver: Verification = verifyChain(
        docs as Array<Record<string, unknown>>,
        proofs as Array<Record<string, unknown>>,
        {
          requireDidBinding: reqBinding,
          expectedDid: mergedExpected[agentId],
          resolver: effectiveResolver,
          requireDidHostMatch: reqHost,
        });
      identityResults[agentId] = {
        ok: ver.ok, status: ver.status, epoch: ver.epoch,
        code: ver.code, message: ver.message,
      };
      if (!ver.ok) {
        identityProblems.push(
          `${agentId}: ${ver.status}` +
          (ver.code ? ` (${ver.code})` : "") +
          (ver.message ? `: ${ver.message}` : ""));
      }
    } catch (ex) {
      identityProblems.push(`identities[${i}]: ${(ex as Error).message}`);
    }
  }
  if (identityProblems.length > 0) {
    add("identities", false, identityProblems.join("; ").slice(0, 800));
  } else {
    const brief = Object.entries(identityResults)
      .map(([aid, r]) => `${aid} epoch=${r.epoch}`).join(", ");
    add("identities", true,
      `${Object.keys(identityResults).length} chain(s) valid (${brief})`);
  }

  // ---- messages & receipts -------------------------------------------
  let totalReceipts = 0;
  let signedReceipts = 0;
  const seenMessageIds = new Set<string>();
  const messagesInput = bundle.messages as unknown[];
  for (let i = 0; i < messagesInput.length; i += 1) {
    const label = `message[${i}]`;
    try {
      const item = messagesInput[i];
      if (!isObject(item) || !isObject(item.envelope)) {
        throw new Error("message entry must be {envelope, receipts}");
      }
      const env = item.envelope;
      const receiptsRaw = item.receipts === undefined ? [] : item.receipts;
      if (!Array.isArray(receiptsRaw)) {
        throw new Error("receipts must be an array");
      }
      if (isEncryptedEnvelope(env)) {
        throw new Error("encrypted E2EE envelope cannot be verified without recipient key");
      }
      const envErr = validateEnvelopeStructure(env);
      if (envErr) {
        throw new Error(`envelope schema: ${envErr}`);
      }
      const mid = env.message_id;
      if (typeof mid !== "string" || !mid) {
        throw new Error("envelope message_id missing");
      }
      if (seenMessageIds.has(mid)) {
        throw new Error(`duplicate message_id ${mid}`);
      }
      seenMessageIds.add(mid);
      const sender = typeof env.sender === "string" ? env.sender : "";
      const senderChain = chainsByAgent.get(sender);
      if (!senderChain) {
        throw new Error(`sender identity chain ${JSON.stringify(sender)} not in bundle`);
      }
      const sig = env.signature;
      if (!isObject(sig)) {
        throw new Error("envelope has no signature");
      }
      const keyId = sig.key_id;
      const signerDoc = typeof keyId === "string"
        ? findDocByKeyId(senderChain, keyId) : undefined;
      if (!signerDoc) {
        throw new Error(
          `signing key ${JSON.stringify(keyId)} not found in sender identity chain`);
      }
      const pubB64 = String(asRecord(asRecord(signerDoc.keys).signing).public_key ?? "");
      const check = verifyEnvelopeSignature(env, pubB64, { keyId: String(keyId) });
      if (!check.ok) {
        throw new Error(`envelope signature invalid: ${check.reason}`);
      }
      for (let j = 0; j < receiptsRaw.length; j += 1) {
        totalReceipts += 1;
        const receipt = receiptsRaw[j];
        if (!isObject(receipt)) {
          throw new Error(`receipt[${j}] must be an object`);
        }
        const rErr = validateReceiptStructure(receipt);
        if (rErr) {
          throw new Error(`receipt[${j}] schema: ${rErr}`);
        }
        if (receipt.message_id !== mid) {
          throw new Error(`receipt[${j}] message_id does not match envelope`);
        }
        if ("signature" in receipt) {
          const rsig = receipt.signature;
          const actor = receipt.actor;
          const actorChain = typeof actor === "string" ? chainsByAgent.get(actor) : undefined;
          if (!actorChain) {
            throw new Error(
              `receipt[${j}] signed by ${JSON.stringify(actor)} but actor identity chain not in bundle`);
          }
          if (!isObject(rsig)) {
            throw new Error(`receipt[${j}] signature malformed`);
          }
          const rkey = rsig.key_id;
          const rdoc = typeof rkey === "string"
            ? findDocByKeyId(actorChain, rkey) : undefined;
          if (!rdoc) {
            throw new Error(
              `receipt[${j}] signing key ${JSON.stringify(rkey)} not found in actor identity chain`);
          }
          const rpub = String(asRecord(asRecord(rdoc.keys).signing).public_key ?? "");
          const rCheck = verifyEnvelopeSignature(receipt, rpub, { keyId: String(rkey) });
          if (!rCheck.ok) {
            throw new Error(`receipt[${j}] signature invalid: ${rCheck.reason}`);
          }
          signedReceipts += 1;
        }
      }
      add(label, true,
        `${mid} from ${sender} signature valid, receipts=${receiptsRaw.length}`);
    } catch (ex) {
      add(label, false, (ex as Error).message.slice(0, 500));
    }
  }
  if (messagesInput.length === 0) {
    add("messages", true, "0 messages");
  }

  const exporterRecord = bundle.exporter as Record<string, unknown>;
  const summary: BundleSummary = {
    exporter: typeof exporterRecord.agent_id === "string" ? exporterRecord.agent_id : undefined,
    exporter_epoch: exporterRecord.epoch,
    exporter_key_id: exporterRecord.key_id,
    agents: identityResults,
    did_documents: snapshotEntries.length,
    messages: messagesInput.length,
    receipts: totalReceipts,
    signed_receipts: signedReceipts,
  };
  return finish(summary);
}

export type { Verification };
export { ErrorCodes };
