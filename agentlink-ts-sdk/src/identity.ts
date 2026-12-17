/**
 * Portable AgentLink identity (SPEC v1 §12): self-signed IdentityDocument,
 * double-signed MigrationProof, rollback/equivocation guards, IdentityStore
 * and IdentityRegistry. Mirrors Python agentlink/identity.py.
 */
import {
  chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync,
} from "node:fs";
import { dirname } from "node:path";
import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import {
  PROTOCOL,
  type DidBinding, type ErrorCode, type IdentityBinding, type IdentityChain,
  type IdentityDocument, type MigrationProof, type Verification,
} from "./protocol.js";
import { ErrorCodes } from "./errors.js";
import { KeyStore } from "./crypto.js";
import { b64decode, b64encode, canonicalJsonBytes, nowRfc3339 } from "./json.js";
import { verifyDidBinding, type DidPublicKeyResolver } from "./did.js";

export const DOC_TYPE_IDENTITY = "identity";
export const DOC_TYPE_MIGRATION = "migration";
export const DOC_VERSION = 1;
export const REASONS = new Set([
  "host-migration", "key-rotation", "transport-change", "did-change",
]);

export class IdentityError extends Error {
  readonly code: string;
  readonly detail: string;

  constructor(code: string, message: string = code) {
    super(`${code}: ${message}`);
    this.name = "IdentityError";
    this.code = code;
    this.detail = message;
  }
}

const MIGRATION_INVALID = ErrorCodes.IDENTITY_MIGRATION_INVALID;

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function asRecord(value: unknown): Record<string, unknown> {
  return isObject(value) ? value : {};
}

function nowIso(): string {
  return new Date().toISOString();
}

export function docHash(doc: Record<string, unknown>): string {
  return "sha256:" + createHash("sha256").update(canonicalJsonBytes(doc)).digest("hex");
}

function verifyEd25519(publicKeyB64: unknown, signatureB64: unknown,
                       payload: Buffer): boolean {
  try {
    if (typeof publicKeyB64 !== "string" || typeof signatureB64 !== "string") {
      return false;
    }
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

// --------------------------------------------------------------------------
// IdentityDocument
// --------------------------------------------------------------------------

export interface BuildDocumentOptions {
  updatedAt?: string;
  didBinding?: DidBinding;
}

export function buildDocument(agentId: string, epoch: number, keystore: KeyStore,
                              bindings: IdentityBinding[],
                              options: BuildDocumentOptions = {}): IdentityDocument {
  if (!agentId || !Number.isInteger(epoch) || epoch < 0) {
    throw new IdentityError(MIGRATION_INVALID, "invalid agent_id/epoch");
  }
  const doc: Record<string, unknown> = {
    protocol: PROTOCOL,
    doc_type: DOC_TYPE_IDENTITY,
    version: DOC_VERSION,
    agent_id: agentId,
    epoch,
    keys: {
      signing: {
        kid: keystore.kid,
        algorithm: "Ed25519",
        public_key: b64encode(keystore.ed25519Public),
      },
      encryption: {
        kid: keystore.kid,
        algorithm: "X25519",
        public_key: b64encode(keystore.x25519Public),
      },
    },
    bindings: bindings.map((binding) => ({ ...binding })),
    updated_at: options.updatedAt ?? nowIso(),
  };
  if (options.didBinding !== undefined) {
    doc.did_binding = structuredClone(options.didBinding);
  }
  const signature = keystore.signBytes(canonicalJsonBytes(doc));
  doc.signature = {
    key_id: keystore.kid,
    algorithm: "Ed25519",
    value: b64encode(signature),
  };
  return doc as unknown as IdentityDocument;
}

export interface VerifyDocumentOptions {
  requireDidBinding?: boolean;
  expectedDid?: string;
  /** Sync did:web resolver (e.g. SnapshotDidResolver) for DID assertions. */
  resolver?: DidPublicKeyResolver;
  requireDidHostMatch?: boolean;
}

export function verifyDocument(doc: Record<string, unknown> | IdentityDocument,
                               options: VerifyDocumentOptions = {}): [boolean, string] {
  try {
    const d = asRecord(doc);
    if (d.protocol !== PROTOCOL || d.doc_type !== DOC_TYPE_IDENTITY) {
      return [false, "not an AgentLink identity document"];
    }
    if (d.version !== DOC_VERSION) {
      return [false, "unsupported identity document version"];
    }
    const epoch = d.epoch;
    if (!d.agent_id || typeof epoch !== "number" || !Number.isInteger(epoch) || epoch < 0) {
      return [false, "missing agent_id/epoch"];
    }
    const keys = asRecord(d.keys);
    const signing = asRecord(keys.signing);
    const sig = asRecord(d.signature);
    if (sig.algorithm !== "Ed25519" || sig.key_id !== signing.kid) {
      return [false, "signature key_id/algorithm mismatch"];
    }
    const body: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(d)) {
      if (key !== "signature") {
        body[key] = value;
      }
    }
    if (!verifyEd25519(signing.public_key, sig.value, canonicalJsonBytes(body))) {
      return [false, "identity document self-signature invalid"];
    }
    const db = d.did_binding;
    if (db !== undefined && db !== null) {
      const [ok, why] = verifyDidBinding(db, {
        agentId: String(d.agent_id), epoch,
        signingKeyB64: String(signing.public_key ?? ""),
        resolver: options.resolver,
        requireDidHostMatch: options.requireDidHostMatch,
      });
      if (!ok) {
        return [false, `did_binding: ${why}`];
      }
      if (options.expectedDid !== undefined &&
          (db as Record<string, unknown>).did !== options.expectedDid) {
        return [false, `did_binding: did ${String((db as Record<string, unknown>).did)} != expected ${options.expectedDid}`];
      }
    } else if (options.requireDidBinding) {
      return [false, "did_binding required but absent"];
    }
    return [true, ""];
  } catch (ex) {
    if (ex instanceof IdentityError) {
      return [false, ex.detail];
    }
    return [false, (ex as Error).message];
  }
}

// --------------------------------------------------------------------------
// MigrationProof
// --------------------------------------------------------------------------

function authPayload(agentId: string, fromEpoch: number, toEpoch: number, reason: string,
                     prevHash: string, nextHash: string, effectiveAt: string): Buffer {
  return canonicalJsonBytes({
    agent_id: agentId,
    from_epoch: fromEpoch,
    to_epoch: toEpoch,
    reason,
    prev_doc_hash: prevHash,
    next_doc_hash: nextHash,
    effective_at: effectiveAt,
  });
}

export interface BuildProofOptions {
  reason?: string;
  effectiveAt?: string;
  resolver?: DidPublicKeyResolver;
  requireDidHostMatch?: boolean;
}

export function buildProof(prevDoc: IdentityDocument | Record<string, unknown>,
                           nextDoc: IdentityDocument | Record<string, unknown>,
                           oldKeystore: KeyStore, newKeystore: KeyStore,
                           options: BuildProofOptions = {}): MigrationProof {
  const reason = options.reason ?? "host-migration";
  if (!REASONS.has(reason)) {
    throw new IdentityError(MIGRATION_INVALID, `unknown reason: ${reason}`);
  }
  const prev = asRecord(prevDoc);
  const next = asRecord(nextDoc);
  const agentId = prev.agent_id;
  if (!agentId || next.agent_id !== agentId) {
    throw new IdentityError(MIGRATION_INVALID, "agent_id mismatch in migration");
  }
  if (next.epoch !== (typeof prev.epoch === "number" ? prev.epoch : -1) + 1) {
    throw new IdentityError(MIGRATION_INVALID, "epoch must increment by 1");
  }
  if (oldKeystore.kid !== asRecord(prev.signature).key_id) {
    throw new IdentityError(MIGRATION_INVALID,
      "old keystore does not match current document signing key");
  }
  if (newKeystore.kid !== asRecord(next.signature).key_id) {
    throw new IdentityError(MIGRATION_INVALID,
      "new keystore does not match next document signing key");
  }
  for (const doc of [prev, next]) {
    const [ok, why] = verifyDocument(doc, {
      resolver: options.resolver,
      requireDidHostMatch: options.requireDidHostMatch,
    });
    if (!ok) {
      throw new IdentityError(MIGRATION_INVALID, why);
    }
  }
  const prevHash = docHash(prev);
  const nextHash = docHash(next);
  const eff = options.effectiveAt ?? nowIso();
  const payload = authPayload(
    String(agentId), Number(prev.epoch), Number(next.epoch), reason,
    prevHash, nextHash, eff);
  return {
    protocol: PROTOCOL,
    doc_type: DOC_TYPE_MIGRATION,
    version: DOC_VERSION,
    agent_id: agentId as IdentityDocument["agent_id"],
    from_epoch: Number(prev.epoch),
    to_epoch: Number(next.epoch),
    reason: reason as MigrationProof["reason"],
    prev_doc_hash: prevHash as MigrationProof["prev_doc_hash"],
    next_doc_hash: nextHash as MigrationProof["next_doc_hash"],
    next_doc: structuredClone(next) as unknown as IdentityDocument,
    old_authorization: {
      key_id: oldKeystore.kid, algorithm: "Ed25519",
      value: b64encode(oldKeystore.signBytes(payload)),
    },
    new_authorization: {
      key_id: newKeystore.kid, algorithm: "Ed25519",
      value: b64encode(newKeystore.signBytes(payload)),
    },
    effective_at: eff,
  };
}

// --------------------------------------------------------------------------
// Chain verification
// --------------------------------------------------------------------------

function invalid(message: string, epoch: number = -1,
                 code: ErrorCode = MIGRATION_INVALID): Verification {
  return { ok: false, status: "invalid", code, message, epoch };
}

function docFailureCode(why: string): ErrorCode {
  return why.startsWith("did_binding")
    ? ErrorCodes.DID_ASSERTION_INVALID : ErrorCodes.IDENTITY_MIGRATION_INVALID;
}

function verifyProof(prevDoc: Record<string, unknown>, nextDoc: Record<string, unknown>,
                     proof: Record<string, unknown>): string | null {
  if (proof.protocol !== PROTOCOL || proof.doc_type !== DOC_TYPE_MIGRATION) {
    return "not an AgentLink migration proof";
  }
  if (proof.version !== DOC_VERSION) {
    return "unsupported migration proof version";
  }
  const reason = proof.reason;
  if (typeof reason !== "string" || !REASONS.has(reason)) {
    return `unknown migration reason: ${String(reason)}`;
  }
  if (proof.agent_id !== prevDoc.agent_id || nextDoc.agent_id !== prevDoc.agent_id) {
    return "agent_id mismatch across migration";
  }
  if (proof.from_epoch !== prevDoc.epoch || proof.to_epoch !== nextDoc.epoch ||
      nextDoc.epoch !== Number(prevDoc.epoch) + 1) {
    return "epoch link is not consecutive";
  }
  const ph = docHash(prevDoc);
  const nh = docHash(nextDoc);
  if (proof.prev_doc_hash !== ph) {
    return "prev_doc_hash does not anchor the previous document";
  }
  if (proof.next_doc_hash !== nh) {
    return "next_doc_hash does not match the next document";
  }
  if ("next_doc" in proof && docHash(asRecord(proof.next_doc)) !== nh) {
    return "embedded next_doc differs from supplied document";
  }
  if (asRecord(proof.old_authorization).key_id !== asRecord(prevDoc.signature).key_id) {
    return "old_authorization key_id mismatch";
  }
  if (asRecord(proof.new_authorization).key_id !== asRecord(nextDoc.signature).key_id) {
    return "new_authorization key_id mismatch";
  }
  const effectiveAt = proof.effective_at === undefined ? "" : proof.effective_at;
  const payload = authPayload(
    String(prevDoc.agent_id), Number(prevDoc.epoch), Number(nextDoc.epoch),
    reason, ph, nh, effectiveAt as string);
  const oldPub = (asRecord(asRecord(prevDoc.keys).signing)).public_key;
  const newPub = (asRecord(asRecord(nextDoc.keys).signing)).public_key;
  if (!verifyEd25519(oldPub, asRecord(proof.old_authorization).value, payload)) {
    return "old_authorization signature invalid (old key did not authorize migration)";
  }
  if (!verifyEd25519(newPub, asRecord(proof.new_authorization).value, payload)) {
    return "new_authorization signature invalid (new key not proven)";
  }
  return null;
}

export interface VerifyChainOptions {
  knownEpoch?: number;
  seenTransitions?: Record<number, string> | Map<number, string>;
  requireDidBinding?: boolean;
  expectedDid?: string;
  resolver?: DidPublicKeyResolver;
  requireDidHostMatch?: boolean;
}

export function verifyChain(docs: Array<Record<string, unknown> | IdentityDocument>,
                            proofs: Array<Record<string, unknown> | MigrationProof>,
                            options: VerifyChainOptions = {}): Verification {
  if (!Array.isArray(docs) || docs.length === 0) {
    return invalid("empty document chain");
  }
  if (!Array.isArray(proofs) || proofs.length !== docs.length - 1) {
    return invalid("proof count must equal document count - 1");
  }
  const docList = docs.map((d) => asRecord(d));
  const proofList = proofs.map((p) => asRecord(p));
  const knownEpoch = options.knownEpoch ?? -1;
  const docOpts: VerifyDocumentOptions = {
    requireDidBinding: options.requireDidBinding ?? false,
    expectedDid: options.expectedDid,
    resolver: options.resolver,
    requireDidHostMatch: options.requireDidHostMatch,
  };
  const agentId = docList[0].agent_id;
  const [ok0, why0] = verifyDocument(docList[0], docOpts);
  if (!ok0) {
    return invalid(`genesis document: ${why0}`, -1, docFailureCode(why0));
  }
  if (docList[0].epoch !== 0) {
    return invalid("genesis document must be epoch 0");
  }
  if (!agentId) {
    return invalid("genesis document has no agent_id");
  }
  for (let i = 0; i < docList.length; i += 1) {
    const doc = docList[i];
    if (doc.epoch !== i) {
      return invalid(`document epoch ${String(doc.epoch)} out of sequence (expected ${i})`);
    }
    if (doc.agent_id !== agentId) {
      return invalid("agent_id change across chain");
    }
    const [ok, why] = verifyDocument(doc, docOpts);
    if (!ok) {
      return invalid(`document epoch ${i}: ${why}`, -1, docFailureCode(why));
    }
  }
  for (let i = 1; i < docList.length; i += 1) {
    const why = verifyProof(docList[i - 1], docList[i], proofList[i - 1]);
    if (why) {
      return invalid(`migration ${i - 1}->${i}: ${why}`);
    }
  }
  const top = docList.length - 1;
  if (top < knownEpoch) {
    return {
      ok: false, status: "stale", code: ErrorCodes.IDENTITY_EPOCH_STALE,
      message: `epoch ${top} is older than known epoch ${knownEpoch}`, epoch: top,
    };
  }
  const seen = options.seenTransitions;
  if (seen) {
    for (const proof of proofList) {
      const frm = Number(proof.from_epoch);
      const nh = proof.next_doc_hash;
      let existing: string | undefined;
      if (seen instanceof Map) {
        existing = seen.get(frm);
      } else if (Object.prototype.hasOwnProperty.call(seen, frm)) {
        existing = seen[frm];
      }
      if (existing !== undefined && existing !== nh) {
        return {
          ok: false, status: "conflict", code: ErrorCodes.IDENTITY_CONFLICT,
          message: `equivocation at from_epoch ${frm}: competing next_doc_hash`,
          epoch: top,
        };
      }
    }
  }
  return { ok: true, status: "valid", code: null, message: "", epoch: top };
}

// --------------------------------------------------------------------------
// Local store
// --------------------------------------------------------------------------

export interface MigrateOptions {
  reason?: string;
  effectiveAt?: string;
  didBinding?: DidBinding;
  resolver?: DidPublicKeyResolver;
  requireDidHostMatch?: boolean;
}

export class IdentityStore {
  readonly agentId: string;
  readonly docs: IdentityDocument[];
  readonly proofs: MigrationProof[];
  readonly path: string | null;

  constructor(agentId: string, docs: IdentityDocument[], proofs: MigrationProof[],
              path: string | null = null) {
    this.agentId = agentId;
    this.docs = docs;
    this.proofs = proofs;
    this.path = path;
  }

  static create(agentId: string, keystore: KeyStore,
                bindings?: IdentityBinding[],
                options: { path?: string; didBinding?: DidBinding } = {}): IdentityStore {
    if (keystore.agentId !== agentId) {
      throw new IdentityError(MIGRATION_INVALID, "keystore agent_id does not match");
    }
    const actualBindings = bindings ?? [{
      transport: "aweb",
      address: agentId.includes("://") ? agentId.split("://").slice(1).join("://") : agentId,
    }];
    const doc = buildDocument(agentId, 0, keystore, actualBindings,
      { didBinding: options.didBinding });
    const store = new IdentityStore(agentId, [doc], [], options.path ?? null);
    if (store.path) {
      store.save();
    }
    return store;
  }

  static load(path: string): IdentityStore {
    const raw = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
    return new IdentityStore(
      String(raw.agent_id ?? ""),
      (raw.docs ?? []) as IdentityDocument[],
      (raw.proofs ?? []) as MigrationProof[],
      path,
    );
  }

  static loadOrCreate(path: string, agentId: string, keystore: KeyStore,
                      bindings?: IdentityBinding[]): IdentityStore {
    if (existsSync(path)) {
      const store = IdentityStore.load(path);
      if (store.agentId !== agentId) {
        throw new IdentityError(MIGRATION_INVALID,
          `identity store is for ${store.agentId}`);
      }
      return store;
    }
    return IdentityStore.create(agentId, keystore, bindings, { path });
  }

  save(): void {
    if (!this.path) {
      throw new IdentityError(MIGRATION_INVALID, "store has no path");
    }
    mkdirSync(dirname(this.path), { recursive: true });
    writeFileSync(this.path, JSON.stringify({
      agent_id: this.agentId, docs: this.docs, proofs: this.proofs,
    }, null, 2) + "\n", { mode: 0o600 });
    try {
      chmodSync(this.path, 0o600);
    } catch {
      // best-effort permission tightening
    }
  }

  get current(): IdentityDocument {
    return this.docs[this.docs.length - 1];
  }

  get epoch(): number {
    return this.current.epoch;
  }

  toJSON(): IdentityChain {
    return {
      agent_id: this.agentId as IdentityChain["agent_id"],
      docs: structuredClone(this.docs),
      proofs: structuredClone(this.proofs),
    };
  }

  exportChain(): IdentityChain {
    return this.toJSON();
  }

  verify(options: VerifyChainOptions = {}): Verification {
    return verifyChain(this.docs, this.proofs, options);
  }

  migrate(oldKeystore: KeyStore, newKeystore: KeyStore,
          newBindings: IdentityBinding[], options: MigrateOptions = {}): MigrationProof {
    if (newKeystore.agentId !== this.agentId) {
      throw new IdentityError(MIGRATION_INVALID,
        "new keystore agent_id does not match");
    }
    const prev = this.current;
    const nextDoc = buildDocument(this.agentId, prev.epoch + 1, newKeystore,
      newBindings, { didBinding: options.didBinding });
    const proof = buildProof(prev, nextDoc, oldKeystore, newKeystore, {
      reason: options.reason ?? "host-migration",
      effectiveAt: options.effectiveAt,
      resolver: options.resolver,
      requireDidHostMatch: options.requireDidHostMatch,
    });
    this.docs.push(nextDoc);
    this.proofs.push(proof);
    if (this.path) {
      this.save();
    }
    return proof;
  }
}

// --------------------------------------------------------------------------
// Registry (directory + rollback/equivocation memory)
// --------------------------------------------------------------------------

export interface PublishOptions {
  requireDidBinding?: boolean;
  expectedDid?: string;
  resolver?: DidPublicKeyResolver;
  requireDidHostMatch?: boolean;
}

export class IdentityRegistry {
  readonly path: string | null;
  private chains = new Map<string, IdentityChain>();
  private knownEpoch = new Map<string, number>();
  private seen = new Map<string, Map<number, string>>();

  constructor(path?: string | null) {
    this.path = path ?? null;
    if (this.path && existsSync(this.path)) {
      const data = JSON.parse(readFileSync(this.path, "utf8")) as Record<string, unknown>;
      const chains = asRecord(data.chains);
      for (const [agentId, chain] of Object.entries(chains)) {
        this.chains.set(agentId, structuredClone(chain) as IdentityChain);
      }
      for (const [agentId, epoch] of Object.entries(asRecord(data.known_epoch))) {
        this.knownEpoch.set(agentId, Number(epoch));
      }
      for (const [agentId, transitions] of Object.entries(asRecord(data.seen))) {
        const map = new Map<number, string>();
        for (const [epoch, hash] of Object.entries(asRecord(transitions))) {
          map.set(Number(epoch), String(hash));
        }
        this.seen.set(agentId, map);
      }
    }
  }

  save(): void {
    if (!this.path) {
      throw new IdentityError(MIGRATION_INVALID, "registry has no path");
    }
    mkdirSync(dirname(this.path), { recursive: true });
    const data = {
      chains: Object.fromEntries(this.chains.entries()),
      known_epoch: Object.fromEntries(this.knownEpoch.entries()),
      seen: Object.fromEntries([...this.seen.entries()].map(([agentId, map]) => [
        agentId,
        Object.fromEntries([...map.entries()].map(([epoch, hash]) => [String(epoch), hash])),
      ])),
    };
    writeFileSync(this.path, JSON.stringify(data, null, 2) + "\n", "utf8");
  }

  publish(chain: IdentityChain | Record<string, unknown>,
          options: PublishOptions = {}): Verification {
    const record = asRecord(chain);
    const agentId = typeof record.agent_id === "string" ? record.agent_id : "";
    const docs = Array.isArray(record.docs) ? record.docs as Array<Record<string, unknown>> : [];
    const proofs = Array.isArray(record.proofs) ? record.proofs as Array<Record<string, unknown>> : [];
    const ver = verifyChain(docs, proofs, {
      knownEpoch: this.knownEpoch.get(agentId) ?? -1,
      seenTransitions: this.seen.get(agentId),
      requireDidBinding: options.requireDidBinding,
      expectedDid: options.expectedDid,
      resolver: options.resolver,
      requireDidHostMatch: options.requireDidHostMatch,
    });
    if (!ver.ok) {
      return ver;
    }
    this.chains.set(agentId, {
      agent_id: agentId as IdentityChain["agent_id"],
      docs: structuredClone(docs) as unknown as IdentityDocument[],
      proofs: structuredClone(proofs) as unknown as MigrationProof[],
    });
    this.knownEpoch.set(agentId, ver.epoch);
    let map = this.seen.get(agentId);
    if (!map) {
      map = new Map<number, string>();
      this.seen.set(agentId, map);
    }
    for (const proof of proofs) {
      map.set(Number(proof.from_epoch), String(proof.next_doc_hash));
    }
    if (this.path) {
      this.save();
    }
    return ver;
  }

  verify(agentId: string, options: PublishOptions = {}): Verification | null {
    const chain = this.chains.get(agentId);
    if (!chain) {
      return null;
    }
    return verifyChain(chain.docs, chain.proofs, {
      requireDidBinding: options.requireDidBinding,
      expectedDid: options.expectedDid,
      resolver: options.resolver,
      requireDidHostMatch: options.requireDidHostMatch,
    });
  }

  get(agentId: string): IdentityChain | null {
    const chain = this.chains.get(agentId);
    return chain ? structuredClone(chain) : null;
  }

  currentDocument(agentId: string): IdentityDocument | null {
    const chain = this.chains.get(agentId);
    return chain && chain.docs.length > 0 ? chain.docs[chain.docs.length - 1] : null;
  }

  resolveAddress(agentId: string, transport?: string): string | null {
    const doc = this.currentDocument(agentId);
    if (!doc) {
      return null;
    }
    const bindings = Array.isArray(doc.bindings) ? doc.bindings : [];
    if (transport) {
      for (const binding of bindings) {
        if (binding.transport === transport && binding.address) {
          return binding.address;
        }
      }
      return null;
    }
    for (const binding of bindings) {
      if (binding.address) {
        return binding.address;
      }
    }
    return null;
  }
}

export { nowRfc3339 };
