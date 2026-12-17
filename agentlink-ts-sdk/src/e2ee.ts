/**
 * Application-layer E2EE (SPEC v1 §11), wire-compatible with Python SDK:
 * al-e2ee-v1.x25519-hkdf-sha256-aes256gcm-ed25519
 *
 * X25519 ephemeral ECDH -> HKDF-SHA256 bound to both identities -> AES-256-GCM
 * with AAD over the routing header. The §7 Ed25519 app signature lives INSIDE
 * the ciphertext. Fail closed: no silent plaintext downgrade.
 */
import {
  createCipheriv, createDecipheriv, createPublicKey, diffieHellman,
  generateKeyPairSync, hkdfSync, randomBytes, verify as cryptoVerify,
} from "node:crypto";
import {
  CRYPTO_TAG, E2EE_SUITE,
  type CryptoEnvelope, type CryptoInfo, type Envelope, type KeyBundle,
} from "./protocol.js";
import { ErrorCodes } from "./errors.js";
import { KeyStore, signEnvelope, verifyEnvelopeSignature } from "./crypto.js";
import {
  b64decode, b64encode, canonicalJson, canonicalJsonBytes,
} from "./json.js";

export { CRYPTO_TAG, E2EE_SUITE };
export const HKDF_INFO = Buffer.from("agentlink-e2ee-v1", "utf8");
export const AAD_FIELDS = [
  "protocol", "crypto", "from", "to", "kid", "ephemeral_pub", "nonce", "suite",
] as const;

export class CryptoError extends Error {
  readonly code: string;
  readonly detail: string;

  constructor(code: string, message: string = code) {
    super(`${code}: ${message}`);
    this.name = "CryptoError";
    this.code = code;
    this.detail = message;
  }
}

function decodeField(value: unknown, field: string): Buffer {
  try {
    if (typeof value !== "string") {
      throw new Error("not a string");
    }
    return b64decode(value);
  } catch (ex) {
    throw new CryptoError(ErrorCodes.DECRYPT_FAILED, `invalid base64 in ${field}`);
  }
}

function deriveKey(shared: Buffer, epk: Buffer, recipientPub: Buffer,
                   sender: string, recipient: string): Buffer {
  const salt = Buffer.concat([epk, recipientPub]);
  const info = Buffer.concat([
    HKDF_INFO, canonicalJsonBytes({ from: sender, to: recipient }),
  ]);
  return Buffer.from(hkdfSync("sha256", shared, salt, info, 32));
}

function aadFor(env: Record<string, unknown>): Buffer {
  const picked: Record<string, unknown> = {};
  for (const field of AAD_FIELDS) {
    if (typeof env[field] !== "string") {
      throw new CryptoError(ErrorCodes.DECRYPT_FAILED,
        `AEAD authentication failed (tampered header or ciphertext)`);
    }
    picked[field] = env[field];
  }
  return canonicalJsonBytes(picked);
}

function encryptGcm(key: Buffer, nonce: Buffer, plaintext: Buffer, aad: Buffer): Buffer {
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([ciphertext, cipher.getAuthTag()]);
}

function decryptGcm(key: Buffer, nonce: Buffer, data: Buffer, aad: Buffer): Buffer {
  if (data.length < 16) {
    throw new Error("ciphertext too short");
  }
  const ciphertext = data.subarray(0, data.length - 16);
  const tag = data.subarray(data.length - 16);
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

/** Wrap a plaintext §3 envelope into a §11 CryptoEnvelope. */
export function seal(envelope: Envelope | Record<string, unknown>,
                     sender: KeyStore, recipientBundle: KeyBundle): CryptoEnvelope {
  const recipientId = recipientBundle.agent_id;
  const recipientPub = decodeField(recipientBundle.x25519_public, "recipient x25519_public");
  if (recipientPub.length !== 32) {
    throw new CryptoError(ErrorCodes.DECRYPT_FAILED, "recipient x25519_public must be 32 bytes");
  }
  const ephemeral = generateKeyPairSync("x25519");
  const ephJwk = ephemeral.publicKey.export({ format: "jwk" }) as { x?: string };
  if (!ephJwk.x) {
    throw new CryptoError(ErrorCodes.DECRYPT_FAILED, "ephemeral key export failed");
  }
  const epk = Buffer.from(ephJwk.x, "base64url");
  let shared: Buffer;
  try {
    const peer = createPublicKey({
      key: {
        kty: "OKP", crv: "X25519",
        x: recipientPub.toString("base64url"),
      },
      format: "jwk",
    });
    shared = diffieHellman({
      privateKey: ephemeral.privateKey as unknown as import("node:crypto").KeyObject,
      publicKey: peer,
    });
  } catch (ex) {
    throw new CryptoError(ErrorCodes.DECRYPT_FAILED, "key agreement failed");
  }
  const key = deriveKey(shared, epk, recipientPub, sender.agentId, recipientId);

  const envRecord = envelope as Record<string, unknown>;
  const appSignature = signEnvelope(envRecord, sender).signature;
  const inner = { envelope: envRecord, app_signature: appSignature };
  const nonce = randomBytes(12);
  const header: Record<string, string> = {
    protocol: "agentlink",
    crypto: CRYPTO_TAG,
    from: sender.agentId,
    to: recipientId,
    kid: sender.kid,
    ephemeral_pub: b64encode(epk),
    nonce: b64encode(nonce),
    suite: E2EE_SUITE,
  };
  const ciphertext = encryptGcm(key, nonce, canonicalJsonBytes(inner), aadFor(header));
  return {
    ...header,
    ciphertext: b64encode(ciphertext),
  } as unknown as CryptoEnvelope;
}

/** Serialize a CryptoEnvelope body (canonical compact JSON, sorted keys). */
export function cryptoEnvelopeToBody(env: CryptoEnvelope | Record<string, unknown>): string {
  return canonicalJson(env);
}

/** Cheap check used by the node before deciding how to parse a transport body. */
export function isCryptoEnvelope(body: string): boolean {
  try {
    const parsed: unknown = JSON.parse(body);
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) &&
      (parsed as Record<string, unknown>).crypto === CRYPTO_TAG;
  } catch {
    return false;
  }
}

export class PeerKeyRing {
  private readonly bundles = new Map<string, KeyBundle>();

  constructor(bundles?: Record<string, KeyBundle> | Iterable<KeyBundle>) {
    if (bundles && typeof (bundles as Iterable<KeyBundle>)[Symbol.iterator] === "function") {
      for (const bundle of bundles as Iterable<KeyBundle>) {
        this.add(bundle);
      }
    } else if (bundles) {
      for (const bundle of Object.values(bundles as Record<string, KeyBundle>)) {
        this.add(bundle);
      }
    }
  }

  static load(path: string): PeerKeyRing {
    if (!requireExists(path)) {
      return new PeerKeyRing();
    }
    // lazy import to keep top-level imports tidy
    const data = JSON.parse(requireReadFile(path)) as unknown;
    if (data && typeof data === "object" && !Array.isArray(data)) {
      const record = data as Record<string, unknown>;
      const peers = (record.peers && typeof record.peers === "object"
        ? record.peers : record) as Record<string, KeyBundle>;
      return new PeerKeyRing(peers);
    }
    return new PeerKeyRing();
  }

  save(path: string): void {
    requireMkdir(path);
    requireWriteFile(path, JSON.stringify(
      { peers: Object.fromEntries(this.bundles.entries()) }, null, 2));
  }

  add(bundle: KeyBundle): void {
    if (!bundle || typeof bundle.agent_id !== "string") {
      throw new Error("peer bundle requires agent_id");
    }
    this.bundles.set(bundle.agent_id, { ...bundle });
  }

  get(agentId: string): KeyBundle | undefined {
    const found = this.bundles.get(agentId);
    return found ? { ...found } : undefined;
  }

  /** Populate a peer bundle from a SPEC §12 IdentityDocument. */
  addIdentityDoc(doc: Record<string, unknown>): void {
    const keys = (doc.keys ?? {}) as Record<string, Record<string, unknown>>;
    const signing = keys.signing ?? {};
    const encryption = keys.encryption ?? {};
    this.add({
      agent_id: doc.agent_id as KeyBundle["agent_id"],
      kid: String(signing.kid ?? ""),
      ed25519_public: String(signing.public_key ?? ""),
      x25519_public: String(encryption.public_key ?? ""),
    });
  }

  static fromIdentityDoc(doc: Record<string, unknown>): PeerKeyRing {
    const ring = new PeerKeyRing();
    ring.addIdentityDoc(doc);
    return ring;
  }

  get size(): number {
    return this.bundles.size;
  }
}

// tiny fs helpers (kept here to avoid extra imports in callers)
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

function requireExists(path: string): boolean {
  return existsSync(path);
}

function requireReadFile(path: string): string {
  return readFileSync(path, "utf8");
}

function requireMkdir(path: string): void {
  mkdirSync(dirname(path), { recursive: true });
}

function requireWriteFile(path: string, content: string): void {
  writeFileSync(path, content + "\n", "utf8");
}

/**
 * Open a CryptoEnvelope; returns plaintext envelope + crypto info.
 * Throws CryptoError with a structured protocol error code on any failure.
 */
export function openCrypto(body: string | CryptoEnvelope | Record<string, unknown>,
                          recipient: KeyStore,
                          peers: PeerKeyRing): { envelope: Record<string, unknown>; info: CryptoInfo } {
  let env: Record<string, unknown>;
  if (typeof body === "string") {
    try {
      const parsed: unknown = JSON.parse(body);
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("not an object");
      }
      env = parsed as Record<string, unknown>;
    } catch {
      throw new CryptoError(ErrorCodes.INVALID_ENVELOPE, "not an AgentLink crypto envelope");
    }
  } else {
    env = { ...body } as Record<string, unknown>;
  }
  if (env.crypto !== CRYPTO_TAG || env.protocol !== "agentlink") {
    throw new CryptoError(ErrorCodes.INVALID_ENVELOPE, "not an AgentLink crypto envelope");
  }
  if (env.suite !== E2EE_SUITE) {
    throw new CryptoError(ErrorCodes.PROTOCOL_UNSUPPORTED, `unsupported suite: ${String(env.suite)}`);
  }
  if (env.to !== recipient.agentId) {
    throw new CryptoError(ErrorCodes.DECRYPT_FAILED, "envelope not addressed to this agent");
  }

  const senderId = typeof env.from === "string" ? env.from : "";
  const epk = decodeField(env.ephemeral_pub, "ephemeral_pub");
  const nonce = decodeField(env.nonce, "nonce");
  if (nonce.length !== 12) {
    throw new CryptoError(ErrorCodes.DECRYPT_FAILED, "nonce must be 12 bytes");
  }

  let key: Buffer;
  try {
    const shared = recipient.x25519Exchange(epk);
    key = deriveKey(shared, epk, recipient.x25519Public, senderId, recipient.agentId);
  } catch (ex) {
    if (ex instanceof CryptoError) {
      throw ex;
    }
    throw new CryptoError(ErrorCodes.DECRYPT_FAILED,
      "invalid ephemeral public key / key derivation failed");
  }

  let inner: Record<string, unknown>;
  try {
    const ciphertext = decodeField(env.ciphertext, "ciphertext");
    const aad = aadFor(env);
    const plaintext = decryptGcm(key, nonce, ciphertext, aad);
    const parsed: unknown = JSON.parse(plaintext.toString("utf8"));
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("inner payload is not an object");
    }
    inner = parsed as Record<string, unknown>;
  } catch (ex) {
    if (ex instanceof CryptoError && ex.detail.startsWith("invalid base64")) {
      throw ex;
    }
    throw new CryptoError(ErrorCodes.DECRYPT_FAILED,
      "AEAD authentication failed (tampered header or ciphertext)");
  }

  const envelope = inner.envelope;
  if (envelope === null || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new CryptoError(ErrorCodes.INVALID_ENVELOPE, "decrypted inner payload has no envelope");
  }
  const envelopeRecord = envelope as Record<string, unknown>;

  const bundle = peers.get(senderId);
  if (!bundle) {
    throw new CryptoError(ErrorCodes.UNTRUSTED_SENDER, `no public key bundle for ${senderId}`);
  }

  const appSig = inner.app_signature;
  if (appSig !== null && typeof appSig === "object" && !Array.isArray(appSig)) {
    const probe: Record<string, unknown> = { ...envelopeRecord, signature: appSig };
    const check = bundle.kid
      ? verifyEnvelopeSignature(probe, bundle.ed25519_public, { keyId: bundle.kid })
      : verifyEnvelopeSignature(probe, bundle.ed25519_public);
    if (!check.ok) {
      throw new CryptoError(ErrorCodes.UNTRUSTED_SENDER,
        `application signature invalid: ${check.reason}`);
    }
  } else if (typeof appSig === "string") {
    try {
      const pubRaw = b64decode(bundle.ed25519_public);
      if (pubRaw.length !== 32) {
        throw new Error("bad public key length");
      }
      const pub = createPublicKey({
        key: { kty: "OKP", crv: "Ed25519", x: pubRaw.toString("base64url") },
        format: "jwk",
      });
      const ok = cryptoVerify(null, canonicalJsonBytes(envelopeRecord), pub, b64decode(appSig));
      if (!ok) {
        throw new Error("bad signature");
      }
    } catch {
      throw new CryptoError(ErrorCodes.UNTRUSTED_SENDER,
        "application signature invalid or signer mismatch");
    }
  } else {
    throw new CryptoError(ErrorCodes.UNTRUSTED_SENDER, "missing application signature");
  }

  const info: CryptoInfo = {
    crypto: CRYPTO_TAG,
    suite: E2EE_SUITE,
    kid: bundle.kid,
    from: senderId as CryptoInfo["from"],
    to: recipient.agentId as CryptoInfo["to"],
    app_signature_verified: true,
    plaintext_visible_to_transport: false,
  };
  return { envelope: envelopeRecord, info };
}

/** The single object AgentLinkNode needs to enable E2EE. */
export class CryptoContext {
  readonly keystore: KeyStore;
  peerRing: PeerKeyRing;

  constructor(keystore: KeyStore, peerRing: PeerKeyRing) {
    this.keystore = keystore;
    this.peerRing = peerRing;
  }

  get agentId(): string {
    return this.keystore.agentId;
  }

  /** Serialize a §3 envelope into a §11 CryptoEnvelope body; fail closed. */
  sealEnvelope(envelope: Envelope | Record<string, unknown>, recipientId: string): string {
    const bundle = this.peerRing.get(recipientId);
    if (!bundle) {
      throw new CryptoError(ErrorCodes.KEY_NOT_FOUND,
        `no x25519 public key for ${recipientId}; refusing to send plaintext`);
    }
    return cryptoEnvelopeToBody(seal(envelope, this.keystore, bundle));
  }

  openEnvelope(body: string): { envelope: Record<string, unknown>; info: CryptoInfo } {
    return openCrypto(body, this.keystore, this.peerRing);
  }
}

