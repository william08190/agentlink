/**
 * Keystore + §7 Ed25519 envelope signing (mirrors Python agentlink/crypto.py).
 *
 * Zero runtime dependencies: uses node:crypto with raw-seed PKCS8/SPKI DER
 * prefixes and JWK for public key extraction. Key files are byte-compatible
 * with the Python SDK (KeyStoreFile JSON, standard base64 raw keys).
 */
import {
  createHash, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync,
  sign as cryptoSign, verify as cryptoVerify, type KeyObject,
} from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { KeyBundle, KeystoreFile, Signature } from "./protocol.js";
import { b64decode, b64encode, canonicalJson, nowRfc3339 } from "./json.js";

export const SIGNATURE_ALGORITHM = "Ed25519" as const;

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");

function rawPublic(key: KeyObject): Buffer {
  const jwk = key.export({ format: "jwk" }) as { x?: string };
  if (typeof jwk.x !== "string") {
    throw new Error("key has no public component");
  }
  return Buffer.from(jwk.x, "base64url");
}

function rawPrivate(key: KeyObject): Buffer {
  const jwk = key.export({ format: "jwk" }) as { d?: string };
  if (typeof jwk.d !== "string") {
    throw new Error("key has no private component");
  }
  return Buffer.from(jwk.d, "base64url");
}

function edPrivateFromSeed(seed: Buffer): KeyObject {
  if (seed.length !== 32) {
    throw new Error("Ed25519 seed must be 32 bytes");
  }
  return createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: "der", type: "pkcs8",
  });
}

function xPrivateFromSeed(seed: Buffer): KeyObject {
  if (seed.length !== 32) {
    throw new Error("X25519 seed must be 32 bytes");
  }
  return createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, seed]),
    format: "der", type: "pkcs8",
  });
}

function publicFromRaw(raw: Buffer): KeyObject {
  const jwk = raw.length === 32
    ? { kty: "OKP", crv: "Ed25519", x: raw.toString("base64url") }
    : { invalid: true };
  return createPublicKey({ key: jwk as never, format: "jwk" });
}

export function kidForPublicKey(ed25519Public: Buffer): string {
  return "al-key-" + createHash("sha256").update(ed25519Public).digest("hex").slice(0, 16);
}

export class KeyStore {
  readonly agentId: string;
  readonly kid: string;
  readonly ed25519Public: Buffer;
  readonly x25519Public: Buffer;
  private readonly ed25519Private: KeyObject;
  private readonly x25519Private: KeyObject;

  private constructor(agentId: string, edSeed: Buffer, xSeed: Buffer) {
    if (!agentId) {
      throw new Error("agentId is required");
    }
    this.agentId = agentId;
    this.ed25519Private = edPrivateFromSeed(edSeed);
    this.x25519Private = xPrivateFromSeed(xSeed);
    this.ed25519Public = rawPublic(createPublicKey(this.ed25519Private));
    this.x25519Public = rawPublic(createPublicKey(this.x25519Private));
    this.kid = kidForPublicKey(this.ed25519Public);
  }

  /** Generate a fresh Ed25519 + X25519 keypair set. */
  static generate(agentId: string): KeyStore {
    const ed = generateKeyPairSync("ed25519");
    const x = generateKeyPairSync("x25519");
    const edSeed = rawPrivate(ed.privateKey);
    const xSeed = rawPrivate(x.privateKey);
    return new KeyStore(agentId, edSeed, xSeed);
  }

  /** Deterministic construction from raw 32-byte seeds (tests / vectors). */
  static fromSeeds(agentId: string, ed25519Seed: Buffer, x25519Seed: Buffer): KeyStore {
    return new KeyStore(agentId, Buffer.from(ed25519Seed), Buffer.from(x25519Seed));
  }

  /** Load from a Python-compatible keystore JSON file, or create it (mode 0600). */
  static loadOrCreate(path: string, agentId: string): KeyStore {
    if (existsSync(path)) {
      const raw = JSON.parse(readFileSync(path, "utf8")) as KeystoreFile;
      if (raw.agent_id !== agentId) {
        throw new Error(`keystore belongs to ${raw.agent_id}, not ${agentId}`);
      }
      const edSeed = b64decode(raw.ed25519_private);
      const xSeed = b64decode(raw.x25519_private);
      const store = new KeyStore(agentId, edSeed, xSeed);
      if (b64encode(store.ed25519Public) !== raw.ed25519_public ||
          b64encode(store.x25519Public) !== raw.x25519_public) {
        throw new Error("keystore public keys do not match private keys");
      }
      if (store.kid !== raw.kid) {
        throw new Error("keystore kid does not match ed25519 public key");
      }
      return store;
    }
    const store = KeyStore.generate(agentId);
    store.save(path);
    return store;
  }

  static fromFile(path: string): KeyStore {
    const raw = JSON.parse(readFileSync(path, "utf8")) as KeystoreFile;
    return KeyStore.loadOrCreate(path, raw.agent_id);
  }

  toJSON(): KeystoreFile {
    return {
      agent_id: this.agentId as KeystoreFile["agent_id"],
      kid: this.kid,
      created_at: nowRfc3339(),
      x25519_private: b64encode(rawPrivate(this.x25519Private)),
      x25519_public: b64encode(this.x25519Public),
      ed25519_private: b64encode(rawPrivate(this.ed25519Private)),
      ed25519_public: b64encode(this.ed25519Public),
    };
  }

  save(path: string): void {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, JSON.stringify(this.toJSON(), null, 2) + "\n", { mode: 0o600 });
    try {
      chmodSync(path, 0o600);
    } catch {
      // best-effort permission tightening
    }
  }

  publicBundle(): KeyBundle {
    return {
      agent_id: this.agentId as KeyBundle["agent_id"],
      kid: this.kid,
      x25519_public: b64encode(this.x25519Public),
      ed25519_public: b64encode(this.ed25519Public),
    };
  }

  /** Sign arbitrary bytes with the Ed25519 private key. */
  signBytes(payload: Buffer | string): Buffer {
    const data = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
    return cryptoSign(null, data, this.ed25519Private);
  }

  /** X25519 ECDH with a peer's 32-byte raw public key. */
  x25519Exchange(peerPublicRaw: Buffer): Buffer {
    if (peerPublicRaw.length !== 32) {
      throw new Error("X25519 public key must be 32 bytes");
    }
    const peer = createPublicKey({
      key: {
        kty: "OKP", crv: "X25519",
        x: peerPublicRaw.toString("base64url"),
      },
      format: "jwk",
    });
    return diffieHellman({ privateKey: this.x25519Private, publicKey: peer });
  }
}

/** §7 `signed_payload`: canonical JSON of the object without `signature`. */
export function signedPayloadFor(payload: Record<string, unknown>): string {
  const body: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(payload)) {
    if (key !== "signature") {
      body[key] = value;
    }
  }
  return canonicalJson(body);
}

/** Return a copy of `envelope` carrying a §7 Signature (signed_payload intact). */
export function signEnvelope<T extends Record<string, unknown>>(
  envelope: T, keystore: KeyStore,
): T & { signature: Signature } {
  const payload = signedPayloadFor(envelope);
  const signature: Signature = {
    signed_payload: payload,
    value: b64encode(keystore.signBytes(payload)),
    key_id: keystore.kid,
    algorithm: SIGNATURE_ALGORITHM,
  };
  const out: Record<string, unknown> = { ...envelope };
  out.signature = signature;
  return out as T & { signature: Signature };
}

/** Verify a §7 Signature against an Ed25519 public key (base64 raw 32 bytes). */
export function verifyEnvelopeSignature(
  envelope: Record<string, unknown>,
  publicKeyB64: string,
  options: { keyId?: string } = {},
): { ok: boolean; reason: string } {
  const sig = envelope.signature as Partial<Signature> | undefined;
  if (!sig || typeof sig !== "object") {
    return { ok: false, reason: "missing signature" };
  }
  if (sig.algorithm !== SIGNATURE_ALGORITHM) {
    return { ok: false, reason: `unsupported signature algorithm: ${String(sig.algorithm)}` };
  }
  if (options.keyId !== undefined && sig.key_id !== options.keyId) {
    return { ok: false, reason: "signature key_id does not match signer key" };
  }
  const payload = sig.signed_payload;
  if (typeof payload !== "string" || payload !== signedPayloadFor(envelope)) {
    return { ok: false, reason: "signed_payload does not match canonical envelope" };
  }
  try {
    if (typeof sig.value !== "string" || typeof sig.key_id !== "string" || !sig.key_id) {
      return { ok: false, reason: "signature verification failed" };
    }
    const raw = b64decode(publicKeyB64);
    if (raw.length !== 32) {
      return { ok: false, reason: "signature verification failed" };
    }
    const pub = publicFromRaw(raw);
    const valid = cryptoVerify(null, Buffer.from(payload, "utf8"), pub,
      b64decode(sig.value));
    return valid ? { ok: true, reason: "" } : { ok: false, reason: "signature verification failed" };
  } catch {
    return { ok: false, reason: "signature verification failed" };
  }
}

/** Sign a receipt with the same §7 Signature shape (receipt minus signature). */
export function signReceipt<T extends Record<string, unknown>>(
  receipt: T, keystore: KeyStore,
): T & { signature: Signature } {
  return signEnvelope(receipt, keystore);
}

