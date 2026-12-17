/**
 * DID public-key assertion binding (SPEC §12.5): did:key + did:web.
 * Mirrors Python agentlink/did.py for URL derivation, DID-document key
 * selection, snapshot resolver (offline), and live HTTPS resolver + cache.
 */
import {
  X509Certificate, createHash, createPublicKey, verify as cryptoVerify,
} from "node:crypto";
import { request as httpsRequest } from "node:https";
import * as nodeTls from "node:tls";
import type { PeerCertificate } from "node:tls";
import type { DidBinding } from "./protocol.js";
import { ErrorCodes } from "./errors.js";
import { KeyStore } from "./crypto.js";
import {
  b64decode, b64encode, canonicalJson, canonicalJsonBytes, canonicalSha256,
} from "./json.js";

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ED25519_PUB_PREFIX = Buffer.from([0xed, 0x01]);
const DID_WEB_PREFIX = "did:web:";
const HOST_LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const FRAGMENT_RE = /^[A-Za-z0-9._:-]+$/;
const BAD_PCT_RE = /%(?![0-9A-Fa-f]{2})/;
const ED25519_VM_TYPES = new Set([
  "Ed25519VerificationKey2020", "Ed25519VerificationKey2018",
  "Multikey", "JsonWebKey2020",
]);

export const DEFAULT_DOC_MAX_BYTES = 262144;
export const DEFAULT_FETCH_TIMEOUT_MS = 5000;
export const DEFAULT_CACHE_TTL_MS = 300000;

export class DidResolutionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DidResolutionError";
  }
}

export function b58encode(data: Buffer): string {
  let n = BigInt("0x" + (data.length ? data.toString("hex") : "0"));
  let out = "";
  while (n > 0n) {
    const rem = Number(n % 58n);
    n = n / 58n;
    out = B58[rem] + out;
  }
  for (const byte of data) {
    if (byte === 0) {
      out = "1" + out;
    } else {
      break;
    }
  }
  return out;
}

export function b58decode(text: string): Buffer {
  if (typeof text !== "string") {
    throw new Error("base58 value must be a string");
  }
  let n = 0n;
  for (const ch of text) {
    const idx = B58.indexOf(ch);
    if (idx < 0) {
      throw new Error(`invalid base58 character: ${JSON.stringify(ch)}`);
    }
    n = n * 58n + BigInt(idx);
  }
  let hex = n === 0n ? "" : n.toString(16);
  if (hex.length % 2 === 1) {
    hex = "0" + hex;
  }
  const raw = n === 0n ? Buffer.alloc(0) : Buffer.from(hex, "hex");
  let pad = 0;
  for (const ch of text) {
    if (ch === "1") {
      pad += 1;
    } else {
      break;
    }
  }
  return Buffer.concat([Buffer.alloc(pad), raw]);
}

export function didKeyFromPublic(publicRaw: Buffer): string {
  if (publicRaw.length !== 32) {
    throw new Error("ed25519 public key must be 32 bytes");
  }
  return "did:key:z" + b58encode(Buffer.concat([ED25519_PUB_PREFIX, publicRaw]));
}

export function ed25519PublicFromDidKey(did: string): Buffer {
  if (typeof did !== "string" || !did.startsWith("did:key:z")) {
    throw new Error("only base58btc did:key is supported");
  }
  const raw = b58decode(did.slice("did:key:".length + 1));
  if (raw.length !== 34 || !raw.subarray(0, 2).equals(ED25519_PUB_PREFIX)) {
    throw new Error("not an Ed25519 did:key (multicodec prefix mismatch)");
  }
  return raw.subarray(2);
}

export function didKeyOfKeystore(keystore: KeyStore): string {
  return didKeyFromPublic(keystore.ed25519Public);
}

function bindingPayload(agentId: string, epoch: number,
                        signingKeyB64: string, did: string): Record<string, unknown> {
  return { agent_id: agentId, epoch, signing_key: signingKeyB64, did };
}

// --------------------------------------------------------------------------
// did:web URL derivation
// --------------------------------------------------------------------------

function splitDidWeb(did: unknown): [string, string | null] {
  if (typeof did !== "string" || !did.startsWith(DID_WEB_PREFIX)) {
    throw new DidResolutionError("not a did:web DID");
  }
  const hash = did.indexOf("#");
  const base = hash >= 0 ? did.slice(0, hash) : did;
  const frag = hash >= 0 ? did.slice(hash + 1) : null;
  if (base.length <= DID_WEB_PREFIX.length) {
    throw new DidResolutionError("did:web missing method-specific identifier");
  }
  if (!/^[\x00-\x7f]*$/.test(base) || /[ \t\r\n?/\\@]/.test(base)) {
    throw new DidResolutionError("did:web contains forbidden characters");
  }
  if (hash >= 0 && (!frag || !FRAGMENT_RE.test(frag))) {
    throw new DidResolutionError("did:web fragment is malformed");
  }
  return [base, frag];
}

function pctDecode(text: string): string {
  if (BAD_PCT_RE.test(text)) {
    throw new DidResolutionError(`malformed percent-encoding in did:web: ${JSON.stringify(text)}`);
  }
  let dec: string;
  try {
    dec = decodeURIComponent(text);
  } catch {
    throw new DidResolutionError(`malformed percent-encoding in did:web: ${JSON.stringify(text)}`);
  }
  if (/[^\x00-\x7f]/.test(dec)) {
    throw new DidResolutionError("did:web must be ASCII after percent-decoding");
  }
  return dec;
}

function validateWebHost(hostRaw: unknown): string {
  if (typeof hostRaw !== "string" || hostRaw.length === 0 || hostRaw.length > 260) {
    throw new DidResolutionError("did:web host is empty or too long");
  }
  if (!/^[\x00-\x7f]*$/.test(hostRaw) || /[/\\@?# \t\r\n%]/.test(hostRaw)) {
    throw new DidResolutionError("did:web host contains forbidden characters");
  }
  let host = hostRaw;
  let portText: string | null = null;
  if (hostRaw.includes(":")) {
    if (hostRaw.split(":").length !== 2) {
      throw new DidResolutionError("did:web host must be host or host%3Aport");
    }
    const idx = hostRaw.indexOf(":");
    host = hostRaw.slice(0, idx);
    portText = hostRaw.slice(idx + 1);
    if (!/^\d+$/.test(portText) || Number(portText) < 1 || Number(portText) > 65535) {
      throw new DidResolutionError("did:web port is invalid");
    }
  }
  host = host.toLowerCase();
  if (!host || host.length > 253 || host.startsWith(".") || host.endsWith(".")) {
    throw new DidResolutionError("did:web host is invalid");
  }
  const labels = host.split(".");
  if (labels.some((label) => label.length > 63 || !HOST_LABEL_RE.test(label))) {
    throw new DidResolutionError("did:web host is invalid");
  }
  return portText !== null ? `${host}:${Number(portText)}` : host;
}

function didWebHostport(baseDid: string): string {
  const msid = baseDid.slice(DID_WEB_PREFIX.length);
  const first = msid.split(":")[0];
  return validateWebHost(pctDecode(first));
}

function normalizeHost(hostport: string): string {
  let value = hostport.trim().toLowerCase();
  if (value.endsWith(":443")) {
    value = value.slice(0, -4);
  }
  return value;
}

// --------------------------------------------------------------------------
// did:web trust anchors
// --------------------------------------------------------------------------

/**
 * Validate and normalize a did:web trust-anchor domain whitelist. Entries are
 * bare lowercase hostnames (exact or parent domain covering subdomains).
 * Invalid entries are rejected instead of silently ignored.
 */
export function normalizeAllowedDomains(domains: string[]): string[] {
  if (!Array.isArray(domains)) {
    throw new DidResolutionError("allowedDomains must be an array of domain names");
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of domains) {
    if (typeof raw !== "string") {
      throw new DidResolutionError("allowedDomains entries must be strings");
    }
    const domain = raw.trim().toLowerCase().replace(/\.+$/, "");
    if (!domain || domain.length > 253 || domain.startsWith(".") || domain.startsWith("-") ||
        domain.endsWith("-") || domain.includes("..") || /[^a-z0-9.-]/.test(domain)) {
      throw new DidResolutionError(`invalid allowed domain: ${JSON.stringify(raw)}`);
    }
    const labels = domain.split(".");
    if (labels.some((label) => label.length > 63 ||
        !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label))) {
      throw new DidResolutionError(`invalid allowed domain: ${JSON.stringify(raw)}`);
    }
    if (!seen.has(domain)) {
      seen.add(domain);
      out.push(domain);
    }
  }
  if (out.length === 0) {
    throw new DidResolutionError("allowedDomains must not be empty when provided");
  }
  return out;
}

/**
 * Normalized authority (`host` or `host:port`, default port 443 omitted) of a
 * did:web DID. Same representation as used for `require_did_host_match`.
 */
export function didWebHost(did: string): string {
  const [base] = splitDidWeb(did);
  return normalizeHost(didWebHostport(base));
}

/** Lowercase hostname (port stripped) of a did:web DID for domain whitelists. */
export function didWebHostname(did: string): string {
  const host = didWebHost(did);
  return host.includes(":") ? host.slice(0, host.indexOf(":")) : host;
}

/** True when `hostname` equals or is a subdomain of any whitelisted domain. */
export function allowedDomainMatchesHost(hostname: string, domains: string[]): boolean {
  const host = hostname.trim().toLowerCase();
  return domains.some((domain) => host === domain || host.endsWith("." + domain));
}

export interface DidWebTrustAnchorOptions {
  /** Domain whitelist (exact hostname or parent domain / subdomains). */
  allowedDomains?: string[];
  /** Per-agent pinned DID (exact string match, including any #fragment). */
  expectedDids?: Record<string, string>;
  /** Treat the agent_id domain (agentlink://<domain>/...) as an anchor. */
  requireDidHostMatch?: boolean;
}

export interface DidWebAnchorDecision {
  anchored: boolean;
  via: "expected_did" | "allowed_domain" | "host_match" | null;
  detail: string;
}

/**
 * Decide whether a did:web assertion is covered by a configured trust anchor:
 * an exact expectedDids pin, a whitelisted DID host domain, or the agent_id
 * domain when requireDidHostMatch is enabled. Never touches the network.
 */
export function matchDidWebTrustAnchor(
  did: string,
  agentId: string,
  options: DidWebTrustAnchorOptions = {},
): DidWebAnchorDecision {
  const domains = options.allowedDomains === undefined
    ? [] : normalizeAllowedDomains(options.allowedDomains);
  let host: string;
  let hostname: string;
  try {
    didWebUrl(did); // full URL/path syntax + injection validation
    host = didWebHost(did);
    hostname = host.includes(":") ? host.slice(0, host.indexOf(":")) : host;
  } catch (ex) {
    return {
      anchored: false, via: null,
      detail: `invalid did:web ${JSON.stringify(did)}: ${(ex as Error).message}`,
    };
  }
  const pin = options.expectedDids?.[agentId];
  if (pin !== undefined && pin === did) {
    return { anchored: true, via: "expected_did", detail: `pinned by expectedDids[${agentId}]` };
  }
  if (domains.length > 0 && allowedDomainMatchesHost(hostname, domains)) {
    return {
      anchored: true, via: "allowed_domain",
      detail: `host ${hostname} is under allowedDomains`,
    };
  }
  if (options.requireDidHostMatch) {
    const expected = agentDomain(agentId);
    if (expected && host === expected) {
      return {
        anchored: true, via: "host_match",
        detail: `host ${host} matches agent_id domain`,
      };
    }
  }
  const configured: string[] = [];
  if (pin !== undefined) {
    configured.push(`expectedDids[${agentId}]=${pin}`);
  }
  if (domains.length > 0) {
    configured.push(`allowedDomains=[${domains.join(", ")}]`);
  }
  if (options.requireDidHostMatch) {
    configured.push("requireDidHostMatch");
  }
  return {
    anchored: false, via: null,
    detail: `did:web ${JSON.stringify(did)} for ${agentId} is not covered by any trust anchor`
      + (configured.length > 0
        ? ` (configured: ${configured.join("; ")})` : " (no anchors configured)"),
  };
}

/** Raised when did:web evidence is not covered by the configured trust anchors. */
export class DidWebTrustAnchorError extends DidResolutionError {
  readonly dids: string[];

  constructor(message: string, dids: string[]) {
    super(message);
    this.name = "DidWebTrustAnchorError";
    this.dids = dids;
  }
}

export interface DidWebAssertion {
  agentId: string;
  did: string;
}

/**
 * List unique did:web bindings asserted across every document (epoch) of the
 * given chains. DID keys are self-certifying and not listed.
 */
export function listDidWebAssertions(
  chains: Array<Record<string, unknown>>,
): DidWebAssertion[] {
  const seen = new Set<string>();
  const out: DidWebAssertion[] = [];
  for (const chain of chains) {
    const agentId = typeof chain.agent_id === "string" ? chain.agent_id : "";
    const docs = Array.isArray(chain.docs) ? chain.docs : [];
    for (const doc of docs) {
      if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
        continue;
      }
      const binding = (doc as Record<string, unknown>).did_binding;
      if (binding && typeof binding === "object" && !Array.isArray(binding) &&
          typeof (binding as Record<string, unknown>).did === "string" &&
          ((binding as Record<string, unknown>).did as string).startsWith(DID_WEB_PREFIX)) {
        const did = (binding as Record<string, unknown>).did as string;
        const key = `${agentId}\u0000${did}`;
        if (!seen.has(key)) {
          seen.add(key);
          out.push({ agentId, did });
        }
      }
    }
  }
  return out;
}

function agentDomain(agentId: string): string | null {
  if (typeof agentId !== "string" || !agentId.includes("://")) {
    return null;
  }
  let authority = agentId.split("://").slice(1).join("://").split("/")[0];
  if (authority.includes("@")) {
    authority = authority.slice(authority.lastIndexOf("@") + 1);
  }
  if (!authority) {
    return null;
  }
  return normalizeHost(authority);
}

function encodePathSegment(dec: string): string {
  return encodeURIComponent(dec).replace(/[!'()*]/g,
    (ch) => "%" + ch.charCodeAt(0).toString(16).toUpperCase());
}

/**
 * Map a did:web DID to its HTTPS DID-document URL (W3C did:web).
 * did:web:example.com -> https://example.com/.well-known/did.json
 * did:web:example.com:u:alice -> https://example.com/u/alice/did.json
 * did:web:example.com%3A8443 -> https://example.com:8443/.well-known/did.json
 */
export function didWebUrl(did: string): string {
  const [base] = splitDidWeb(did);
  if (base.length > 2048) {
    throw new DidResolutionError("did:web is too long");
  }
  const msid = base.slice(DID_WEB_PREFIX.length);
  const parts = msid.split(":");
  if (parts.some((part) => part.length === 0)) {
    throw new DidResolutionError("did:web contains an empty segment");
  }
  const host = validateWebHost(pctDecode(parts[0]));
  if (parts.length === 1) {
    return `https://${host}/.well-known/did.json`;
  }
  const segments: string[] = [];
  for (const raw of parts.slice(1)) {
    const dec = pctDecode(raw);
    if (!dec || dec === "." || dec === "..") {
      throw new DidResolutionError("did:web path contains an invalid segment");
    }
    if (/[/\\?#]/.test(dec) || /[\x00-\x1f\x7f]/.test(dec)) {
      throw new DidResolutionError("did:web path segment contains forbidden characters");
    }
    segments.push(encodePathSegment(dec));
  }
  return `https://${host}/${segments.join("/")}/did.json`;
}

// --------------------------------------------------------------------------
// did:web DID-document parsing
// --------------------------------------------------------------------------

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function b64urlDecode(value: unknown): Buffer {
  if (typeof value !== "string" || !value) {
    throw new DidResolutionError("empty base64url value");
  }
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(value)) {
    throw new DidResolutionError("malformed base64url value");
  }
  const body = value.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/");
  try {
    return Buffer.from(body + "=".repeat((4 - (body.length % 4)) % 4), "base64");
  } catch {
    throw new DidResolutionError("malformed base64url value");
  }
}

function publicFromMultibase(value: unknown): Buffer {
  if (typeof value !== "string" || value.length < 2) {
    throw new DidResolutionError("publicKeyMultibase must be a non-empty string");
  }
  const prefix = value[0];
  const body = value.slice(1);
  let raw: Buffer;
  if (prefix === "z") {
    try {
      raw = b58decode(body);
    } catch (ex) {
      throw new DidResolutionError(`invalid publicKeyMultibase: ${(ex as Error).message}`);
    }
  } else if (prefix === "u") {
    raw = b64urlDecode(body);
  } else {
    throw new DidResolutionError(`unsupported multibase prefix: ${JSON.stringify(prefix)}`);
  }
  if (raw.length !== 34 || !raw.subarray(0, 2).equals(ED25519_PUB_PREFIX)) {
    throw new DidResolutionError("not an Ed25519 publicKeyMultibase (multicodec 0xed01)");
  }
  return raw.subarray(2);
}

function publicFromJwk(jwk: unknown): Buffer {
  if (!isObject(jwk) || "d" in jwk) {
    throw new DidResolutionError("publicKeyJwk must be a public JWK object");
  }
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519") {
    throw new DidResolutionError("publicKeyJwk is not an Ed25519 OKP key");
  }
  const raw = b64urlDecode(jwk.x);
  if (raw.length !== 32) {
    throw new DidResolutionError("Ed25519 JWK x must decode to 32 bytes");
  }
  return raw;
}

function extractVmPublic(vm: Record<string, unknown>, baseDid: string): Buffer {
  const vid = vm.id;
  if (typeof vid !== "string" || !vid.startsWith(baseDid + "#") ||
      vid.length <= baseDid.length + 1) {
    throw new DidResolutionError(
      `verification method id ${JSON.stringify(vid)} is not under ${baseDid}`);
  }
  const controller = vm.controller;
  if (controller !== undefined && controller !== baseDid) {
    throw new DidResolutionError(`verification method ${vid} controller is not ${baseDid}`);
  }
  const vtype = vm.type;
  if (vtype !== undefined) {
    if (typeof vtype !== "string") {
      throw new DidResolutionError("verification method type must be a string");
    }
    if (!ED25519_VM_TYPES.has(vtype) && !vtype.toLowerCase().includes("ed25519")) {
      throw new DidResolutionError(`unsupported verification method type: ${JSON.stringify(vtype)}`);
    }
  }
  if ("publicKeyJwk" in vm) {
    return publicFromJwk(vm.publicKeyJwk);
  }
  if ("publicKeyMultibase" in vm) {
    return publicFromMultibase(vm.publicKeyMultibase);
  }
  if ("publicKeyBase58" in vm) {
    let raw: Buffer;
    try {
      raw = b58decode(vm.publicKeyBase58 as string);
    } catch (ex) {
      throw new DidResolutionError(`invalid publicKeyBase58: ${(ex as Error).message}`);
    }
    if (raw.length !== 32) {
      throw new DidResolutionError("publicKeyBase58 must decode to 32 bytes");
    }
    return raw;
  }
  throw new DidResolutionError("verification method has no supported public key material");
}

/** Select and decode the Ed25519 public key authorized by a did:web document. */
export function ed25519PublicFromDidWebDocument(doc: unknown, did: string): Buffer {
  const [base, fragment] = splitDidWeb(did);
  if (!isObject(doc)) {
    throw new DidResolutionError("DID document must be a JSON object");
  }
  if (doc.id !== base) {
    throw new DidResolutionError(
      `DID document id ${JSON.stringify(doc.id)} does not match ${base}`);
  }
  if (doc.deactivated === true) {
    throw new DidResolutionError("DID document is deactivated");
  }
  const methods = doc.verificationMethod;
  if (!Array.isArray(methods) || methods.length === 0) {
    throw new DidResolutionError("DID document has no verificationMethod");
  }
  const byId = new Map<string, Record<string, unknown>>();
  for (const vm of methods) {
    if (!isObject(vm) || typeof vm.id !== "string") {
      throw new DidResolutionError("verificationMethod entries must be objects with a string id");
    }
    if (byId.has(vm.id)) {
      throw new DidResolutionError(`duplicate verificationMethod id: ${vm.id}`);
    }
    byId.set(vm.id, vm);
  }
  const assertion = doc.assertionMethod;
  let assertionIds: Set<string> | null = null;
  const embedded = new Map<string, Record<string, unknown>>();
  if (assertion !== undefined) {
    if (!Array.isArray(assertion) || assertion.length === 0) {
      throw new DidResolutionError("assertionMethod must be a non-empty array");
    }
    assertionIds = new Set<string>();
    for (const ref of assertion) {
      if (typeof ref === "string") {
        assertionIds.add(ref);
      } else if (isObject(ref) && typeof ref.id === "string") {
        assertionIds.add(ref.id);
        embedded.set(ref.id, ref);
      } else {
        throw new DidResolutionError("malformed assertionMethod entry");
      }
    }
  }
  const lookup = (id: string): Record<string, unknown> | undefined =>
    byId.get(id) ?? embedded.get(id);

  if (fragment !== null) {
    const targetId = base + "#" + fragment;
    if (assertionIds !== null && !assertionIds.has(targetId)) {
      throw new DidResolutionError(
        `verification method ${targetId} is not authorized for assertions`);
    }
    const vm = lookup(targetId);
    if (!vm) {
      throw new DidResolutionError(`verification method ${targetId} not found`);
    }
    return extractVmPublic(vm, base);
  }

  const pool: Array<Record<string, unknown> | undefined> = [];
  if (assertionIds !== null) {
    for (const id of [...assertionIds].sort()) {
      pool.push(lookup(id));
    }
  } else {
    pool.push(...byId.values());
  }
  if (pool.length === 0) {
    throw new DidResolutionError("no assertion verification method in DID document");
  }
  const keys = new Map<string, string>();
  const errors: string[] = [];
  for (const vm of pool) {
    if (!vm) {
      errors.push("dangling reference");
      continue;
    }
    try {
      const key = extractVmPublic(vm, base);
      keys.set(b64encode(key), String(vm.id ?? ""));
    } catch (ex) {
      if (ex instanceof DidResolutionError) {
        errors.push(`${String(vm.id)}: ${ex.message}`);
      } else {
        errors.push(`${String(vm.id)}: ${String(ex)}`);
      }
    }
  }
  if (keys.size === 0) {
    throw new DidResolutionError(
      "no usable Ed25519 assertion key in DID document" +
      (errors.length ? ` (${errors.slice(0, 3).join("; ")})` : ""));
  }
  if (keys.size > 1) {
    throw new DidResolutionError(
      "ambiguous DID document: multiple Ed25519 assertion keys; pin a #fragment");
  }
  const first = keys.keys().next().value as string;
  return Buffer.from(first, "base64");
}

// --------------------------------------------------------------------------
// Resolver interfaces + offline snapshots
// --------------------------------------------------------------------------

export interface DidPublicKeyResolver {
  resolvePublicKey(did: string): Buffer;
}

export interface DidDocumentSnapshot {
  did: string;
  url: string;
  retrieved_at: string;
  sha256: string;
  document: Record<string, unknown>;
}

export function didDocumentSha256(doc: unknown): string {
  return canonicalSha256(doc);
}

/** Offline did:web resolver over integrity-pinned DID document snapshots. */
export class SnapshotDidResolver implements DidPublicKeyResolver {
  private readonly docs = new Map<string, Record<string, unknown>>();

  constructor(didDocuments: unknown) {
    if (!Array.isArray(didDocuments)) {
      throw new DidResolutionError("DID snapshots must be an array");
    }
    for (const entry of didDocuments) {
      if (!isObject(entry)) {
        throw new DidResolutionError("DID snapshot entry must be an object");
      }
      const did = entry.did;
      if (typeof did !== "string" || !did.startsWith(DID_WEB_PREFIX) || did.includes("#")) {
        throw new DidResolutionError("did document snapshot key must be a base did:web DID");
      }
      const base = did;
      didWebUrl(base);
      const doc = entry.document;
      if (!isObject(doc)) {
        throw new DidResolutionError(`snapshot ${base}: document must be an object`);
      }
      if (doc.id !== base) {
        throw new DidResolutionError(
          `snapshot ${base}: document id ${JSON.stringify(doc.id)} does not match`);
      }
      if (entry.sha256 !== didDocumentSha256(doc)) {
        throw new DidResolutionError(`snapshot ${base}: sha256 digest mismatch`);
      }
      if (this.docs.has(base)) {
        throw new DidResolutionError(`duplicate DID snapshot: ${base}`);
      }
      this.docs.set(base, structuredClone(doc));
    }
  }

  resolveDocument(did: string): Record<string, unknown> {
    if (typeof did !== "string" || !did.startsWith(DID_WEB_PREFIX)) {
      throw new DidResolutionError("not a did:web DID");
    }
    const base = did.split("#")[0];
    const doc = this.docs.get(base);
    if (!doc) {
      throw new DidResolutionError(`no offline DID document snapshot for ${base}`);
    }
    return structuredClone(doc);
  }

  resolvePublicKey(did: string): Buffer {
    return ed25519PublicFromDidWebDocument(this.resolveDocument(did), did);
  }
}

// --------------------------------------------------------------------------
// Live HTTPS resolver (async fetch, cache, allowed domains)
// --------------------------------------------------------------------------

export type DidWebFetcher = (
  url: string, timeoutMs: number, maxBytes: number,
) => Promise<unknown> | unknown;

export interface DidWebResolverOptions {
  fetcher?: DidWebFetcher;
  /** Cache lifetime in milliseconds (0 disables caching). */
  ttlMs?: number;
  timeoutMs?: number;
  maxBytes?: number;
  /** Optional trust-anchor whitelist of hostnames (exact or subdomain). */
  allowedDomains?: string[];
  /**
   * Expected SPKI SHA-256 pin(s) for HTTPS fetches (`sha256/<base64>` or hex).
   * Uses the built-in pinned HTTPS fetcher; cannot be combined with a custom
   * `fetcher` (which must enforce its own TLS policy).
   */
  spkiPins?: string[];
  /** Optional CA bundle (PEM) for the built-in pinned HTTPS fetcher. */
  ca?: string | Buffer | Array<string | Buffer>;
  clock?: () => number;
}

async function readLimited(response: Response, maxBytes: number): Promise<Buffer> {
  const contentLength = response.headers.get("content-length");
  if (contentLength && Number(contentLength) > maxBytes) {
    throw new DidResolutionError("DID document exceeds size limit");
  }
  if (!response.body) {
    const buffer = Buffer.from(await response.arrayBuffer());
    if (buffer.length > maxBytes) {
      throw new DidResolutionError("DID document exceeds size limit");
    }
    return buffer;
  }
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new DidResolutionError("DID document exceeds size limit");
      }
      chunks.push(Buffer.from(value));
    }
  }
  return Buffer.concat(chunks);
}

/** HTTPS-only fetcher with TLS verification and same-origin redirects only. */
export async function defaultDidWebFetcher(url: string, timeoutMs: number,
                                          maxBytes: number): Promise<Buffer> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new DidResolutionError("did:web resolution requires an https URL");
  }
  if (parsed.protocol !== "https:" || !parsed.host) {
    throw new DidResolutionError("did:web resolution requires an https URL");
  }
  let current = parsed;
  for (let redirects = 0; redirects <= 3; redirects += 1) {
    let response: Response;
    try {
      response = await fetch(current.toString(), {
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
        headers: {
          Accept: "application/did+ld+json, application/json;q=0.9, */*;q=0.1",
          "User-Agent": "agentlink-sdk-ts-did-web/1",
        },
      });
    } catch (ex) {
      throw new DidResolutionError(`did:web fetch failed: ${(ex as Error).message}`);
    }
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get("location");
      if (!location) {
        throw new DidResolutionError(
          `did:web fetch returned HTTP ${response.status} without Location`);
      }
      let next: URL;
      try {
        next = new URL(location, current);
      } catch {
        throw new DidResolutionError(`refusing did:web redirect to a different origin: ${location}`);
      }
      if (next.protocol !== "https:" || next.host.toLowerCase() !== parsed.host.toLowerCase()) {
        throw new DidResolutionError(
          `refusing did:web redirect to a different origin: ${next.toString()}`);
      }
      if (redirects === 3) {
        throw new DidResolutionError("too many did:web redirects");
      }
      current = next;
      continue;
    }
    if (response.status !== 200) {
      throw new DidResolutionError(`did:web fetch returned HTTP ${response.status}`);
    }
    return readLimited(response, maxBytes);
  }
  throw new DidResolutionError("too many did:web redirects");
}

// --------------------------------------------------------------------------
// TLS certificate pinning (SPKI SHA-256) for did:web HTTPS fetches
// --------------------------------------------------------------------------

export interface DidWebTlsOptions {
  /**
   * Expected SPKI SHA-256 pin(s) of the server leaf certificate:
   * `sha256/<base64>` or 64 hex characters. At least one pin must match.
   */
  spkiPins?: string[];
  /**
   * Optional PEM CA bundle **appended to** Node's default CA roots (system /
   * bundled store + NODE_EXTRA_CA_CERTS); never replaces the system trust store.
   */
  ca?: string | Buffer | Array<string | Buffer>;
}

function spkiPinFromCertDer(certDer: Buffer): string {
  const x509 = new X509Certificate(certDer);
  const spki = x509.publicKey.export({ type: "spki", format: "der" }) as Buffer;
  return "sha256/" + createHash("sha256").update(spki).digest("base64");
}

/** Compute the `sha256/<base64>` SPKI pin of a PEM/DER certificate. */
export function tlsSpkiPin(cert: string | Buffer): string {
  try {
    if (typeof cert === "string") {
      if (!cert.trim()) {
        throw new Error("empty PEM certificate");
      }
      const x509 = new X509Certificate(cert);
      return spkiPinFromCertDer(x509.raw);
    }
    if (Buffer.isBuffer(cert)) {
      if (cert.length === 0) {
        throw new Error("empty certificate buffer");
      }
      if (cert.toString("utf8").includes("-----BEGIN CERTIFICATE-----")) {
        return spkiPinFromCertDer(new X509Certificate(cert).raw);
      }
      return spkiPinFromCertDer(cert);
    }
  } catch (ex) {
    throw new DidResolutionError(`invalid certificate: ${(ex as Error).message}`);
  }
  throw new DidResolutionError("certificate must be a PEM string or DER Buffer");
}

/** Validate and normalize SPKI pins to canonical `sha256/<base64>`. */
export function normalizeSpkiPins(pins: string[]): string[] {
  if (!Array.isArray(pins)) {
    throw new DidResolutionError("spkiPins must be an array of pin strings");
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of pins) {
    if (typeof raw !== "string") {
      throw new DidResolutionError("TLS pin must be a string");
    }
    const value = raw.trim();
    let normalized: string | null = null;
    const hexMatch = /^(?:sha256[/:])?([0-9a-fA-F]{64})$/.exec(value);
    if (hexMatch) {
      normalized = "sha256/" + Buffer.from(hexMatch[1], "hex").toString("base64");
    } else {
      const b64Match = /^sha256\/([A-Za-z0-9+/]{43}=?)$/.exec(value);
      if (b64Match) {
        const decoded = Buffer.from(b64Match[1], "base64");
        if (decoded.length === 32) {
          normalized = "sha256/" + decoded.toString("base64");
        }
      }
    }
    if (normalized === null) {
      throw new DidResolutionError(`invalid TLS SPKI pin: ${JSON.stringify(raw)}`);
    }
    if (!seen.has(normalized)) {
      seen.add(normalized);
      out.push(normalized);
    }
  }
  if (out.length === 0) {
    throw new DidResolutionError("spkiPins must not be empty when provided");
  }
  return out;
}

function normalizeCaOption(
  ca: string | Buffer | Array<string | Buffer> | undefined,
): string | Buffer | Array<string | Buffer> | undefined {
  if (ca === undefined) {
    return undefined;
  }
  const ok = (value: unknown): boolean => {
    if ((typeof value !== "string" && !Buffer.isBuffer(value))) {
      return false;
    }
    const text = Buffer.isBuffer(value) ? value.toString("utf8") : value;
    return text.trim().length > 0 && text.includes("-----BEGIN CERTIFICATE-----");
  };
  if (Array.isArray(ca)) {
    if (ca.length === 0 || !ca.every(ok)) {
      throw new DidResolutionError(
        "ca must be a non-empty PEM certificate string, Buffer or array");
    }
    return ca;
  }
  if (!ok(ca)) {
    throw new DidResolutionError(
      "ca must be a non-empty PEM certificate string, Buffer or array");
  }
  return ca;
}

/**
 * CA certificates Node uses by default: bundled roots, system trust store and
 * NODE_EXTRA_CA_CERTS (via `tls.getCACertificates("default")` when available,
 * otherwise the bundled `tls.rootCertificates`).
 */
export function systemCaCertificates(): string[] {
  const tlsModule = nodeTls as typeof nodeTls & {
    getCACertificates?: (type?: "default" | "system" | "bundled" | "extra") => string[];
  };
  if (typeof tlsModule.getCACertificates === "function") {
    try {
      const certs = tlsModule.getCACertificates("default");
      if (Array.isArray(certs) && certs.length > 0) {
        return [...certs];
      }
    } catch {
      // fall back to the bundled roots below
    }
  }
  return Array.isArray(nodeTls.rootCertificates) ? [...nodeTls.rootCertificates] : [];
}

/**
 * Merge custom PEM CA certificate(s) with Node's default CA roots. Used when a
 * caller supplies `ca`/`--ca-cert`: the system trust store is kept and the
 * custom certificates are **added** (never replacing the defaults).
 */
export function mergeCaWithSystemRoots(
  ca: string | Buffer | Array<string | Buffer>,
): string[] {
  const normalized = normalizeCaOption(ca);
  if (normalized === undefined) {
    return systemCaCertificates();
  }
  const custom = (Array.isArray(normalized) ? normalized : [normalized])
    .map((entry) => (Buffer.isBuffer(entry) ? entry.toString("utf8") : entry));
  const seen = new Set<string>();
  const out: string[] = [];
  for (const pem of [...systemCaCertificates(), ...custom]) {
    const key = pem.trim();
    if (!key || seen.has(key)) {
      continue;
    }
    seen.add(key);
    out.push(pem);
  }
  return out;
}

interface HttpsFetchResult {
  status: number;
  location: string | null;
  body: Buffer;
}

function fetchHttpsOnce(
  url: URL, timeoutMs: number, maxBytes: number,
  pins: string[], ca: string[] | undefined,
): Promise<HttpsFetchResult> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (error: Error): void => {
      if (!settled) {
        settled = true;
        reject(error instanceof DidResolutionError
          ? error : new DidResolutionError(`did:web fetch failed: ${error.message}`));
      }
    };
    const req = httpsRequest({
      protocol: "https:",
      hostname: url.hostname,
      port: url.port ? Number(url.port) : 443,
      path: `${url.pathname}${url.search}`,
      method: "GET",
      agent: false,
      headers: {
        Accept: "application/did+ld+json, application/json;q=0.9, */*;q=0.1",
        "User-Agent": "agentlink-sdk-ts-did-web/1",
      },
      ...(ca !== undefined ? { ca } : {}),
      rejectUnauthorized: true,
      checkServerIdentity: (hostname: string, cert: PeerCertificate) => {
        const identityError = nodeTls.checkServerIdentity(hostname, cert);
        if (identityError) {
          return identityError;
        }
        if (pins.length > 0) {
          const raw = (cert as PeerCertificate & { raw?: Buffer }).raw;
          if (!raw || raw.length === 0) {
            return new Error("peer certificate has no raw DER for pinning");
          }
          let actual: string;
          try {
            actual = spkiPinFromCertDer(raw);
          } catch (ex) {
            return new Error(`cannot compute SPKI pin: ${(ex as Error).message}`);
          }
          if (!pins.includes(actual)) {
            return new Error(
              `TLS SPKI pin mismatch for ${hostname} (got ${actual}, expected ${pins.join(" or ")})`);
          }
        }
        return undefined;
      },
      signal: AbortSignal.timeout(timeoutMs),
    }, (res) => {
      const status = res.statusCode ?? 0;
      if ([301, 302, 303, 307, 308].includes(status)) {
        res.resume();
        if (!settled) {
          settled = true;
          resolve({ status, location: res.headers.location ?? null, body: Buffer.alloc(0) });
        }
        return;
      }
      if (status !== 200) {
        res.resume();
        if (!settled) {
          settled = true;
          resolve({ status, location: null, body: Buffer.alloc(0) });
        }
        return;
      }
      const contentLength = res.headers["content-length"];
      if (contentLength !== undefined && Number(contentLength) > maxBytes) {
        res.destroy();
        req.destroy();
        fail(new DidResolutionError("DID document exceeds size limit"));
        return;
      }
      const chunks: Buffer[] = [];
      let total = 0;
      res.on("data", (chunk: Buffer | string) => {
        if (settled) {
          return;
        }
        const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        total += buffer.length;
        if (total > maxBytes) {
          res.destroy();
          req.destroy();
          fail(new DidResolutionError("DID document exceeds size limit"));
          return;
        }
        chunks.push(buffer);
      });
      res.on("end", () => {
        if (!settled) {
          settled = true;
          resolve({ status, location: null, body: Buffer.concat(chunks) });
        }
      });
      res.on("error", (error) => fail(error));
    });
    req.on("error", (error: Error & { code?: string; name?: string }) => {
      if (error.name === "AbortError" || error.code === "ABORT_ERR") {
        fail(new DidResolutionError(`did:web fetch timed out after ${timeoutMs}ms`));
      } else {
        fail(error);
      }
    });
    req.end();
  });
}

async function pinnedHttpsFetch(
  url: string, timeoutMs: number, maxBytes: number,
  pins: string[], ca: string[] | undefined,
): Promise<Buffer> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new DidResolutionError("did:web resolution requires an https URL");
  }
  if (parsed.protocol !== "https:" || !parsed.host) {
    throw new DidResolutionError("did:web resolution requires an https URL");
  }
  let current = parsed;
  for (let redirects = 0; redirects <= 3; redirects += 1) {
    const result = await fetchHttpsOnce(current, timeoutMs, maxBytes, pins, ca);
    if ([301, 302, 303, 307, 308].includes(result.status)) {
      if (!result.location) {
        throw new DidResolutionError(
          `did:web fetch returned HTTP ${result.status} without Location`);
      }
      let next: URL;
      try {
        next = new URL(result.location, current);
      } catch {
        throw new DidResolutionError(
          `refusing did:web redirect to a different origin: ${result.location}`);
      }
      if (next.protocol !== "https:" ||
          next.host.toLowerCase() !== parsed.host.toLowerCase()) {
        throw new DidResolutionError(
          `refusing did:web redirect to a different origin: ${next.toString()}`);
      }
      if (redirects === 3) {
        throw new DidResolutionError("too many did:web redirects");
      }
      current = next;
      continue;
    }
    if (result.status !== 200) {
      throw new DidResolutionError(`did:web fetch returned HTTP ${result.status}`);
    }
    return result.body;
  }
  throw new DidResolutionError("too many did:web redirects");
}

export interface PinnedDidWebFetcherOptions extends DidWebTlsOptions {}

/**
 * HTTPS-only fetcher enforcing a custom CA bundle and/or SPKI SHA-256 pins
 * (leaf certificate) on every connection. Certificate chain + hostname
 * verification stay enabled; pins are checked during the TLS handshake.
 */
export function createPinnedDidWebFetcher(
  options: PinnedDidWebFetcherOptions = {},
): DidWebFetcher {
  const pins = options.spkiPins === undefined ? [] : normalizeSpkiPins(options.spkiPins);
  const customCa = normalizeCaOption(options.ca);
  if (pins.length === 0 && customCa === undefined) {
    throw new DidResolutionError("pinned fetcher requires spkiPins or ca");
  }
  const effectiveCa = customCa === undefined
    ? undefined : mergeCaWithSystemRoots(customCa);
  return (url, timeoutMs, maxBytes) =>
    pinnedHttpsFetch(url, timeoutMs, maxBytes, pins, effectiveCa);
}

interface CacheEntry {
  fetchedAt: number;
  document: Record<string, unknown>;
}

export class DidWebResolver {
  readonly ttlMs: number;
  readonly timeoutMs: number;
  readonly maxBytes: number;
  readonly allowedDomains: string[] | null;
  private readonly fetcher: DidWebFetcher;
  private readonly clock: () => number;
  private readonly cache = new Map<string, CacheEntry>();
  private readonly inflight = new Map<string, Promise<Record<string, unknown>>>();

  constructor(options: DidWebResolverOptions = {}) {
    const ttl = options.ttlMs ?? DEFAULT_CACHE_TTL_MS;
    const timeout = options.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
    const maxBytes = options.maxBytes ?? DEFAULT_DOC_MAX_BYTES;
    if (ttl < 0 || timeout <= 0 || maxBytes <= 0) {
      throw new Error("ttlMs must be >= 0, timeoutMs and maxBytes must be > 0");
    }
    this.ttlMs = ttl;
    this.timeoutMs = timeout;
    this.maxBytes = maxBytes;
    const pins = options.spkiPins === undefined ? undefined : normalizeSpkiPins(options.spkiPins);
    const ca = normalizeCaOption(options.ca);
    if (options.fetcher !== undefined) {
      if (pins !== undefined || ca !== undefined) {
        throw new DidResolutionError(
          "spkiPins/ca require the built-in HTTPS fetcher; a custom fetcher must enforce its own TLS policy");
      }
      this.fetcher = options.fetcher;
    } else if (pins !== undefined || ca !== undefined) {
      this.fetcher = createPinnedDidWebFetcher({ spkiPins: pins, ca });
    } else {
      this.fetcher = (url, t, m) => defaultDidWebFetcher(url, t, m);
    }
    this.clock = options.clock ?? Date.now;
    this.allowedDomains = options.allowedDomains === undefined
      ? null : normalizeAllowedDomains(options.allowedDomains);
  }

  private checkAllowed(baseDid: string): void {
    if (this.allowedDomains === null) {
      return;
    }
    const hostname = didWebHostname(baseDid);
    if (allowedDomainMatchesHost(hostname, this.allowedDomains)) {
      return;
    }
    throw new DidResolutionError(
      `did:web host ${JSON.stringify(hostname)} is not in allowedDomains`);
  }

  private async fetchDocument(base: string): Promise<Record<string, unknown>> {
    const url = didWebUrl(base);
    let raw: unknown;
    try {
      raw = await this.fetcher(url, this.timeoutMs, this.maxBytes);
    } catch (ex) {
      if (ex instanceof DidResolutionError) {
        throw ex;
      }
      throw new DidResolutionError(`did:web fetch failed: ${(ex as Error).message}`);
    }
    let doc: unknown;
    if (raw instanceof Uint8Array) {
      if (raw.byteLength > this.maxBytes) {
        throw new DidResolutionError("DID document exceeds size limit");
      }
      const text = Buffer.from(raw).toString("utf8");
      try {
        doc = JSON.parse(text);
      } catch (ex) {
        throw new DidResolutionError(`DID document is not valid JSON: ${(ex as Error).message}`);
      }
    } else if (raw instanceof ArrayBuffer) {
      const buffer = Buffer.from(raw);
      if (buffer.length > this.maxBytes) {
        throw new DidResolutionError("DID document exceeds size limit");
      }
      try {
        doc = JSON.parse(buffer.toString("utf8"));
      } catch (ex) {
        throw new DidResolutionError(`DID document is not valid JSON: ${(ex as Error).message}`);
      }
    } else if (typeof raw === "string") {
      try {
        doc = JSON.parse(raw);
      } catch (ex) {
        throw new DidResolutionError(`DID document is not valid JSON: ${(ex as Error).message}`);
      }
    } else if (isObject(raw)) {
      doc = structuredClone(raw);
    } else {
      throw new DidResolutionError("fetcher must return bytes, str, or object");
    }
    if (!isObject(doc)) {
      throw new DidResolutionError("DID document must be a JSON object");
    }
    return doc;
  }

  async resolveDocument(did: string, options: { forceRefresh?: boolean } = {}): Promise<Record<string, unknown>> {
    const [base] = splitDidWeb(did);
    this.checkAllowed(base);
    if (!options.forceRefresh && this.ttlMs > 0) {
      const entry = this.cache.get(base);
      if (entry && this.clock() - entry.fetchedAt < this.ttlMs) {
        return structuredClone(entry.document);
      }
    }
    let pending = this.inflight.get(base);
    if (!pending || options.forceRefresh) {
      pending = this.fetchDocument(base).then((doc) => {
        if (this.ttlMs > 0) {
          this.cache.set(base, { fetchedAt: this.clock(), document: structuredClone(doc) });
        }
        return doc;
      }).finally(() => {
        if (this.inflight.get(base) === pending) {
          this.inflight.delete(base);
        }
      });
      this.inflight.set(base, pending);
    }
    const doc = await pending;
    return structuredClone(doc);
  }

  async resolvePublicKey(did: string): Promise<Buffer> {
    const doc = await this.resolveDocument(did);
    return ed25519PublicFromDidWebDocument(doc, did);
  }

  /**
   * Fetch documents for the given did:web DIDs and return a synchronous
   * SnapshotDidResolver usable with verifyDocument/verifyChain/verifyBundle.
   */
  async toSnapshotResolver(dids: string[], options: { forceRefresh?: boolean } = {}): Promise<SnapshotDidResolver> {
    const entries: DidDocumentSnapshot[] = [];
    const seen = new Set<string>();
    for (const did of dids) {
      const [base] = splitDidWeb(did);
      if (seen.has(base)) {
        continue;
      }
      seen.add(base);
      const doc = await this.resolveDocument(base, options);
      entries.push({
        did: base,
        url: didWebUrl(base),
        retrieved_at: new Date().toISOString(),
        sha256: didDocumentSha256(doc),
        document: doc,
      });
    }
    return new SnapshotDidResolver(entries);
  }

  invalidate(did: string): void {
    const [base] = splitDidWeb(did);
    this.cache.delete(base);
  }

  clear(): void {
    this.cache.clear();
  }
}

// --------------------------------------------------------------------------
// DID binding build / verify
// --------------------------------------------------------------------------

/** Sign "this AgentLink signing key at this epoch belongs to this DID". */
export function buildDidBinding(agentId: string, epoch: number,
                                signingKeyB64: string, didPrivateKey: KeyStore,
                                options: { did?: string } = {}): DidBinding {
  const did = options.did ?? didKeyOfKeystore(didPrivateKey);
  if (typeof did !== "string") {
    throw new Error("did must be a string");
  }
  if (did.startsWith(DID_WEB_PREFIX)) {
    didWebUrl(did);
  }
  const payload = bindingPayload(agentId, epoch, signingKeyB64, did);
  const sig = didPrivateKey.signBytes(canonicalJsonBytes(payload));
  return {
    did,
    payload: payload as unknown as DidBinding["payload"],
    signature: { algorithm: "Ed25519", value: b64encode(sig) },
  };
}

export interface VerifyDidBindingOptions {
  agentId: string;
  epoch: number;
  signingKeyB64: string;
  /** Sync resolver for did:web (e.g. SnapshotDidResolver). */
  resolver?: DidPublicKeyResolver;
  requireDidHostMatch?: boolean;
}

export function verifyDidBinding(binding: unknown,
                                 options: VerifyDidBindingOptions): [boolean, string] {
  if (binding === null || typeof binding !== "object" || Array.isArray(binding)) {
    return [false, "did_binding must be an object"];
  }
  const record = binding as Record<string, unknown>;
  const did = record.did;
  const payload = record.payload;
  const sig = (record.signature ?? {}) as Record<string, unknown>;
  if (typeof did !== "string" || !isObject(payload)) {
    return [false, "did_binding missing did/payload"];
  }
  if (sig.algorithm !== "Ed25519" || typeof sig.value !== "string") {
    return [false, "did_binding signature malformed"];
  }
  let rawPublic: Buffer;
  try {
    if (did.startsWith(DID_WEB_PREFIX)) {
      const [base] = splitDidWeb(did);
      if (options.requireDidHostMatch) {
        const expected = agentDomain(options.agentId);
        const actual = normalizeHost(didWebHostport(base));
        if (!expected || actual !== expected) {
          return [false,
            `did:web host ${JSON.stringify(actual)} does not match agent_id domain ${JSON.stringify(expected)}`];
        }
      }
      if (!options.resolver) {
        throw new Error("did:web requires a resolver or snapshot in the TypeScript SDK");
      }
      rawPublic = options.resolver.resolvePublicKey(did);
      if (!Buffer.isBuffer(rawPublic) || rawPublic.length !== 32) {
        throw new Error("resolver returned an invalid Ed25519 public key");
      }
    } else if (did.startsWith("did:aw:")) {
      throw new Error("did:aw is not supported yet (requires aWeb ledger)");
    } else {
      rawPublic = ed25519PublicFromDidKey(did);
    }
  } catch (ex) {
    return [false, `invalid DID ${JSON.stringify(did.slice(0, 96))}: ${(ex as Error).message}`];
  }
  const expected = bindingPayload(options.agentId, options.epoch,
    options.signingKeyB64, did);
  if (canonicalJson(payload) !== canonicalJson(expected)) {
    return [false, "did_binding payload does not match document agent_id/epoch/signing_key"];
  }
  try {
    const pub = createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: rawPublic.toString("base64url") },
      format: "jwk",
    });
    const ok = cryptoVerify(null, canonicalJsonBytes(payload), pub, b64decode(sig.value));
    if (!ok) {
      return [false, "did_binding signature invalid"];
    }
  } catch {
    return [false, "did_binding signature invalid"];
  }
  return [true, ""];
}

/** Sync dispatch for did:key / did:web (resolver required for did:web). */
export function resolveDidPublicKey(did: string,
                                    options: { resolver?: DidPublicKeyResolver } = {}): Buffer {
  if (typeof did !== "string") {
    throw new DidResolutionError("DID must be a string");
  }
  if (did.startsWith("did:key:")) {
    try {
      return ed25519PublicFromDidKey(did);
    } catch (ex) {
      throw new DidResolutionError((ex as Error).message);
    }
  }
  if (did.startsWith(DID_WEB_PREFIX)) {
    if (!options.resolver) {
      throw new DidResolutionError("did:web requires a resolver or snapshot in the TypeScript SDK");
    }
    return options.resolver.resolvePublicKey(did);
  }
  if (did.startsWith("did:aw:")) {
    throw new DidResolutionError("did:aw is not supported yet (requires aWeb ledger)");
  }
  throw new DidResolutionError("unsupported DID method");
}

export type { DidBinding };
export { ErrorCodes };
