/** Canonical JSON, UUIDv7, timestamps and base64 helpers (no third-party deps). */
import { createHash, randomBytes } from "node:crypto";

/**
 * Recursively sort object keys so JSON.stringify matches Python
 * `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
 */
export function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalize(item));
  }
  if (value !== null && typeof value === "object") {
    const source = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(source).sort()) {
      const item = source[key];
      if (item !== undefined) {
        sorted[key] = canonicalize(item);
      }
    }
    return sorted;
  }
  return value;
}

/** Deterministic canonical JSON string used for §7 signing and digests. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalize(value));
}

export function canonicalJsonBytes(value: unknown): Buffer {
  return Buffer.from(canonicalJson(value), "utf8");
}

export function sha256Hex(data: Buffer | string): string {
  return createHash("sha256").update(data).digest("hex");
}

/** "sha256:" + hex of the canonical JSON of a JSON document. */
export function canonicalSha256(value: unknown): string {
  return "sha256:" + sha256Hex(canonicalJsonBytes(value));
}

let lastMs = 0;
let lastRand = 0n;
const MAX_RAND = (1n << 74n) - 1n;

/**
 * Monotonic UUIDv7 (RFC 9562): 48-bit unix ms | version 7 | 12-bit rand_a |
 * variant 10 | 62-bit rand_b. Within the same millisecond the random field is
 * incremented so ids sort strictly lexicographically (matches Python SDK).
 */
export function uuid7(): string {
  const ms = Date.now();
  if (ms === lastMs) {
    lastRand = (lastRand + 1n) & MAX_RAND;
  } else {
    const raw = randomBytes(10);
    lastRand = BigInt("0x" + raw.toString("hex")) & MAX_RAND;
    lastMs = ms;
  }
  const randA = (lastRand >> 62n) & 0x0fffn;
  const randB = lastRand & ((1n << 62n) - 1n);
  const value = (BigInt(ms) << 80n) | (0x7n << 76n) | (randA << 64n) |
    (0b10n << 62n) | randB;
  const hex = value.toString(16).padStart(32, "0");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-` +
    `${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/** RFC3339 UTC timestamp at second precision (e.g. 2026-12-16T09:00:00Z). */
export function nowRfc3339(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function b64encode(bytes: Uint8Array | Buffer): string {
  return Buffer.from(bytes).toString("base64");
}

export function b64decode(text: string): Buffer {
  if (typeof text !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) {
    throw new Error("invalid base64 value");
  }
  return Buffer.from(text, "base64");
}
