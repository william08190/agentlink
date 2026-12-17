/** Cross-language interop: Python-generated fixed vector must match byte-for-byte. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import {
  KeyStore, b64decode, canonicalJson, signEnvelope, verifyEnvelopeSignature,
} from "../src/index.js";

interface Vector {
  agent_id: string;
  ed25519_seed_b64: string;
  x25519_seed_b64: string;
  public_key_b64: string;
  x25519_public_b64: string;
  kid: string;
  keystore: Record<string, unknown>;
  envelope_unsigned: Record<string, unknown>;
  signed_envelope: Record<string, unknown>;
  signed_payload: string;
  signature_value: string;
}

const fixture = JSON.parse(
  readFileSync(new URL("../../tests/fixtures/python-vector.json", import.meta.url), "utf8"),
) as Vector;

function pythonKeyStore(): KeyStore {
  return KeyStore.fromSeeds(
    fixture.agent_id,
    b64decode(fixture.ed25519_seed_b64),
    b64decode(fixture.x25519_seed_b64),
  );
}

test("canonical JSON matches Python byte-for-byte", () => {
  assert.equal(canonicalJson(fixture.envelope_unsigned), fixture.signed_payload);
});

test("TypeScript derives the same keys and kid as Python", () => {
  const ks = pythonKeyStore();
  assert.equal(ks.kid, fixture.kid);
  const bundle = ks.publicBundle();
  assert.equal(bundle.ed25519_public, fixture.public_key_b64);
  assert.equal(bundle.x25519_public, fixture.x25519_public_b64);
  assert.equal(bundle.agent_id, fixture.agent_id);
  assert.equal(bundle.kid, fixture.kid);
  assert.equal(ks.toJSON().ed25519_private, fixture.keystore.ed25519_private);
  assert.equal(ks.toJSON().x25519_private, fixture.keystore.x25519_private);
});

test("TypeScript signs the exact Python signature (Ed25519 is deterministic)", () => {
  const ks = pythonKeyStore();
  const signed = signEnvelope(fixture.envelope_unsigned, ks);
  assert.equal(signed.signature.signed_payload, fixture.signed_payload);
  assert.equal(signed.signature.value, fixture.signature_value);
  assert.equal(signed.signature.key_id, fixture.kid);
  assert.equal(signed.signature.algorithm, "Ed25519");
  assert.deepEqual(signed, fixture.signed_envelope);
});

test("TypeScript verifies the Python-signed envelope and detects tampering", () => {
  const ok = verifyEnvelopeSignature(fixture.signed_envelope, fixture.public_key_b64);
  assert.equal(ok.ok, true, ok.reason);
  const okKeyId = verifyEnvelopeSignature(
    fixture.signed_envelope, fixture.public_key_b64, { keyId: fixture.kid });
  assert.equal(okKeyId.ok, true);
  const wrongKeyId = verifyEnvelopeSignature(
    fixture.signed_envelope, fixture.public_key_b64, { keyId: "other-kid" });
  assert.equal(wrongKeyId.ok, false);

  const tampered = structuredClone(fixture.signed_envelope) as Record<string, unknown>;
  const payload = tampered.payload as { parts: Array<{ text: string }> };
  payload.parts[0].text = "tampered";
  const bad = verifyEnvelopeSignature(tampered, fixture.public_key_b64);
  assert.equal(bad.ok, false);
  assert.match(bad.reason, /signed_payload/);

  const other = KeyStore.fromSeeds(
    fixture.agent_id,
    Buffer.alloc(32, 7),
    Buffer.alloc(32, 8),
  );
  const wrongKey = verifyEnvelopeSignature(
    fixture.signed_envelope, Buffer.from(other.ed25519Public).toString("base64"));
  assert.equal(wrongKey.ok, false);
});

test("TypeScript loads a Python-written keystore file", () => {
  const dir = mkdtempSync(join(tmpdir(), "agentlink-ts-ks-"));
  const path = join(dir, "ks.json");
  writeFileSync(path, JSON.stringify(fixture.keystore), "utf8");
  const loaded = KeyStore.fromFile(path);
  assert.equal(loaded.kid, fixture.kid);
  assert.equal(loaded.publicBundle().ed25519_public, fixture.public_key_b64);
  const signed = signEnvelope(fixture.envelope_unsigned, loaded);
  assert.equal(signed.signature.value, fixture.signature_value);
});

test("src/protocol.ts stays in sync with agentlink-protocol/types/protocol-v1.ts", () => {
  const local = readFileSync(
    new URL("../../src/protocol.ts", import.meta.url), "utf8");
  const canonical = readFileSync(
    new URL("../../../agentlink-protocol/types/protocol-v1.ts", import.meta.url), "utf8");
  assert.equal(local, canonical);
});
