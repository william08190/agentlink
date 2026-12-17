/** Core tests: UUIDv7, envelope, validation, keystore/signature. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import {
  ErrorCodes, KeyStore, buildEnvelope, checkVersion, envelopeFromBody,
  envelopeToBody, nowRfc3339, signEnvelope, signReceipt, signedPayloadFor, uuid7,
  validateEnvelopeStructure, verifyEnvelopeSignature,
} from "../src/index.js";

const ALICE = "agentlink://local/alice";
const BOB = "agentlink://local/bob";
const UUID7_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

test("uuid7 shape, monotonic ordering and rfc3339 timestamp", () => {
  let prev = "";
  for (let i = 0; i < 100; i += 1) {
    const id = uuid7();
    assert.match(id, UUID7_RE);
    assert.ok(id > prev, `expected ${id} > ${prev}`);
    prev = id;
  }
  assert.match(nowRfc3339(), /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
});

test("envelope roundtrip, fenced body and version negotiation", () => {
  const env = buildEnvelope({
    sender: ALICE, recipients: [BOB], text: "hi",
    idempotencyKey: "fixed-key",
  });
  assert.equal(env.protocol, "agentlink");
  assert.equal(env.protocol_version, "1.0.0");
  assert.equal(env.idempotency_key, "fixed-key");
  assert.equal(checkVersion(env as unknown as Record<string, unknown>), null);
  const body = envelopeToBody(env as unknown as Record<string, unknown>);
  assert.deepEqual(envelopeFromBody(body), env);
  assert.deepEqual(envelopeFromBody("```json\n" + body + "\n```"), env);
  assert.throws(() => envelopeFromBody("[]"));
  assert.throws(() => envelopeFromBody("not json"));

  assert.equal(checkVersion({ ...env, protocol_version: "1.9.9" } as never), null);
  assert.equal(checkVersion({ ...env, protocol_version: "2.0.0" } as never),
    ErrorCodes.PROTOCOL_UNSUPPORTED);
  assert.equal(checkVersion({ ...env, protocol: "other" } as never),
    ErrorCodes.INVALID_ENVELOPE);
  assert.equal(checkVersion({ ...env, protocol_version: "abc" } as never),
    ErrorCodes.INVALID_ENVELOPE);
});

test("structural validation mirrors the v1 schema", () => {
  const base = buildEnvelope({ sender: ALICE, recipients: [BOB], text: "hi" });
  assert.equal(validateEnvelopeStructure(base), null);
  assert.match(validateEnvelopeStructure(null) ?? "", /must be an object/);
  const missing = { ...base } as Record<string, unknown>;
  delete missing.payload;
  assert.match(validateEnvelopeStructure(missing) ?? "", /missing required property 'payload'/);
  assert.match(validateEnvelopeStructure({ ...base, sender: "bad" }) ?? "", /sender/);
  assert.match(validateEnvelopeStructure({ ...base, message_id: "not-uuid" }) ?? "", /message_id/);
  assert.match(validateEnvelopeStructure({ ...base, recipients: [] }) ?? "", /recipients/);
  assert.match(validateEnvelopeStructure({ ...base, protocol_version: "2.0.0" }) ?? "",
    /protocol_version/);
  const badPart = { ...base, payload: { kind: "text", parts: [{ kind: "text", text: "" }] } };
  assert.match(validateEnvelopeStructure(badPart) ?? "", /text/);
  const control = {
    action: "pause_agent", target: "self", args: {}, risk: "high",
    approval: { required: true, status: "pending" },
  };
  assert.match(validateEnvelopeStructure({ ...base, control }) ?? "", /signature is required/);
  assert.match(validateEnvelopeStructure({
    ...base, control: { ...control, action: "rm -rf" },
  }) ?? "", /control.action/);
  assert.equal(validateEnvelopeStructure({
    ...base,
    control: { ...control, approval: { required: false, status: "approved" } },
    signature: {
      signed_payload: "{}", value: "c2ln", key_id: "al-key-x", algorithm: "Ed25519",
    },
  }), null);
  assert.match(validateEnvelopeStructure({
    ...base, payload: { kind: "task_request", parts: [{ kind: "text", text: "x" }] },
  }) ?? "", /metadata/);
  assert.match(validateEnvelopeStructure({
    ...base,
    payload: { kind: "task_request", parts: [{ kind: "text", text: "x" }], metadata: {} },
  }) ?? "", /task_id/);
  assert.equal(validateEnvelopeStructure({
    ...base,
    payload: {
      kind: "task_request", parts: [{ kind: "text", text: "x" }],
      metadata: { task_id: "t1", capability: "summarize" },
    },
  }), null);
});

test("keystore file roundtrip (0600) and mismatch rejection", () => {
  const dir = mkdtempSync(join(tmpdir(), "agentlink-ts-"));
  const path = join(dir, "alice.json");
  const ks = KeyStore.generate(ALICE);
  ks.save(path);
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.match(ks.kid, /^al-key-[0-9a-f]{16}$/);
  const loaded = KeyStore.loadOrCreate(path, ALICE);
  assert.equal(loaded.kid, ks.kid);
  assert.equal(loaded.publicBundle().ed25519_public, ks.publicBundle().ed25519_public);
  assert.throws(() => KeyStore.loadOrCreate(path, BOB), /belongs to/);

  const raw = JSON.parse(readFileSync(path, "utf8")) as Record<string, string>;
  raw.ed25519_public = Buffer.alloc(32, 1).toString("base64");
  const tamperedPath = join(dir, "tampered.json");
  writeFileSync(tamperedPath, JSON.stringify(raw));
  assert.throws(() => KeyStore.fromFile(tamperedPath), /public keys do not match/);

  const created = KeyStore.loadOrCreate(join(dir, "new.json"), BOB);
  assert.equal(KeyStore.loadOrCreate(join(dir, "new.json"), BOB).kid, created.kid);
});

test("envelope signature sign/verify/tamper/wrong-key", () => {
  const alice = KeyStore.generate(ALICE);
  const bob = KeyStore.generate(BOB);
  const env = buildEnvelope({ sender: ALICE, recipients: [BOB], text: "hello" });
  const signed = signEnvelope(env as unknown as Record<string, unknown>, alice);
  assert.equal(signed.signature.key_id, alice.kid);
  assert.equal(verifyEnvelopeSignature(signed, alice.publicBundle().ed25519_public).ok, true);

  const tampered = structuredClone(signed) as Record<string, unknown>;
  ((tampered.payload as { parts: Array<{ text: string }> }).parts[0]).text = "evil";
  const bad = verifyEnvelopeSignature(tampered, alice.publicBundle().ed25519_public);
  assert.equal(bad.ok, false);
  assert.match(bad.reason, /signed_payload/);

  // recompute signed_payload but cannot forge the signature
  const reforged = structuredClone(tampered) as Record<string, unknown>;
  ((reforged.signature as Record<string, unknown>)).signed_payload =
    signedPayloadFor(reforged);
  assert.equal(
    verifyEnvelopeSignature(reforged, alice.publicBundle().ed25519_public).ok, false);

  assert.equal(
    verifyEnvelopeSignature(signed, bob.publicBundle().ed25519_public).ok, false);
  assert.equal(
    verifyEnvelopeSignature(signed, alice.publicBundle().ed25519_public,
      { keyId: bob.kid }).ok, false);
  assert.equal(verifyEnvelopeSignature({}, alice.publicBundle().ed25519_public).ok, false);

  const receipt = signReceipt({
    protocol: "agentlink", protocol_version: "1.0.0",
    message_id: env.message_id, state: "delivered", actor: ALICE,
    occurred_at: nowRfc3339(),
  }, alice);
  assert.equal(
    verifyEnvelopeSignature(receipt, alice.publicBundle().ed25519_public).ok, true);
});
