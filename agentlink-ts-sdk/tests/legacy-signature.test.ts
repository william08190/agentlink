/**
 * Legacy P1-E2EE signature vectors (bare-base64 `app_signature` inside the
 * ciphertext). The fixture is generated deterministically by the Python SDK and
 * verified there; these tests prove the TypeScript runtime accepts the legacy
 * format and still fails closed on tampering/malformed/missing signatures.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  AgentLinkNode, CryptoContext, CryptoError, E2EE_SUITE, ErrorCodes,
  InMemoryBus, KeyStore, PeerKeyRing, b64decode, canonicalJson,
  cryptoEnvelopeToBody, isCryptoEnvelope, openCrypto,
} from "../src/index.js";
import type { KeyBundle } from "../src/index.js";

const ALICE = "agentlink://local/alice";
const BOB = "agentlink://local/bob";

interface LegacyVector {
  description: string;
  envelope: Record<string, unknown>;
  app_signature: string | null;
  crypto_envelope: Record<string, unknown>;
  crypto_body: string;
  expected: { ok: boolean; code: string | null };
}

interface LegacyFixture {
  alice_keystore: Record<string, string>;
  bob_keystore: Record<string, string>;
  alice_bundle: KeyBundle;
  bob_bundle: KeyBundle;
  vectors: Record<string, LegacyVector>;
}

const fixture = JSON.parse(readFileSync(
  new URL("../../tests/fixtures/python-legacy-signature.json", import.meta.url), "utf8",
)) as LegacyFixture;

function keysFrom(raw: Record<string, string>): KeyStore {
  return KeyStore.fromSeeds(
    raw.agent_id,
    Buffer.from(raw.ed25519_private, "base64"),
    Buffer.from(raw.x25519_private, "base64"),
  );
}

function fixtureRing(): PeerKeyRing {
  const ring = new PeerKeyRing();
  ring.add(fixture.alice_bundle);
  ring.add(fixture.bob_bundle);
  return ring;
}

function expectCryptoError(fn: () => unknown): CryptoError {
  try {
    fn();
  } catch (ex) {
    assert.ok(ex instanceof CryptoError, `expected CryptoError, got ${String(ex)}`);
    return ex;
  }
  assert.fail("expected CryptoError");
}

const INVALID_VECTORS = [
  "wrong_signer", "tampered_envelope", "malformed_base64",
  "truncated_signature", "missing_signature",
] as const;

test("fixture exposes the deterministic Python legacy bare-base64 vector set", () => {
  assert.deepEqual(Object.keys(fixture.vectors).sort(), [
    "malformed_base64", "missing_signature", "tampered_envelope",
    "truncated_signature", "valid", "wrong_signer",
  ]);
  const valid = fixture.vectors.valid;
  assert.equal(valid.expected.ok, true);
  assert.equal(valid.expected.code, null);
  assert.equal(typeof valid.app_signature, "string");
  const sigBytes = b64decode(valid.app_signature as string);
  assert.equal(sigBytes.length, 64);
  assert.equal(cryptoEnvelopeToBody(valid.crypto_envelope), valid.crypto_body);
  assert.equal(isCryptoEnvelope(valid.crypto_body), true);
  assert.equal(valid.crypto_envelope.suite, E2EE_SUITE);
  assert.equal(valid.crypto_envelope.from, ALICE);
  assert.equal(valid.crypto_envelope.to, BOB);
  // P1 envelopes were unsigned: the legacy signature covers canonical_json(envelope)
  assert.equal("signature" in valid.envelope, false);
  assert.equal(valid.envelope.sender, ALICE);

  for (const name of INVALID_VECTORS) {
    const vector = fixture.vectors[name];
    assert.equal(vector.expected.ok, false, name);
    assert.equal(vector.expected.code, ErrorCodes.UNTRUSTED_SENDER, name);
    assert.equal(isCryptoEnvelope(vector.crypto_body), true, name);
    assert.notEqual(vector.crypto_body, valid.crypto_body, name);
  }
});

test("TS opens the Python legacy bare-base64 app_signature vector (API + node)", () => {
  const bob = keysFrom(fixture.bob_keystore);
  const ring = fixtureRing();
  const vector = fixture.vectors.valid;

  const opened = openCrypto(vector.crypto_body, bob, ring);
  assert.deepEqual(opened.envelope, vector.envelope);
  assert.equal(opened.info.app_signature_verified, true);
  assert.equal(opened.info.crypto, "al-e2ee-v1");
  assert.equal(opened.info.suite, E2EE_SUITE);
  assert.equal(opened.info.from, ALICE);
  assert.equal(opened.info.to, BOB);
  assert.equal(opened.info.kid, fixture.alice_bundle.kid);
  assert.equal(opened.info.plaintext_visible_to_transport, false);

  const viaContext = new CryptoContext(bob, ring).openEnvelope(vector.crypto_body);
  assert.deepEqual(viaContext.envelope, vector.envelope);
  assert.equal(viaContext.info.app_signature_verified, true);

  // Full node path: legacy ciphertext from an aWeb-era sender still reaches Replied
  const bus = new InMemoryBus();
  bus.createTransport(ALICE).send(BOB, vector.crypto_body);
  const bobNode = new AgentLinkNode(BOB, bus.createTransport(BOB), {
    crypto: new CryptoContext(bob, ring),
  });
  const [result] = bobNode.receiveAndProcess();
  assert.equal(result.verdict.ok, true, result.verdict.notes.join("; "));
  assert.equal(result.message.transportMeta.agentlink_crypto !== undefined, true);
  const cryptoMeta = result.message.transportMeta.agentlink_crypto as Record<string, unknown>;
  assert.equal(cryptoMeta.app_signature_verified, true);
  assert.ok(result.verdict.notes.some((note) => note.includes("E2EE opened")));
  assert.ok(result.verdict.statesVisited.includes("Replied"));
});

test("TS rejects every invalid legacy vector with ERR_UNTRUSTED_SENDER (fail closed)", () => {
  const bob = keysFrom(fixture.bob_keystore);
  const ring = fixtureRing();
  for (const name of INVALID_VECTORS) {
    const vector = fixture.vectors[name];
    const error = expectCryptoError(() => openCrypto(vector.crypto_body, bob, ring));
    assert.equal(error.code, ErrorCodes.UNTRUSTED_SENDER, name);
    if (name === "missing_signature") {
      assert.match(error.detail, /missing application signature/);
    } else {
      assert.match(error.detail, /application signature invalid or signer mismatch/);
    }

    const bus = new InMemoryBus();
    bus.createTransport(ALICE).send(BOB, vector.crypto_body);
    const bobNode = new AgentLinkNode(BOB, bus.createTransport(BOB), {
      crypto: new CryptoContext(bob, ring),
    });
    const [result] = bobNode.receiveAndProcess();
    assert.equal(result.verdict.ok, false, name);
    assert.equal(result.verdict.error, ErrorCodes.UNTRUSTED_SENDER, name);
    assert.equal(result.message.transportMeta.agentlink_crypto, undefined, name);
  }
});

test("legacy ciphertexts still bind the routing header, recipient and sender key", () => {
  const alice = keysFrom(fixture.alice_keystore);
  const bob = keysFrom(fixture.bob_keystore);
  const ring = fixtureRing();
  const vector = fixture.vectors.valid;

  // tamper the routing header (`from` is in AAD and HKDF info) -> AEAD failure
  const tampered = JSON.parse(vector.crypto_body) as Record<string, unknown>;
  tampered.from = "agentlink://local/carol";
  const headerError = expectCryptoError(() =>
    openCrypto(canonicalJson(tampered), bob, ring));
  assert.equal(headerError.code, ErrorCodes.DECRYPT_FAILED);

  // addressed to Bob, not Alice
  const wrongRecipient = expectCryptoError(() =>
    openCrypto(vector.crypto_body, alice, ring));
  assert.equal(wrongRecipient.code, ErrorCodes.DECRYPT_FAILED);

  // decryption succeeds but the sender's public key is unknown -> fail closed
  const missingPeer = expectCryptoError(() =>
    openCrypto(vector.crypto_body, bob, new PeerKeyRing([bob.publicBundle()])));
  assert.equal(missingPeer.code, ErrorCodes.UNTRUSTED_SENDER);
});
