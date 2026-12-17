/** Portable identity + migration tests + Python chain interop (SPEC §12). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import {
  AgentLinkNode, CryptoContext, CryptoError, ErrorCodes, IdentityError,
  IdentityRegistry, IdentityStore, InMemoryBus, KeyStore, PeerKeyRing,
  b64decode, b64encode, buildDidBinding, buildDocument, buildProof,
  didKeyOfKeystore, docHash, ed25519PublicFromDidKey, verifyChain,
  verifyDidBinding, verifyDocument,
} from "../src/index.js";
import type { IdentityBinding, IdentityChain, KeyBundle } from "../src/index.js";

const ALICE = "agentlink://local/alice";
const BOB = "agentlink://local/bob";
const BIND_OLD: IdentityBinding[] = [{
  transport: "aweb", address: "local/alice", host_id: "ws-old", did: "did:key:z6MkOld",
}];
const BIND_NEW: IdentityBinding[] = [{
  transport: "aweb", address: "local/alice", host_id: "ws-new", did: "did:key:z6MkNew",
}];

interface KeyFixture {
  ed_seed_b64: string;
  x_seed_b64: string;
  kid: string;
  bundle: KeyBundle;
}

interface IdentityFixture {
  agent_id: string;
  keys: Record<string, KeyFixture>;
  did_private_seed_b64: string;
  did: string;
  chain: { agent_id: string; docs: Array<Record<string, unknown>>; proofs: Array<Record<string, unknown>> };
  doc_hashes: string[];
}

const fixture = JSON.parse(
  readFileSync(new URL("../../tests/fixtures/python-identity.json", import.meta.url), "utf8"),
) as IdentityFixture;

function ksFrom(entry: KeyFixture, agentId: string = ALICE): KeyStore {
  return KeyStore.fromSeeds(agentId, b64decode(entry.ed_seed_b64), b64decode(entry.x_seed_b64));
}

function freshKeys(count = 3, agentId: string = ALICE): KeyStore[] {
  const out: KeyStore[] = [];
  for (let i = 0; i < count; i += 1) {
    out.push(KeyStore.fromSeeds(agentId, Buffer.alloc(32, 61 + i * 2),
      Buffer.alloc(32, 62 + i * 2)));
  }
  return out;
}

function fixtureDidKey(): KeyStore {
  return KeyStore.fromSeeds(
    fixture.did, b64decode(fixture.did_private_seed_b64), Buffer.alloc(32, 91));
}

function tmpFile(name: string): string {
  return join(mkdtempSync(join(tmpdir(), "agentlink-ident-")), name);
}

test("TypeScript verifies the Python-generated identity chain and doc hashes", () => {
  assert.equal(fixtureDidKey() && didKeyOfKeystore(fixtureDidKey()), fixture.did);
  assert.deepEqual(ed25519PublicFromDidKey(fixture.did), fixtureDidKey().ed25519Public);
  const hashes = fixture.chain.docs.map((doc) => docHash(doc));
  assert.deepEqual(hashes, fixture.doc_hashes);
  const ver = verifyChain(fixture.chain.docs, fixture.chain.proofs, {
    requireDidBinding: true, expectedDid: fixture.did,
  });
  assert.equal(ver.ok, true, `${ver.status}: ${ver.message}`);
  assert.equal(ver.status, "valid");
  assert.equal(ver.epoch, 2);
  assert.equal(ver.code, null);

  const wrongDid = verifyChain(fixture.chain.docs, fixture.chain.proofs, {
    requireDidBinding: true, expectedDid: "did:web:other.example",
  });
  assert.equal(wrongDid.ok, false);
  assert.equal(wrongDid.code, ErrorCodes.DID_ASSERTION_INVALID);
});

test("DID binding (did:key) build/verify/tamper", () => {
  const didKey = fixtureDidKey();
  const did = didKeyOfKeystore(didKey);
  assert.equal(did, fixture.did);
  const k0 = ksFrom(fixture.keys.k0);
  const binding = buildDidBinding(ALICE, 0,
    b64encode(k0.ed25519Public), didKey);
  assert.equal(binding.did, did);
  assert.deepEqual(binding.payload, {
    agent_id: ALICE, epoch: 0, signing_key: b64encode(k0.ed25519Public), did,
  });
  assert.deepEqual(verifyDidBinding(binding, {
    agentId: ALICE, epoch: 0, signingKeyB64: b64encode(k0.ed25519Public),
  }), [true, ""]);

  const tampered = structuredClone(binding) as unknown as Record<string, unknown>;
  (tampered.payload as Record<string, unknown>).agent_id = "agentlink://local/eve";
  assert.equal(verifyDidBinding(tampered, {
    agentId: ALICE, epoch: 0, signingKeyB64: b64encode(k0.ed25519Public),
  })[0], false);

  // relabel to another DID without possessing its private key
  const otherKey = KeyStore.fromSeeds("did:key:other", Buffer.alloc(32, 92), Buffer.alloc(32, 93));
  const spoof = structuredClone(binding) as unknown as Record<string, unknown>;
  spoof.did = didKeyOfKeystore(otherKey);
  (spoof.payload as Record<string, unknown>).did = spoof.did;
  assert.equal(verifyDidBinding(spoof, {
    agentId: ALICE, epoch: 0, signingKeyB64: b64encode(k0.ed25519Public),
  })[0], false);
});

test("genesis document self-signature and tamper detection", () => {
  const [k0] = freshKeys(1);
  const store = IdentityStore.create(ALICE, k0, BIND_OLD);
  const doc = store.current;
  assert.equal(doc.epoch, 0);
  assert.equal(doc.agent_id, ALICE);
  assert.equal(verifyDocument(doc as unknown as Record<string, unknown>)[0], true);
  assert.equal(store.verify().ok, true);

  const bad = structuredClone(doc) as unknown as Record<string, unknown>;
  ((bad.bindings as Array<Record<string, unknown>>)[0]).address = "local/eve";
  assert.equal(verifyDocument(bad)[0], false);
  const res = verifyChain([bad], []);
  assert.equal(res.ok, false);
  assert.equal(res.code, ErrorCodes.IDENTITY_MIGRATION_INVALID);
});

test("document requires DID binding when requested", () => {
  const [k0] = freshKeys(1);
  const plain = buildDocument(ALICE, 0, k0, BIND_OLD);
  assert.deepEqual(verifyDocument(plain as unknown as Record<string, unknown>,
    { requireDidBinding: true })[0], false);
  const didKey = fixtureDidKey();
  const binding = buildDidBinding(ALICE, 0, b64encode(k0.ed25519Public), didKey);
  const doc = buildDocument(ALICE, 0, k0, BIND_OLD, { didBinding: binding });
  assert.equal(verifyDocument(doc as unknown as Record<string, unknown>,
    { requireDidBinding: true, expectedDid: didKeyOfKeystore(didKey) })[0], true);
  assert.equal(verifyDocument(doc as unknown as Record<string, unknown>,
    { requireDidBinding: true, expectedDid: "did:key:zWrong" })[0], false);
});

test("store save/load permissions and agent mismatch", () => {
  const [k0] = freshKeys(1);
  const path = tmpFile("identity.json");
  const store = IdentityStore.loadOrCreate(path, ALICE, k0, BIND_OLD);
  assert.equal(statSync(path).mode & 0o777, 0o600);
  const loaded = IdentityStore.load(path);
  assert.equal(loaded.verify().ok, true);
  assert.deepEqual(loaded.current, store.current);
  assert.throws(() => IdentityStore.loadOrCreate(path, BOB, k0), IdentityError);
  const bobKeys = freshKeys(1, BOB)[0];
  assert.throws(() => IdentityStore.create(ALICE, bobKeys, BIND_OLD), IdentityError);
});

test("host migration changes bindings and keys but never agent_id", () => {
  const [k0, k1] = freshKeys(2);
  const store = IdentityStore.create(ALICE, k0, BIND_OLD);
  const proof = store.migrate(k0, k1, BIND_NEW, { reason: "host-migration" });
  assert.equal(store.epoch, 1);
  assert.equal(store.current.agent_id, ALICE);
  assert.equal(store.current.bindings[0].host_id, "ws-new");
  assert.equal(store.current.keys.signing.kid, k1.kid);
  assert.equal(proof.from_epoch, 0);
  assert.equal(proof.to_epoch, 1);
  assert.equal(store.verify().ok, true);
});

test("multi-hop chain and self-contained export verify", () => {
  const [k0, k1, k2] = freshKeys(3);
  const store = IdentityStore.create(ALICE, k0, BIND_OLD);
  store.migrate(k0, k1, BIND_NEW, { reason: "host-migration" });
  store.migrate(k1, k2, BIND_NEW, { reason: "key-rotation" });
  assert.equal(store.epoch, 2);
  const res = store.verify();
  assert.equal(res.ok, true);
  assert.equal(res.status, "valid");
  assert.equal(res.epoch, 2);
  const exported = store.exportChain();
  assert.equal(verifyChain(exported.docs, exported.proofs).ok, true);
});

test("proof failures: missing/forged authorizations, swapped doc, hash and epoch gap", () => {
  const [k0, k1, k2] = freshKeys(3);
  const store = IdentityStore.create(ALICE, k0, BIND_OLD);
  const proof = store.migrate(k0, k1, BIND_NEW);

  // missing old authorization
  const pMissing = structuredClone(proof) as unknown as Record<string, unknown>;
  delete pMissing.old_authorization;
  assert.equal(verifyChain(store.docs, [pMissing as never]).code,
    ErrorCodes.IDENTITY_MIGRATION_INVALID);

  // swapped old/new authorization
  const badProof = buildProof(store.docs[0], store.docs[1], k0, k1);
  const swapped = structuredClone(badProof) as unknown as Record<string, any>;
  swapped.old_authorization = { ...swapped.new_authorization, key_id: k0.kid };
  assert.equal(verifyChain(store.docs, [swapped]).ok, false);

  // wrong new authorization signature
  const badNew = structuredClone(proof) as unknown as Record<string, any>;
  badNew.new_authorization.value = "A".repeat(64);
  assert.equal(verifyChain(store.docs, [badNew]).ok, false);

  // swapped next document (old signature authorized one specific document)
  const evil = buildDocument(ALICE, 1, k2, [{ transport: "aweb", address: "local/eve" }]);
  const evilRes = verifyChain([store.docs[0], evil], [proof]);
  assert.equal(evilRes.ok, false);
  assert.equal(evilRes.code, ErrorCodes.IDENTITY_MIGRATION_INVALID);

  // broken prev_doc_hash
  const broken = structuredClone(proof) as unknown as Record<string, unknown>;
  broken.prev_doc_hash = "sha256:" + "0".repeat(64);
  assert.equal(verifyChain(store.docs, [broken as never]).ok, false);

  // epoch gap rejected at build time
  const gap = buildDocument(ALICE, 2, k1, BIND_NEW);
  assert.throws(() => buildProof(store.docs[0], gap, k0, k1), IdentityError);

  // unknown reason rejected
  assert.throws(() => buildProof(store.docs[0], store.docs[1], k0, k1,
    { reason: "move-anywhere" }), IdentityError);
});

test("rollback is stale and equivocation is conflict", () => {
  const [k0, k1, k2] = freshKeys(3);
  const store = IdentityStore.create(ALICE, k0, BIND_OLD);
  store.migrate(k0, k1, BIND_NEW, { reason: "host-migration" });
  store.migrate(k1, k2, BIND_NEW, { reason: "key-rotation" });

  const stale = verifyChain([store.docs[0]], [], { knownEpoch: 2 });
  assert.equal(stale.ok, false);
  assert.equal(stale.status, "stale");
  assert.equal(stale.code, ErrorCodes.IDENTITY_EPOCH_STALE);

  const altDoc = buildDocument(ALICE, 1, k2, [{ transport: "aweb", address: "local/eve" }]);
  const altProof = buildProof(store.docs[0], altDoc, k0, k2);
  const conflict = verifyChain([store.docs[0], altDoc], [altProof], {
    seenTransitions: { 0: store.proofs[0].next_doc_hash },
  });
  assert.equal(conflict.ok, false);
  assert.equal(conflict.status, "conflict");
  assert.equal(conflict.code, ErrorCodes.IDENTITY_CONFLICT);
});

test("registry publish, rollback/equivocation guards and address resolution", () => {
  const [k0, k1, k2] = freshKeys(3);
  const store = IdentityStore.create(ALICE, k0, BIND_OLD);
  store.migrate(k0, k1, BIND_NEW);
  const reg = new IdentityRegistry();
  assert.equal(reg.publish(store.exportChain()).ok, true);
  const ver = reg.verify(ALICE);
  assert.equal(ver?.epoch, 1);
  assert.equal(reg.resolveAddress(ALICE), "local/alice");
  assert.equal(reg.resolveAddress(ALICE, "aweb"), "local/alice");
  assert.equal(reg.resolveAddress(ALICE, "other"), null);
  assert.equal(reg.verify("agentlink://local/unknown"), null);

  // rollback attempt rejected, state unchanged
  const rollback = reg.publish({ agent_id: ALICE, docs: store.docs.slice(0, 1), proofs: [] });
  assert.equal(rollback.ok, false);
  assert.equal(rollback.code, ErrorCodes.IDENTITY_EPOCH_STALE);
  assert.equal(reg.currentDocument(ALICE)?.epoch, 1);

  // equivocation: competing chain reaching epoch 2
  const alt1 = buildDocument(ALICE, 1, k2, [{ transport: "aweb", address: "local/eve" }]);
  const altP1 = buildProof(store.docs[0], alt1, k0, k2);
  const k3 = KeyStore.generate(ALICE);
  const alt2 = buildDocument(ALICE, 2, k3, [{ transport: "aweb", address: "local/eve" }]);
  const altP2 = buildProof(alt1, alt2, k2, k3);
  const conflict = reg.publish({
    agent_id: ALICE, docs: [store.docs[0], alt1, alt2], proofs: [altP1, altP2],
  });
  assert.equal(conflict.ok, false);
  assert.equal(conflict.code, ErrorCodes.IDENTITY_CONFLICT);
  assert.equal(reg.currentDocument(ALICE)?.bindings[0].host_id, "ws-new");
});

test("registry persists to disk", () => {
  const [k0] = freshKeys(1);
  const store = IdentityStore.create(ALICE, k0, BIND_OLD);
  const path = tmpFile("registry.json");
  const reg = new IdentityRegistry(path);
  assert.equal(reg.publish(store.exportChain()).ok, true);
  const reg2 = new IdentityRegistry(path);
  assert.equal(reg2.verify(ALICE)?.ok, true);
  assert.equal(reg2.currentDocument(ALICE)?.epoch, 0);
  assert.equal(reg2.resolveAddress(ALICE), "local/alice");
  assert.throws(() => new IdentityRegistry().save(), IdentityError);
});

test("identity migration rotates E2EE keys", () => {
  const [k0, k1] = freshKeys(2);
  const bobKs = KeyStore.fromSeeds(BOB, Buffer.alloc(32, 71), Buffer.alloc(32, 72));
  const aliceStore = IdentityStore.create(ALICE, k0, BIND_OLD);

  const bobRing0 = PeerKeyRing.fromIdentityDoc(aliceStore.current as unknown as Record<string, unknown>);
  const bobCtx0 = new CryptoContext(bobKs, bobRing0);

  aliceStore.migrate(k0, k1, BIND_NEW, { reason: "key-rotation" });
  const bobRing1 = PeerKeyRing.fromIdentityDoc(aliceStore.current as unknown as Record<string, unknown>);
  const bobCtx1 = new CryptoContext(bobKs, bobRing1);
  const aliceRing1 = PeerKeyRing.fromIdentityDoc(aliceStore.current as unknown as Record<string, unknown>);
  aliceRing1.add(bobKs.publicBundle());
  const aliceCtx1 = new CryptoContext(k1, aliceRing1);

  const env = {
    protocol: "agentlink", protocol_version: "1.0.0", message_id: "0199a1b2-c3d4-7e5f-8a90-112233445566",
    idempotency_key: "ik1", conversation_id: "0199a1b0-0000-7000-8000-000000000001",
    sender: ALICE, recipients: [BOB], created_at: "2026-12-16T00:00:00Z",
    payload: { kind: "text", parts: [{ kind: "text", text: "after rotation" }] },
  };
  const body = aliceCtx1.sealEnvelope(env as never, BOB);
  const opened = bobCtx1.openEnvelope(body);
  assert.equal((opened.envelope.payload as { parts: Array<{ text: string }> }).parts[0].text,
    "after rotation");
  try {
    bobCtx0.openEnvelope(body);
    assert.fail("expected UNTRUSTED_SENDER");
  } catch (ex) {
    assert.ok(ex instanceof CryptoError);
    assert.equal(ex.code, ErrorCodes.UNTRUSTED_SENDER);
  }
});

test("node verifies sender identity chain across E2EE migration", () => {
  const [k0, k1] = freshKeys(2);
  const bobKs = KeyStore.fromSeeds(BOB, Buffer.alloc(32, 73), Buffer.alloc(32, 74));
  const aliceStore = IdentityStore.create(ALICE, k0, BIND_OLD);
  aliceStore.migrate(k0, k1, BIND_NEW, { reason: "host-migration" });
  const reg = new IdentityRegistry();
  assert.equal(reg.publish(aliceStore.exportChain()).ok, true);

  const bus = new InMemoryBus();
  const aliceTr = bus.createTransport(ALICE);
  const bobTr = bus.createTransport(BOB);
  const aliceRing = PeerKeyRing.fromIdentityDoc(aliceStore.current as unknown as Record<string, unknown>);
  aliceRing.add(bobKs.publicBundle());
  const bobRing = PeerKeyRing.fromIdentityDoc(aliceStore.current as unknown as Record<string, unknown>);

  const aliceNode = new AgentLinkNode(ALICE, aliceTr, {
    crypto: new CryptoContext(k1, aliceRing),
  });
  const bobNode = new AgentLinkNode(BOB, bobTr, {
    crypto: new CryptoContext(bobKs, bobRing),
    identityRegistry: reg,
  });
  const receipt = aliceNode.sendText(BOB, "hello after migration");
  assert.equal(receipt.ok, true, String(receipt.error));
  const [result] = bobNode.receiveAndProcess();
  assert.equal(result.verdict.ok, true, result.verdict.notes.join("; "));
  const identityMeta = result.message.transportMeta.agentlink_identity as Record<string, unknown>;
  assert.equal(identityMeta.status, "valid");
  assert.equal(identityMeta.epoch, 1);
  assert.ok(result.verdict.notes.some((n) => n.includes("identity chain verified: epoch=1")));
  assert.ok(result.verdict.notes.some((n) => n.includes("E2EE opened")));
});

test("node requireIdentity rejects unknown senders; tolerant mode leaves meta unset", () => {
  const bus = new InMemoryBus();
  const aliceTr = bus.createTransport(ALICE);
  const bobTr = bus.createTransport(BOB);
  const aliceNode = new AgentLinkNode(ALICE, aliceTr);
  const emptyReg = new IdentityRegistry();
  const strictBob = new AgentLinkNode(BOB, bobTr, {
    identityRegistry: emptyReg, requireIdentity: true,
  });
  aliceNode.sendText(BOB, "hi");
  const first = strictBob.receiveAndProcess()[0];
  assert.equal(first.verdict.ok, false);
  assert.equal(first.verdict.error, ErrorCodes.IDENTITY_UNVERIFIED);
  assert.ok(first.verdict.notes.some((n) => n.includes("no identity document")));

  const tolerantBob = new AgentLinkNode(BOB, bobTr, { identityRegistry: new IdentityRegistry() });
  aliceNode.sendText(BOB, "hi again");
  const second = tolerantBob.receiveAndProcess()[0];
  assert.equal(second.verdict.ok, true);
  assert.equal(second.message.transportMeta.agentlink_identity, undefined);
});

test("node resolves address via identity registry binding and validates option ownership", () => {
  const [k0] = freshKeys(1);
  const store = IdentityStore.create(ALICE, k0, [
    { transport: "aweb", address: "custom-route/alice" },
  ]);
  const reg = new IdentityRegistry();
  assert.equal(reg.publish(store.exportChain()).ok, true);
  const bobTr = new InMemoryBus().createTransport(BOB);
  const bobNode = new AgentLinkNode(BOB, bobTr, { identityRegistry: reg });
  assert.equal(bobNode.resolve(ALICE), "custom-route/alice");

  const bobKs = freshKeys(1, BOB)[0];
  assert.throws(() => new AgentLinkNode(BOB, bobTr, {
    identity: store,
  }), /identity store is for/);
  assert.throws(() => new AgentLinkNode(BOB, bobTr, {
    crypto: new CryptoContext(k0, new PeerKeyRing()),
  }), /crypto keystore is for/);
  assert.throws(() => new AgentLinkNode(BOB, bobTr, {
    keystore: k0,
  }), /keystore is for/);
  // valid identity/crypto options construct fine
  const good = new AgentLinkNode(ALICE, bobTr, {
    identity: store,
    crypto: new CryptoContext(k0, new PeerKeyRing([bobKs.publicBundle()])),
  });
  assert.equal(good.gateway.agentId, ALICE);
  const chain: IdentityChain = store.exportChain();
  assert.equal(chain.agent_id, ALICE);
});
