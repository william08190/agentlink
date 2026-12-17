/** Evidence auto-collection tests (src/collect.ts) — chains, inbox, receipts, audit, bundle. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  CryptoContext, IdentityRegistry, IdentityStore, InMemoryBus, KeyStore,
  PeerKeyRing, autoCollectVerificationBundle, buildEnvelope,
  collectIdentityChains, collectMessagesFromTransport, collectReceiptsFromPaths,
  cryptoEnvelopeToBody, envelopeToBody, receiptsFromAuditLog, seal,
  signEnvelope, signReceipt, verifyBundle,
} from "../src/index.js";

const ALICE = "agentlink://collect.example/alice";
const BOB = "agentlink://collect.example/bob";
const CAROL = "agentlink://collect.example/carol";

function tmp(): string {
  return mkdtempSync(join(tmpdir(), "agentlink-collect-"));
}

function signedMessage(keystore: KeyStore, sender: string, recipients: string[],
                       text: string, idem: string): {
  envelope: Record<string, unknown>;
  body: string;
} {
  const env = buildEnvelope({ sender, recipients, text, idempotencyKey: idem });
  const signed = signEnvelope(env as unknown as Record<string, unknown>, keystore);
  return { envelope: signed, body: envelopeToBody(signed) };
}

function unsignedReceipt(messageId: string, state: string, actor: string,
                         occurredAt = "2026-12-16T10:00:01Z"): Record<string, unknown> {
  return {
    protocol: "agentlink", protocol_version: "1.0.0",
    message_id: messageId, state, actor, occurred_at: occurredAt,
    detail: "test",
  };
}

test("collectIdentityChains merges sources preferring the newest epoch", () => {
  const dir = tmp();
  const k0 = KeyStore.generate(ALICE);
  const k1 = KeyStore.generate(ALICE);
  const bobKs = KeyStore.generate(BOB);
  const identityPath = join(dir, "alice-identity.json");
  const aliceStore = IdentityStore.create(ALICE, k0, [
    { transport: "aweb", address: "a/alice" },
  ], { path: identityPath });
  aliceStore.migrate(k0, k1, [{ transport: "aweb", address: "a/alice-v2" }],
    { reason: "key-rotation" });
  assert.equal(aliceStore.epoch, 1);

  const aliceOldChain = IdentityStore.create(ALICE, k0, [
    { transport: "aweb", address: "a/alice" },
  ]).exportChain();
  const bobChain = IdentityStore.create(BOB, bobKs, [
    { transport: "aweb", address: "a/bob" },
  ]).exportChain();

  const registryPath = join(dir, "registry.json");
  const registry = new IdentityRegistry(registryPath);
  assert.equal(registry.publish(bobChain).ok, true);
  assert.equal(registry.publish(aliceOldChain).ok, true);

  const chainPath = join(dir, "chains.json");
  writeFileSync(chainPath, JSON.stringify([bobChain, aliceOldChain]), "utf8");

  const res = collectIdentityChains({
    chains: [{ not: "a chain" }],
    identityPaths: [identityPath],
    registryPaths: [registryPath],
    chainPaths: [chainPath],
  });
  assert.equal(res.chains.length, 2);
  const byId = new Map(res.chains.map((chain) => [String(chain.agent_id), chain]));
  const alice = byId.get(ALICE);
  assert.ok(alice);
  const aliceDocs = alice.docs as Array<Record<string, unknown>>;
  assert.equal(aliceDocs.length, 2);
  assert.equal(aliceDocs[1].epoch, 1);
  assert.deepEqual(byId.get(BOB)?.docs, bobChain.docs);
  const warnings = res.warnings.join("\n");
  assert.match(warnings, /chains\[0\]: not an identity chain/);
  assert.match(warnings, /ignored older epoch 0/);
});

test("collectMessagesFromTransport keeps signed envelopes and counts skips", () => {
  const bus = new InMemoryBus();
  const aliceKs = KeyStore.generate(ALICE);
  const aliceTr = bus.createTransport(ALICE);
  const bobTr = bus.createTransport(BOB);

  const good = signedMessage(aliceKs, ALICE, [BOB], "hello", "collect-1");
  aliceTr.send(BOB, good.body);
  aliceTr.send(BOB, "just human mail");
  const unsigned = buildEnvelope({ sender: ALICE, recipients: [BOB], text: "unsigned" });
  aliceTr.send(BOB, envelopeToBody(unsigned as unknown as Record<string, unknown>));
  aliceTr.send(BOB, good.body); // duplicate message_id
  aliceTr.send(BOB, JSON.stringify({ ...good.envelope, message_id: "" }));

  const res = collectMessagesFromTransport(bobTr, { knownSenders: [ALICE] });
  assert.equal(res.stats.seen, 5);
  assert.equal(res.stats.included, 1);
  assert.equal(res.stats.skippedNonAgentLink, 1);
  assert.equal(res.stats.skippedUnsigned, 1);
  assert.equal(res.stats.skippedDuplicate, 1);
  assert.equal(res.stats.skippedMalformed, 1);
  assert.equal(res.stats.skippedNoChain, 0);
  assert.equal(res.messages.length, 1);
  assert.equal(res.messages[0].envelope.message_id, good.envelope.message_id);
  assert.deepEqual(res.messages[0].receipts, []);

  // sender not in the collected chains -> skipped, not included
  const bus2 = new InMemoryBus();
  bus2.createTransport(ALICE).send(BOB, good.body);
  const noChain = collectMessagesFromTransport(bus2.createTransport(BOB), {
    knownSenders: ["agentlink://collect.example/other"],
  });
  assert.equal(noChain.stats.included, 0);
  assert.equal(noChain.stats.skippedNoChain, 1);
});

test("collectMessagesFromTransport opens E2EE with a CryptoContext", () => {
  const aliceKs = KeyStore.generate(ALICE);
  const bobKs = KeyStore.generate(BOB);
  const ring = new PeerKeyRing([aliceKs.publicBundle(), bobKs.publicBundle()]);
  const bobCtx = new CryptoContext(bobKs, ring);
  const env = buildEnvelope({
    sender: ALICE, recipients: [BOB], text: "secret 秘密", idempotencyKey: "e2ee-collect",
  });
  const signed = signEnvelope(env as unknown as Record<string, unknown>, aliceKs);
  const sealedBody = cryptoEnvelopeToBody(
    seal(signed, aliceKs, ring.get(BOB)!));

  const busNoCrypto = new InMemoryBus();
  busNoCrypto.createTransport(ALICE).send(BOB, sealedBody);
  const noCrypto = collectMessagesFromTransport(busNoCrypto.createTransport(BOB), {
    knownSenders: [ALICE],
  });
  assert.equal(noCrypto.stats.included, 0);
  assert.equal(noCrypto.stats.skippedEncrypted, 1);

  const busOpen = new InMemoryBus();
  busOpen.createTransport(ALICE).send(BOB, sealedBody);
  const opened = collectMessagesFromTransport(busOpen.createTransport(BOB), {
    crypto: bobCtx, knownSenders: [ALICE],
  });
  assert.equal(opened.stats.included, 1);
  assert.equal(opened.messages[0].envelope.message_id, signed.message_id);
  assert.equal(opened.messages[0].envelope.sender, ALICE);

  // recipient key found, but sender public key missing -> undecryptable
  const busWrong = new InMemoryBus();
  busWrong.createTransport(ALICE).send(BOB, sealedBody);
  const wrongCtx = new CryptoContext(bobKs, new PeerKeyRing([bobKs.publicBundle()]));
  const failed = collectMessagesFromTransport(busWrong.createTransport(BOB), {
    crypto: wrongCtx, knownSenders: [ALICE],
  });
  assert.equal(failed.stats.included, 0);
  assert.equal(failed.stats.skippedUndecryptable, 1);
  assert.ok(failed.stats.warnings.some((w) => w.includes("undecryptable message skipped")));
});

test("collectReceiptsFromPaths reads JSON, JSONL and directories", () => {
  const dir = tmp();
  const messageId = "0199a1b2-c3d4-7e5f-8a90-112233445566";
  const jsonlPath = join(dir, "receipts.jsonl");
  writeFileSync(jsonlPath, [
    JSON.stringify(unsignedReceipt(messageId, "delivered", BOB)),
    "not json at all",
    JSON.stringify([1, 2, 3]),
    "",
    JSON.stringify(unsignedReceipt(messageId, "read", BOB)),
  ].join("\n"), "utf8");

  const arrayPath = join(dir, "array.json");
  writeFileSync(arrayPath, JSON.stringify({
    receipts: [unsignedReceipt(messageId, "processed", BOB)],
  }), "utf8");

  const singlePath = join(dir, "single.json");
  writeFileSync(singlePath, JSON.stringify(
    unsignedReceipt(messageId, "replied", BOB)), "utf8");

  const subdir = join(dir, "bundle-receipts");
  mkdirSync(join(subdir, "nested"), { recursive: true });
  writeFileSync(join(subdir, "nested", "extra.jsonl"),
    JSON.stringify(unsignedReceipt(messageId, "accepted", BOB)) + "\n", "utf8");
  writeFileSync(join(subdir, "ignore.txt"), "ignored", "utf8");

  const res = collectReceiptsFromPaths([jsonlPath, arrayPath, singlePath, subdir]);
  assert.equal(res.receipts.length, 5);
  assert.deepEqual(res.receipts.map((r) => r.state),
    ["delivered", "read", "processed", "replied", "accepted"]);
  assert.ok(res.warnings.some((w) => w.includes("invalid JSON line")));
  assert.ok(res.warnings.some((w) => w.includes("receipt is not an object")));
  assert.throws(() => collectReceiptsFromPaths([join(dir, "missing.jsonl")]),
    /receipts path not found/);
});

test("receiptsFromAuditLog synthesizes unique unsigned receipts", () => {
  const dir = tmp();
  const messageId = "0199a1b2-c3d4-7e5f-8a90-112233445566";
  writeFileSync(join(dir, "audit.jsonl"), [
    JSON.stringify({
      message_id: messageId,
      states_visited: ["Accepted", "Persisted", "Delivered", "Read", "Processed", "Replied"],
      ts: "2026-12-16T10:00:02.000Z", ok: true,
    }),
    JSON.stringify({
      message_id: messageId,
      states_visited: ["Delivered", "Bogus"],
      ts: "2026-12-16T10:00:03.000Z", ok: true,
    }),
    "not json",
    JSON.stringify({ message_id: "missing-states", ts: "2026-12-16T10:00:04Z" }),
  ].join("\n") + "\n", "utf8");

  const res = receiptsFromAuditLog(dir, BOB);
  assert.equal(res.receipts.length, 6);
  assert.deepEqual(res.receipts.map((r) => r.state),
    ["accepted", "persisted", "delivered", "read", "processed", "replied"]);
  for (const receipt of res.receipts) {
    assert.equal(receipt.protocol, "agentlink");
    assert.equal(receipt.protocol_version, "1.0.0");
    assert.equal(receipt.message_id, messageId);
    assert.equal(receipt.actor, BOB);
    assert.equal(receipt.detail, "gateway audit");
  }
  assert.ok(res.warnings.some((w) => w.includes("invalid JSON line")));

  const emptyDir = tmp();
  const noAudit = receiptsFromAuditLog(emptyDir, BOB);
  assert.equal(noAudit.receipts.length, 0);
  assert.ok(noAudit.warnings[0]?.includes("no audit log"));
});

test("autoCollectVerificationBundle builds a verifiable bundle end to end", async () => {
  const dir = tmp();
  const aliceKs = KeyStore.generate(ALICE);
  const bobKs = KeyStore.generate(BOB);
  const aliceIdentityPath = join(dir, "alice-identity.json");
  const bobIdentityPath = join(dir, "bob-identity.json");
  const aliceStore = IdentityStore.create(ALICE, aliceKs, [
    { transport: "aweb", address: "a/alice" },
  ], { path: aliceIdentityPath });
  const bobStore = IdentityStore.create(BOB, bobKs, [
    { transport: "aweb", address: "a/bob" },
  ], { path: bobIdentityPath });
  const registryPath = join(dir, "registry.json");
  const registry = new IdentityRegistry(registryPath);
  assert.equal(registry.publish(aliceStore.exportChain()).ok, true);
  assert.equal(registry.publish(bobStore.exportChain()).ok, true);

  const bus = new InMemoryBus();
  const aliceTr = bus.createTransport(ALICE);
  const bobTr = bus.createTransport(BOB);
  const sent = signedMessage(aliceKs, ALICE, [BOB], "evidence 证据", "collect-e2e");
  aliceTr.send(BOB, sent.body);
  aliceTr.send(BOB, "unrelated human mail");
  const messageId = String(sent.envelope.message_id);

  const signedReceipt = signReceipt(
    unsignedReceipt(messageId, "delivered", BOB), bobKs);
  const unsignedRead = unsignedReceipt(messageId, "read", ALICE);
  const receiptsPath = join(dir, "receipts.jsonl");
  writeFileSync(receiptsPath, [
    JSON.stringify(signedReceipt),
    JSON.stringify(unsignedRead),
  ].join("\n") + "\n", "utf8");

  const stateDir = join(dir, "bob-state");
  mkdirSync(stateDir, { recursive: true });
  writeFileSync(join(stateDir, "audit.jsonl"), JSON.stringify({
    message_id: messageId,
    states_visited: ["Accepted", "Persisted", "Delivered", "Read", "Processed", "Replied"],
    ts: "2026-12-16T10:00:02.000Z", ok: true,
  }) + "\n", "utf8");

  const { bundle, stats } = await autoCollectVerificationBundle({
    keystore: bobKs,
    identityPaths: [bobIdentityPath],
    registryPaths: [registryPath],
    transport: bobTr,
    receiptsPaths: [receiptsPath],
    stateDirs: [stateDir],
    createdAt: "2026-12-16T10:00:05Z",
  });
  assert.equal(stats.chains, 2);
  assert.equal(stats.transportSeen, 2);
  assert.equal(stats.messagesIncluded, 1);
  assert.equal(stats.skippedNonAgentLink, 1);
  assert.equal(stats.receiptsAttached, 8);
  assert.equal(stats.signedReceipts, 1);
  assert.equal(stats.auditReceipts, 6);
  assert.equal(stats.receiptsSkipped, 0);

  const verified = verifyBundle(bundle);
  assert.equal(verified.ok, true, verified.toText());
  assert.equal(verified.summary.messages, 1);
  assert.equal(verified.summary.receipts, 8);
  assert.equal(verified.summary.signed_receipts, 1);
});

test("autoCollect skips unmatched, malformed and unknown-actor receipts", async () => {
  const dir = tmp();
  const aliceKs = KeyStore.generate(ALICE);
  const bobKs = KeyStore.generate(BOB);
  const carolKs = KeyStore.generate(CAROL);
  const aliceStore = IdentityStore.create(ALICE, aliceKs, [
    { transport: "aweb", address: "a/alice" },
  ]);
  const bobStore = IdentityStore.create(BOB, bobKs, [
    { transport: "aweb", address: "a/bob" },
  ]);
  const bus = new InMemoryBus();
  const sent = signedMessage(aliceKs, ALICE, [BOB], "skip test", "collect-skip");
  bus.createTransport(ALICE).send(BOB, sent.body);
  const messageId = String(sent.envelope.message_id);

  const receiptsPath = join(dir, "receipts.json");
  writeFileSync(receiptsPath, JSON.stringify([
    unsignedReceipt(messageId, "processed", ALICE),
    { message_id: messageId, protocol: "agentlink" }, // schema-invalid
    unsignedReceipt("0199a1b2-c3d4-7e5f-8a90-999999999999", "read", ALICE), // unmatched
    signReceipt(unsignedReceipt(messageId, "delivered", CAROL), carolKs), // unknown actor
  ]), "utf8");

  const { bundle, stats } = await autoCollectVerificationBundle({
    keystore: bobKs,
    chains: [aliceStore.exportChain(), bobStore.exportChain()],
    transport: bus.createTransport(BOB),
    receiptsPaths: [receiptsPath],
    createdAt: "2026-12-16T10:00:05Z",
  });
  assert.equal(stats.messagesIncluded, 1);
  assert.equal(stats.receiptsAttached, 1);
  assert.equal(stats.receiptsSkipped, 3);
  assert.ok(stats.warnings.some((w) => w.includes("receipt skipped")));
  assert.ok(stats.warnings.some((w) =>
    w.includes("actor \"agentlink://collect.example/carol\" has no collected identity chain")));
  const verified = verifyBundle(bundle);
  assert.equal(verified.ok, true, verified.toText());
  assert.equal(verified.summary.receipts, 1);

  await assert.rejects(() => autoCollectVerificationBundle({
    keystore: bobKs,
    chains: [aliceStore.exportChain()], // exporter chain missing
    createdAt: "2026-12-16T10:00:05Z",
  }), /no identity chain in bundle for exporter/);

  await assert.rejects(() => autoCollectVerificationBundle({
    keystore: bobKs,
    chains: [bobStore.exportChain()],
    stateDirs: [join(dir, "missing-state-dir")],
  }), /state dir not found/);
});
