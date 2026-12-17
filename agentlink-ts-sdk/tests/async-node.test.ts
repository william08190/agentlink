/**
 * Sync/async node parity tests: AsyncAgentLinkNode + AsyncTransportAdapter
 * (and toAsyncTransport over InMemoryTransport) must produce identical
 * verdicts, metadata and send behavior to AgentLinkNode.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  AgentLinkNode, AsyncAgentLinkNode, CryptoContext, ErrorCodes, IdentityRegistry,
  IdentityStore, InMemoryBus, KeyStore, PeerKeyRing, PolicyEngine, PolicyStore,
  ProtocolGateway, b64encode, buildEnvelope, cryptoEnvelopeToBody, envelopeFromBody,
  envelopeToBody, isCryptoEnvelope, seal, signEnvelope, toAsyncTransport,
} from "../src/index.js";
import type {
  AgentLinkNodeOptions, AsyncTransportAdapter, Envelope, PolicyDocument,
  PollableNode, ProcessedMessage, SendOptions,
} from "../src/index.js";

const ALICE = "agentlink://local/alice";
const BOB = "agentlink://local/bob";
const EVE = "agentlink://local/eve";

function keys(): { alice: KeyStore; bob: KeyStore; eve: KeyStore } {
  return {
    alice: KeyStore.fromSeeds(ALICE, Buffer.alloc(32, 1), Buffer.alloc(32, 2)),
    bob: KeyStore.fromSeeds(BOB, Buffer.alloc(32, 3), Buffer.alloc(32, 4)),
    eve: KeyStore.fromSeeds(EVE, Buffer.alloc(32, 5), Buffer.alloc(32, 6)),
  };
}

function fixedEnvelope(sender: string, text: string, idem: string,
                       messageId: string): Envelope {
  const env = buildEnvelope({
    sender,
    recipients: [BOB],
    text,
    idempotencyKey: idem,
    conversationId: "0199a1b0-0000-7000-8000-000000000001",
  });
  env.message_id = messageId as Envelope["message_id"];
  env.created_at = "2026-12-16T09:00:00Z" as Envelope["created_at"];
  return env;
}

const MID = {
  signed: "0199a1b2-c3d4-7e5f-8a90-000000000001",
  e2ee: "0199a1b2-c3d4-7e5f-8a90-000000000002",
  badSig: "0199a1b2-c3d4-7e5f-8a90-000000000003",
  unsigned: "0199a1b2-c3d4-7e5f-8a90-000000000004",
  unknown: "0199a1b2-c3d4-7e5f-8a90-000000000005",
};

function gatePolicy(): PolicyEngine {
  const dir = mkdtempSync(join(tmpdir(), "agentlink-async-parity-"));
  const path = join(dir, "policy.json");
  const data: PolicyDocument = {
    version: 1,
    roles: { alice: "guest", bob: "owner" },
    send: {
      default: "member",
      rules: [{ from: "guest", to: "*", allow: false, reason: "guests cannot initiate" }],
    },
    actions: { default: "deny", rules: [] },
  };
  writeFileSync(path, JSON.stringify(data), "utf8");
  return new PolicyEngine(new PolicyStore(path));
}

interface NormalizedResult {
  message: ProcessedMessage["message"];
  verdict: ReturnType<ProcessedMessage["verdict"]["toJSON"]>;
}

interface Scenario {
  name: string;
  bodies: string[];
  options: AgentLinkNodeOptions;
  expectedErrors: Array<string | null>;
}

async function runScenario(mode: "sync" | "async",
                           scenario: Scenario): Promise<NormalizedResult[]> {
  const bus = new InMemoryBus();
  const senderTransport = bus.createTransport(ALICE);
  const bobTransport = bus.createTransport(BOB);
  for (const body of scenario.bodies) {
    senderTransport.send(BOB, body, {
      subject: "AgentLink parity",
      agentlinkMessageId: "0199a1b2-c3d4-7e5f-8a90-ffffffffffff",
    });
  }
  if (mode === "sync") {
    const node = new AgentLinkNode(BOB, bobTransport, scenario.options);
    return node.receiveAndProcess().map((result) => ({
      message: result.message,
      verdict: result.verdict.toJSON(),
    }));
  }
  const node = new AsyncAgentLinkNode(BOB, toAsyncTransport(bobTransport), scenario.options);
  const results = await node.receiveAndProcess();
  return results.map((result) => ({
    message: result.message,
    verdict: result.verdict.toJSON(),
  }));
}

test("AsyncAgentLinkNode produces identical results to AgentLinkNode across scenarios", async () => {
  const { alice, bob, eve } = keys();
  const ring = new PeerKeyRing([alice.publicBundle(), bob.publicBundle()]);
  const bobCtx = new CryptoContext(bob, ring);
  const peerKeys = { [ALICE]: b64encode(alice.ed25519Public) };

  const signedEnv = signEnvelope(
    fixedEnvelope(ALICE, "parity signed", "parity-signed", MID.signed) as unknown as Record<string, unknown>,
    alice);
  const plainSignedBody = envelopeToBody(signedEnv);

  const e2eeEnv = fixedEnvelope(ALICE, "parity e2ee 秘密", "parity-e2ee", MID.e2ee);
  const e2eeSigned = signEnvelope(e2eeEnv as unknown as Record<string, unknown>, alice);
  const e2eeBody = cryptoEnvelopeToBody(seal(e2eeSigned, alice, ring.get(BOB)!));

  const badEnv = fixedEnvelope(ALICE, "original text", "parity-bad-signature", MID.badSig);
  const badSigned = signEnvelope(badEnv as unknown as Record<string, unknown>, alice);
  const badSigBody = envelopeToBody({
    ...badSigned,
    payload: { kind: "text", parts: [{ kind: "text", text: "tampered after signing" }] },
  });

  const unsignedBody = envelopeToBody(
    fixedEnvelope(ALICE, "unsigned", "parity-unsigned", MID.unsigned) as unknown as Record<string, unknown>);
  const unknownSigned = signEnvelope(
    fixedEnvelope(EVE, "from eve", "parity-unknown", MID.unknown) as unknown as Record<string, unknown>,
    eve);
  const unknownBody = envelopeToBody(unknownSigned);

  const registry = new IdentityRegistry();
  const aliceStore = IdentityStore.create(ALICE, alice, [
    { transport: "aweb", address: "a/alice" },
  ]);
  assert.equal(registry.publish(aliceStore.exportChain()).ok, true);

  const verifyOptions: AgentLinkNodeOptions = { verifySignatures: true, peerKeys };
  const scenarios: Scenario[] = [
    {
      name: "signed plaintext accepted",
      bodies: [plainSignedBody],
      options: verifyOptions,
      expectedErrors: [null],
    },
    {
      name: "E2EE opened",
      bodies: [e2eeBody],
      options: { crypto: bobCtx },
      expectedErrors: [null],
    },
    {
      name: "tampered signature rejected",
      bodies: [badSigBody],
      options: verifyOptions,
      expectedErrors: [ErrorCodes.IDENTITY_UNVERIFIED],
    },
    {
      name: "unsigned envelope rejected",
      bodies: [unsignedBody],
      options: verifyOptions,
      expectedErrors: [ErrorCodes.IDENTITY_UNVERIFIED],
    },
    {
      name: "plaintext downgrade rejected with requireE2ee",
      bodies: [plainSignedBody],
      options: { ...verifyOptions, requireE2ee: true },
      expectedErrors: [ErrorCodes.INVALID_ENVELOPE],
    },
    {
      name: "garbage body rejected",
      bodies: ["this is not json"],
      options: {},
      expectedErrors: [ErrorCodes.INVALID_ENVELOPE],
    },
    {
      name: "duplicate replay rejected",
      bodies: [plainSignedBody, plainSignedBody],
      options: verifyOptions,
      expectedErrors: [null, ErrorCodes.DUPLICATE],
    },
    {
      name: "policy forbids guest sender",
      bodies: [plainSignedBody],
      options: { policyEngine: gatePolicy() },
      expectedErrors: [ErrorCodes.FORBIDDEN],
    },
    {
      name: "identity chain verified and required",
      bodies: [plainSignedBody],
      options: { identityRegistry: registry, requireIdentity: true },
      expectedErrors: [null],
    },
    {
      name: "identity required but unknown sender",
      bodies: [unknownBody],
      options: { identityRegistry: registry, requireIdentity: true },
      expectedErrors: [ErrorCodes.IDENTITY_UNVERIFIED],
    },
    {
      name: "ciphertext without crypto context",
      bodies: [e2eeBody],
      options: {},
      expectedErrors: [ErrorCodes.KEY_NOT_FOUND],
    },
  ];

  for (const scenario of scenarios) {
    const syncResults = await runScenario("sync", scenario);
    const asyncResults = await runScenario("async", scenario);
    assert.deepEqual(asyncResults, syncResults, `${scenario.name}: async != sync`);
    assert.deepEqual(
      syncResults.map((result) => result.verdict.error),
      scenario.expectedErrors,
      scenario.name,
    );
    if (scenario.name === "E2EE opened") {
      const cryptoMeta = syncResults[0].message.transportMeta.agentlink_crypto as Record<string, unknown>;
      assert.equal(cryptoMeta.app_signature_verified, true);
      assert.equal(asyncResults[0].message.transportMeta.agentlink_crypto !== undefined, true);
    }
    if (scenario.name === "identity chain verified and required") {
      const identityMeta = syncResults[0].message.transportMeta.agentlink_identity as Record<string, unknown>;
      assert.equal(identityMeta.epoch, 0);
      assert.ok(syncResults[0].verdict.notes.some((note) => note.includes("identity chain verified")));
    }
    if (scenario.name === "signed plaintext accepted") {
      assert.ok(syncResults[0].verdict.states_visited.includes("Replied"));
    }
  }
});

test("AsyncAgentLinkNode validates wiring and resolves addresses like the sync node", () => {
  const { alice, bob } = keys();
  const ring = new PeerKeyRing([alice.publicBundle(), bob.publicBundle()]);
  const bobTransport = toAsyncTransport(new InMemoryBus().createTransport(BOB));
  assert.throws(() => new AsyncAgentLinkNode(BOB, null as never),
    /transport must implement AsyncTransportAdapter/);
  assert.throws(() => new AsyncAgentLinkNode(BOB, bobTransport, { keystore: alice }),
    new RegExp(`keystore is for ${ALICE}`));
  assert.throws(() => new AsyncAgentLinkNode(BOB, bobTransport, {
    crypto: new CryptoContext(alice, ring),
  }), /crypto keystore is for/);
  assert.throws(() => new AsyncAgentLinkNode(BOB, bobTransport, {
    identity: IdentityStore.create(ALICE, alice, [{ transport: "aweb", address: "a/alice" }]),
  }), /identity store is for/);
  assert.throws(() => toAsyncTransport(null as never),
    /adapter must implement TransportAdapter/);

  const registry = new IdentityRegistry();
  const aliceStore = IdentityStore.create(ALICE, alice, [
    { transport: "aweb", address: "a/alice" },
  ]);
  assert.equal(registry.publish(aliceStore.exportChain()).ok, true);

  const options: AgentLinkNodeOptions = {
    addressBook: { [ALICE]: "addr-book-alice" },
    resolver: (id) => `resolver:${id}`,
  };
  const syncNode = new AgentLinkNode(BOB, new InMemoryBus().createTransport(BOB), options);
  const asyncNode = new AsyncAgentLinkNode(
    BOB, toAsyncTransport(new InMemoryBus().createTransport(BOB)), options);
  assert.equal(asyncNode.agentId, syncNode.agentId);
  assert.ok(asyncNode.gateway instanceof ProtocolGateway);
  for (const id of [ALICE, EVE, "agentlink://unknown/x"]) {
    assert.equal(asyncNode.resolve(id), syncNode.resolve(id));
  }
  assert.equal(asyncNode.resolve(ALICE), "addr-book-alice");
  assert.equal(asyncNode.resolve(EVE), `resolver:${EVE}`);

  const registryOnly: AgentLinkNodeOptions = { identityRegistry: registry };
  const syncRegistryNode = new AgentLinkNode(BOB, new InMemoryBus().createTransport(BOB), registryOnly);
  const asyncRegistryNode = new AsyncAgentLinkNode(
    BOB, toAsyncTransport(new InMemoryBus().createTransport(BOB)), registryOnly);
  assert.equal(asyncRegistryNode.resolve(ALICE), syncRegistryNode.resolve(ALICE));
  assert.equal(asyncRegistryNode.resolve(ALICE), "a/alice");
  assert.equal(asyncRegistryNode.resolve(EVE), syncRegistryNode.resolve(EVE));

  // Structural compatibility with PollableNode / createNodePoller
  const pollable: PollableNode = asyncNode;
  assert.equal(typeof pollable.receiveAndProcess, "function");
});

test("AsyncAgentLinkNode.sendText signs plaintext, seals E2EE and fails closed like sync", async () => {
  const { alice, bob } = keys();
  const ring = new PeerKeyRing([alice.publicBundle(), bob.publicBundle()]);

  // plaintext: signed by async node, verified by sync node
  const busPlain = new InMemoryBus();
  const alicePlain = new AsyncAgentLinkNode(
    ALICE, toAsyncTransport(busPlain.createTransport(ALICE)), { keystore: alice });
  const bobPlain = new AgentLinkNode(BOB, busPlain.createTransport(BOB), {
    verifySignatures: true,
    peerKeys: { [ALICE]: b64encode(alice.ed25519Public) },
  });
  const plainReceipt = await alicePlain.sendText(BOB, "async plain 你好", {
    idempotencyKey: "async-plain-1",
    conversationId: "0199a1b0-0000-7000-8000-000000000001",
  });
  assert.deepEqual(plainReceipt, {
    ok: true, transportMessageId: "mem-1", status: "delivered", error: null,
    transportMeta: { to: "local/bob" },
  });
  const [plainResult] = bobPlain.receiveAndProcess();
  assert.equal(plainResult.verdict.ok, true, plainResult.verdict.notes.join("; "));
  const plainEnv = envelopeFromBody(plainResult.message.body) as unknown as Record<string, any>;
  assert.equal(plainEnv.sender, ALICE);
  assert.deepEqual(plainEnv.recipients, [BOB]);
  assert.equal(plainEnv.idempotency_key, "async-plain-1");
  assert.equal(plainEnv.payload.parts[0].text, "async plain 你好");
  assert.equal(plainEnv.signature.key_id, alice.kid);

  // E2EE: sealed by async node, opened by sync node
  const busE2ee = new InMemoryBus();
  const aliceCtx = new CryptoContext(alice, ring);
  const bobCtx = new CryptoContext(bob, ring);
  const aliceE2ee = new AsyncAgentLinkNode(
    ALICE, toAsyncTransport(busE2ee.createTransport(ALICE)),
    { keystore: alice, crypto: aliceCtx });
  const bobE2ee = new AgentLinkNode(BOB, busE2ee.createTransport(BOB), { crypto: bobCtx });
  const e2eeReceipt = await aliceE2ee.sendText(BOB, "async e2ee 秘密", {
    idempotencyKey: "async-e2ee-1",
  });
  assert.equal(e2eeReceipt.ok, true);
  const [e2eeResult] = bobE2ee.receiveAndProcess();
  assert.equal(e2eeResult.verdict.ok, true, e2eeResult.verdict.notes.join("; "));
  assert.equal(isCryptoEnvelope(e2eeResult.message.body), true);
  const cryptoMeta = e2eeResult.message.transportMeta.agentlink_crypto as Record<string, unknown>;
  assert.equal(cryptoMeta.app_signature_verified, true);
  assert.ok(e2eeResult.verdict.statesVisited.includes("Replied"));

  // fail-closed parity: recipient key missing -> identical failed receipts, nothing sent
  const ctxNoBob = new CryptoContext(alice, new PeerKeyRing([alice.publicBundle()]));
  const busSync = new InMemoryBus();
  const syncSender = new AgentLinkNode(
    ALICE, busSync.createTransport(ALICE), { keystore: alice, crypto: ctxNoBob });
  const syncReceipt = syncSender.sendText(BOB, "blocked", {});
  const bobSyncTr = busSync.createTransport(BOB);
  const busAsync = new InMemoryBus();
  const asyncSender = new AsyncAgentLinkNode(
    ALICE, toAsyncTransport(busAsync.createTransport(ALICE)),
    { keystore: alice, crypto: ctxNoBob });
  const asyncReceipt = await asyncSender.sendText(BOB, "blocked", {});
  const bobAsyncTr = busAsync.createTransport(BOB);
  assert.deepEqual(asyncReceipt, syncReceipt);
  assert.equal(asyncReceipt.ok, false);
  assert.equal(asyncReceipt.error, ErrorCodes.KEY_NOT_FOUND);
  assert.match(String(asyncReceipt.transportMeta.detail), /no x25519 public key/);
  assert.equal(bobSyncTr.receive(50, true).length, 0);
  assert.equal(bobAsyncTr.receive(50, true).length, 0);
});

test("AsyncAgentLinkNode awaits transport.send and resolves address book aliases", async () => {
  const { bob } = keys();
  const sent: Array<{ to: string; body: string; options?: SendOptions }> = [];
  let resolvedAfterAwait = false;
  const transport: AsyncTransportAdapter = {
    async send(to, body, options) {
      await new Promise((resolve) => setTimeout(resolve, 5));
      sent.push({ to, body, options });
      resolvedAfterAwait = true;
      return {
        ok: true, transportMessageId: "t-1", status: "delivered", error: null,
        transportMeta: { custom: true },
      };
    },
    async receive() {
      return [];
    },
    identity() {
      return BOB;
    },
    capabilities() {
      return { transport: "fake-async" };
    },
  };
  const node = new AsyncAgentLinkNode(BOB, transport, {
    keystore: bob,
    addressBook: { [ALICE]: "alice-alias" },
  });
  const receipt = await node.sendText(ALICE, "via alias", { idempotencyKey: "alias-1" });
  assert.equal(resolvedAfterAwait, true);
  assert.equal(receipt.ok, true);
  assert.equal(receipt.transportMessageId, "t-1");
  assert.equal(receipt.transportMeta.custom, true);
  assert.equal(sent.length, 1);
  assert.equal(sent[0].to, "alice-alias");
  const env = envelopeFromBody(sent[0].body) as unknown as Record<string, any>;
  assert.equal(env.sender, BOB);
  assert.deepEqual(env.recipients, [ALICE]);
  assert.equal(env.idempotency_key, "alias-1");
  assert.equal(env.signature.key_id, bob.kid);
  assert.ok(String(sent[0].options?.subject).startsWith("AgentLink "));
  assert.equal(sent[0].options?.agentlinkMessageId, env.message_id);

  assert.deepEqual(await node.receiveAndProcess({ limit: 5 }), []);
});
