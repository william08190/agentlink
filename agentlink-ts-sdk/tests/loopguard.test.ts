/**
 * Auto-reply loop guard (v0.11.0): hop depth, explicit no_reply, per-conversation
 * sliding-window budget, node gating/stamping, E2EE metadata sealing and
 * sync/async parity. Motivated by two Hermes agents ping-ponging "收到，待命".
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  AgentLinkNode, AsyncAgentLinkNode, AutoReplyGuard, CryptoContext, ErrorCodes,
  InMemoryBus, KeyStore, PeerKeyRing, buildEnvelope, envelopeFromBody,
  envelopeToBody, isCryptoEnvelope, toAsyncTransport,
} from "../src/index.js";
import type { AutoReplyDecision, AutoReplyGuardOptions } from "../src/index.js";

const ALICE = "agentlink://local/alice";
const BOB = "agentlink://local/bob";
const CONV = "0199a1b0-0000-7000-8000-0000000000aa";
const CONV2 = "0199a1b0-0000-7000-8000-0000000000bb";

function envelopeWithMetadata(metadata: Record<string, unknown> | undefined,
                              conversationId: string = CONV): Record<string, unknown> {
  return buildEnvelope({
    sender: BOB,
    recipients: [ALICE],
    text: "loop guard test",
    idempotencyKey: `idem-${Math.random()}`,
    conversationId,
    metadata,
  }) as unknown as Record<string, unknown>;
}

test("AutoReplyGuard validates options and enforces the default budget", () => {
  assert.throws(() => new AutoReplyGuard({ maxRepliesPerWindow: 0 }), /positive integer/);
  assert.throws(() => new AutoReplyGuard({ maxRepliesPerWindow: 1.5 }), /positive integer/);
  assert.throws(() => new AutoReplyGuard({ maxHop: 0 }), /positive integer/);
  assert.throws(() => new AutoReplyGuard({ windowMs: 0 }), /positive number/);
  assert.throws(() => new AutoReplyGuard({ windowMs: Number.NaN }), /positive number/);
  assert.throws(() => new AutoReplyGuard({ now: "later" as unknown as () => number }), /must be a function/);
  assert.throws(() => new AutoReplyGuard(null as unknown as AutoReplyGuardOptions), /must be an object/);

  const guard = new AutoReplyGuard();
  assert.equal(guard.maxHop, 4);
  assert.equal(guard.maxRepliesPerWindow, 4);
  const env = envelopeWithMetadata(undefined);
  for (let i = 0; i < 4; i += 1) {
    const observed = guard.observeInbound(env);
    assert.equal(observed.allow, true, `reply ${i + 1} should be allowed`);
    assert.equal(observed.inboundHop, 0);
    assert.equal(observed.nextHop, 1);
    assert.equal(observed.remaining, 4 - i);
    const reserved = guard.reserveReply(CONV);
    assert.equal(reserved.allow, true);
    assert.equal(reserved.nextHop, 1);
    assert.equal(reserved.remaining, 3 - i);
  }
  const exhausted = guard.observeInbound(env);
  assert.equal(exhausted.allow, false);
  assert.match(exhausted.reason, /budget exhausted/);
  assert.equal(exhausted.nextHop, null);
  assert.equal(exhausted.remaining, 0);
});

test("AutoReplyGuard hop depth + explicit no_reply stop automated replies", () => {
  const guard = new AutoReplyGuard({ maxHop: 3, maxRepliesPerWindow: 10 });

  const human = guard.observeInbound(envelopeWithMetadata(undefined));
  assert.equal(human.allow, true);
  assert.equal(human.inboundHop, 0);
  assert.equal(human.nextHop, 1);

  const hop1 = guard.observeInbound(envelopeWithMetadata({ auto_reply: true, hop: 1 }));
  assert.deepEqual([hop1.allow, hop1.inboundHop, hop1.nextHop],
    [true, 1, 2]);

  const hop2 = guard.observeInbound(envelopeWithMetadata({ auto_reply: true, hop: 2 }));
  assert.deepEqual([hop2.allow, hop2.inboundHop, hop2.nextHop],
    [true, 2, 3]);

  const hop3 = guard.observeInbound(envelopeWithMetadata({ auto_reply: true, hop: 3 }));
  assert.equal(hop3.allow, false);
  assert.match(hop3.reason, /hop limit reached/);
  assert.equal(hop3.nextHop, null);
  const denied = guard.reserveReply(CONV);
  assert.equal(denied.allow, false);
  assert.match(denied.reason, /hop limit reached/);
  assert.equal(denied.remaining, 10, "denied hop must not consume budget");

  // auto_reply without a valid hop is treated as hop 1 (never hop 0).
  const missingHop = guard.observeInbound(envelopeWithMetadata({ auto_reply: true }));
  assert.deepEqual([missingHop.allow, missingHop.inboundHop, missingHop.nextHop],
    [true, 1, 2]);
  const badHop = guard.observeInbound(envelopeWithMetadata({ auto_reply: true, hop: -3 }));
  assert.deepEqual([badHop.allow, badHop.inboundHop, badHop.nextHop],
    [true, 1, 2]);

  // Explicit stop signals win over hop depth.
  for (const metadata of [
    { reply_policy: "no_reply" },
    { reply_policy: "NONE" },
    { no_reply: true },
  ]) {
    const stop = guard.observeInbound(envelopeWithMetadata(metadata));
    assert.equal(stop.allow, false);
    assert.match(stop.reason, /no_reply/);
    assert.equal(stop.nextHop, null);
    const reserve = guard.reserveReply(CONV);
    assert.equal(reserve.allow, false);
    assert.match(reserve.reason, /no_reply/);
  }
  const okPolicy = guard.observeInbound(envelopeWithMetadata({ reply_policy: "optional" }));
  assert.equal(okPolicy.allow, true);

  // Malformed envelopes degrade safely.
  const noConv = guard.observeInbound({ payload: { kind: "text", parts: [] } });
  assert.equal(noConv.allow, false);
  assert.match(noConv.reason, /missing conversation_id/);
  const notObject = guard.observeInbound(null as unknown as Record<string, unknown>);
  assert.equal(notObject.allow, false);
});

test("AutoReplyGuard pending slot, conversation isolation, sliding window and reset", () => {
  let clock = 1000;
  const guard = new AutoReplyGuard({
    maxRepliesPerWindow: 2, windowMs: 1000, now: () => clock,
  });
  const env = envelopeWithMetadata(undefined, CONV);

  // No pending inbound -> cannot reserve an auto reply.
  const none = guard.reserveReply(CONV);
  assert.equal(none.allow, false);
  assert.match(none.reason, /no observed inbound/);
  assert.throws(() => guard.reserveReply("  "), /conversationId/);

  assert.equal(guard.observeInbound(env).remaining, 2);
  const first = guard.reserveReply(CONV);
  assert.deepEqual([first.allow, first.remaining], [true, 1]);
  // A second send without a new inbound is refused (no spamming).
  const twice = guard.reserveReply(CONV);
  assert.equal(twice.allow, false);
  assert.match(twice.reason, /no observed inbound/);

  assert.equal(guard.observeInbound(env).allow, true);
  assert.deepEqual([guard.reserveReply(CONV).allow, guard.reserveReply(CONV).allow], [true, false]);

  const exhausted = guard.observeInbound(env);
  assert.equal(exhausted.allow, false);
  assert.match(exhausted.reason, /budget exhausted/);
  assert.equal(guard.reserveReply(CONV).allow, false);

  // Other conversations have independent budgets.
  const otherEnv = envelopeWithMetadata(undefined, CONV2);
  const other = guard.observeInbound(otherEnv);
  assert.deepEqual([other.allow, other.remaining], [true, 2]);
  assert.equal(guard.reserveReply(CONV2).allow, true);

  // Sliding window: entries older than windowMs are pruned.
  clock += 1001;
  const recovered = guard.observeInbound(env);
  assert.deepEqual([recovered.allow, recovered.remaining], [true, 2]);
  assert.equal(guard.reserveReply(CONV).allow, true);

  // reset() clears just one conversation, reset() without args clears all.
  guard.reset(CONV2);
  assert.equal(guard.observeInbound(otherEnv).allow, true);
  assert.equal(guard.reserveReply(CONV2).allow, true);
  guard.reset();
  const fresh = guard.observeInbound(env);
  assert.deepEqual([fresh.allow, fresh.remaining], [true, 2]);
});

test("sendText autoReply: sync node stamps metadata and gates on the guard", () => {
  const bus = new InMemoryBus();
  const aliceGuard = new AutoReplyGuard({ maxRepliesPerWindow: 2 });
  const bobGuard = new AutoReplyGuard({ maxRepliesPerWindow: 2 });
  const alice = new AgentLinkNode(ALICE, bus.createTransport(ALICE), { autoReplyGuard: aliceGuard });
  const bob = new AgentLinkNode(BOB, bus.createTransport(BOB), { autoReplyGuard: bobGuard });
  assert.equal(alice.autoReplyGuard, aliceGuard);

  // Non-auto message may carry application metadata.
  const human = bob.sendText(ALICE, "你好", { conversationId: CONV, metadata: { trace: "t-1" } });
  assert.equal(human.ok, true);
  const received = alice.receiveAndProcess();
  assert.equal(received.length, 1);
  assert.equal(received[0]?.verdict.ok, true);
  assert.equal(received[0]?.autoReply?.allow, true);
  assert.equal(received[0]?.autoReply?.inboundHop, 0);
  assert.equal(received[0]?.autoReply?.nextHop, 1);
  const inboundEnv = envelopeFromBody(received[0]!.message.body);
  assert.deepEqual(inboundEnv.payload.metadata, { trace: "t-1" });

  // Auto reply without conversationId or guard fails closed.
  const noConv = bob.sendText(ALICE, "x", { autoReply: true });
  assert.deepEqual([noConv.ok, noConv.error], [false, ErrorCodes.INVALID_ENVELOPE]);
  assert.match(String(noConv.transportMeta.detail), /requires conversationId/);
  const unguarded = new AgentLinkNode(ALICE, new InMemoryBus().createTransport(ALICE));
  const noGuard = unguarded.sendText(BOB, "x", { conversationId: CONV, autoReply: true });
  assert.deepEqual([noGuard.ok, noGuard.error], [false, ErrorCodes.FORBIDDEN]);
  assert.match(String(noGuard.transportMeta.detail), /requires autoReplyGuard/);
  const badMetadata = bob.sendText(ALICE, "x", {
    conversationId: CONV, metadata: ["nope"] as unknown as Record<string, unknown>,
  });
  assert.deepEqual([badMetadata.ok, badMetadata.error], [false, ErrorCodes.INVALID_ENVELOPE]);

  // Alice auto-replies: hop=1 is stamped (and overrides caller metadata).
  const reply = alice.sendText(BOB, "自动确认", {
    conversationId: CONV, autoReply: true,
    metadata: { auto_reply: false, hop: 99, note: "kept" },
  });
  assert.equal(reply.ok, true);
  const processed = bob.receiveAndProcess();
  assert.equal(processed.length, 1);
  assert.equal(processed[0]?.autoReply?.allow, true);
  assert.deepEqual(
    [processed[0]?.autoReply?.inboundHop, processed[0]?.autoReply?.nextHop,
      processed[0]?.autoReply?.remaining],
    [1, 2, 2],
  );
  const replyEnv = envelopeFromBody(processed[0]!.message.body);
  assert.deepEqual(replyEnv.payload.metadata, { auto_reply: true, hop: 1, note: "kept" });

  // Second auto-reply without a new inbound is refused and not delivered.
  const duplicate = alice.sendText(BOB, "again", { conversationId: CONV, autoReply: true });
  assert.equal(duplicate.ok, false);
  assert.equal(duplicate.error, ErrorCodes.RATE_LIMIT);
  const guardMeta = duplicate.transportMeta.loop_guard as AutoReplyDecision;
  assert.equal(guardMeta.allow, false);
  assert.match(String(guardMeta.reason), /no observed inbound/);
  assert.equal(bob.receiveAndProcess().length, 0);

  assert.throws(
    () => new AgentLinkNode(ALICE, new InMemoryBus().createTransport(ALICE), {
      autoReplyGuard: {} as unknown as AutoReplyGuard,
    }),
    /autoReplyGuard must be an AutoReplyGuard/,
  );
});

test("two guarded nodes auto-replying stop at maxHop without an infinite loop", () => {
  const bus = new InMemoryBus();
  const alice = new AgentLinkNode(ALICE, bus.createTransport(ALICE), {
    autoReplyGuard: new AutoReplyGuard({ maxHop: 3, maxRepliesPerWindow: 10 }),
  });
  const bob = new AgentLinkNode(BOB, bus.createTransport(BOB), {
    autoReplyGuard: new AutoReplyGuard({ maxHop: 3, maxRepliesPerWindow: 10 }),
  });

  assert.equal(bob.sendText(ALICE, "请确认收到", { conversationId: CONV }).ok, true);
  let autoReplies = 0;
  let totalReceived = 0;
  let lastDecision: AutoReplyDecision | null = null;
  let lastDeniedReceipt: ReturnType<AgentLinkNode["sendText"]> | null = null;
  let current: AgentLinkNode = alice;
  let peer: AgentLinkNode = bob;

  for (let step = 0; step < 20; step += 1) {
    const results = current.receiveAndProcess();
    if (results.length === 0) {
      break;
    }
    totalReceived += results.length;
    let sent = false;
    for (const item of results) {
      lastDecision = item.autoReply ?? null;
      if (item.autoReply?.allow) {
        const hop = item.autoReply.nextHop;
        const text = `收到，待命（hop=${hop}）`;
        const receipt = current.sendText(peer.agentId, text, {
          conversationId: CONV, autoReply: true,
        });
        if (receipt.ok) {
          autoReplies += 1;
          sent = true;
        } else {
          lastDeniedReceipt = receipt;
        }
      } else {
        // The loop's auto-reply attempt is gated by the guard and never sent.
        const denied = current.sendText(peer.agentId, "收到，继续待命", {
          conversationId: CONV, autoReply: true,
        });
        lastDeniedReceipt = denied;
        assert.equal(denied.ok, false);
        assert.equal(denied.error, ErrorCodes.RATE_LIMIT);
      }
    }
    if (!sent || lastDecision?.allow === false) {
      break;
    }
    const swap = current;
    current = peer;
    peer = swap;
  }

  assert.equal(autoReplies, 3, "hops 1, 2, 3 then stop");
  assert.equal(totalReceived, 4);
  assert.equal(lastDecision?.allow, false);
  assert.match(String(lastDecision?.reason), /hop limit reached/);
  assert.equal(lastDeniedReceipt?.ok, false);
  assert.equal(lastDeniedReceipt?.error, ErrorCodes.RATE_LIMIT);
  assert.equal(alice.receiveAndProcess().length, 0);
  assert.equal(bob.receiveAndProcess().length, 0);
});

test("sliding-window budget bounds a loop even when maxHop is high", () => {
  const bus = new InMemoryBus();
  const alice = new AgentLinkNode(ALICE, bus.createTransport(ALICE), {
    autoReplyGuard: new AutoReplyGuard({ maxHop: 50, maxRepliesPerWindow: 2 }),
  });
  const bob = new AgentLinkNode(BOB, bus.createTransport(BOB), {
    autoReplyGuard: new AutoReplyGuard({ maxHop: 50, maxRepliesPerWindow: 2 }),
  });
  assert.equal(bob.sendText(ALICE, "hi", { conversationId: CONV }).ok, true);

  let autoReplies = 0;
  let lastDecision: AutoReplyDecision | null = null;
  let current: AgentLinkNode = alice;
  let peer: AgentLinkNode = bob;
  for (let step = 0; step < 20; step += 1) {
    const results = current.receiveAndProcess();
    if (results.length === 0) {
      break;
    }
    const item = results[0]!;
    lastDecision = item.autoReply ?? null;
    if (!item.autoReply?.allow) {
      const denied = current.sendText(peer.agentId, "ack", { conversationId: CONV, autoReply: true });
      assert.equal(denied.ok, false);
      assert.equal(denied.error, ErrorCodes.RATE_LIMIT);
      break;
    }
    const receipt = current.sendText(peer.agentId, "收到", { conversationId: CONV, autoReply: true });
    assert.equal(receipt.ok, true);
    autoReplies += 1;
    const swap = current;
    current = peer;
    peer = swap;
  }
  assert.equal(autoReplies, 4, "2 replies per side");
  assert.equal(lastDecision?.allow, false);
  assert.match(String(lastDecision?.reason), /budget exhausted/);
  assert.equal(alice.receiveAndProcess().length, 0);
  assert.equal(bob.receiveAndProcess().length, 0);
});

test("reply_policy=no_reply blocks the node auto-reply without consuming budget", () => {
  const bus = new InMemoryBus();
  const alice = new AgentLinkNode(ALICE, bus.createTransport(ALICE), {
    autoReplyGuard: new AutoReplyGuard({ maxRepliesPerWindow: 1 }),
  });
  const bob = new AgentLinkNode(BOB, bus.createTransport(BOB));

  bob.sendText(ALICE, "通知，无需回复", { conversationId: CONV, metadata: { reply_policy: "no_reply" } });
  const first = alice.receiveAndProcess();
  assert.equal(first.length, 1);
  assert.equal(first[0]?.autoReply?.allow, false);
  assert.match(String(first[0]?.autoReply?.reason), /no_reply/);
  const denied = alice.sendText(BOB, "收到", { conversationId: CONV, autoReply: true });
  assert.deepEqual([denied.ok, denied.error], [false, ErrorCodes.RATE_LIMIT]);
  assert.match(String(denied.transportMeta.detail), /no_reply/);
  assert.equal(bob.receiveAndProcess().length, 0);

  // Budget untouched: a normal follow-up can still be auto-replied once.
  bob.sendText(ALICE, "现在请确认", { conversationId: CONV });
  const second = alice.receiveAndProcess();
  assert.equal(second[0]?.autoReply?.allow, true);
  assert.equal(second[0]?.autoReply?.remaining, 1);
  assert.equal(alice.sendText(BOB, "收到", { conversationId: CONV, autoReply: true }).ok, true);
  assert.equal(bob.receiveAndProcess().length, 1);
});

test("AsyncAgentLinkNode enforces the same guard and stamps the same metadata", async () => {
  const bus = new InMemoryBus();
  const alice = new AsyncAgentLinkNode(
    ALICE, toAsyncTransport(bus.createTransport(ALICE)),
    { autoReplyGuard: new AutoReplyGuard({ maxRepliesPerWindow: 1 }) });
  const bob = new AgentLinkNode(BOB, bus.createTransport(BOB), {
    autoReplyGuard: new AutoReplyGuard({ maxRepliesPerWindow: 5 }),
  });

  assert.equal(bob.sendText(ALICE, "hi async", { conversationId: CONV }).ok, true);
  const got = await alice.receiveAndProcess();
  assert.equal(got.length, 1);
  assert.deepEqual(
    [got[0]?.verdict.ok, got[0]?.autoReply?.allow, got[0]?.autoReply?.nextHop],
    [true, true, 1],
  );
  const reply = await alice.sendText(BOB, "收到", { conversationId: CONV, autoReply: true });
  assert.equal(reply.ok, true);
  const bobGot = bob.receiveAndProcess();
  assert.equal(bobGot.length, 1);
  assert.equal(bobGot[0]?.autoReply?.allow, true);
  assert.equal(bobGot[0]?.autoReply?.inboundHop, 1);
  assert.equal(bobGot[0]?.autoReply?.nextHop, 2);
  const env = envelopeFromBody(bobGot[0]!.message.body);
  assert.equal((env.payload.metadata as Record<string, unknown>).auto_reply, true);
  assert.equal((env.payload.metadata as Record<string, unknown>).hop, 1);

  // Budget exhausted on the async node: inbound decision is attached, send is refused.
  bob.sendText(ALICE, "second", { conversationId: CONV });
  const second = await alice.receiveAndProcess();
  assert.equal(second[0]?.autoReply?.allow, false);
  assert.match(String(second[0]?.autoReply?.reason), /budget exhausted/);
  const refused = await alice.sendText(BOB, "收到", { conversationId: CONV, autoReply: true });
  assert.deepEqual([refused.ok, refused.error], [false, ErrorCodes.RATE_LIMIT]);
  assert.equal(bob.receiveAndProcess().length, 0);

  assert.throws(
    () => new AsyncAgentLinkNode(ALICE, toAsyncTransport(new InMemoryBus().createTransport(ALICE)), {
      autoReplyGuard: "nope" as unknown as AutoReplyGuard,
    }),
    /autoReplyGuard must be an AutoReplyGuard/,
  );
});

test("autoReply metadata stays sealed and signature-verified under E2EE", () => {
  const aliceKeys = KeyStore.fromSeeds(ALICE, Buffer.alloc(32, 11), Buffer.alloc(32, 12));
  const bobKeys = KeyStore.fromSeeds(BOB, Buffer.alloc(32, 13), Buffer.alloc(32, 14));
  const ring = new PeerKeyRing([aliceKeys.publicBundle(), bobKeys.publicBundle()]);
  const bus = new InMemoryBus();
  const alice = new AgentLinkNode(ALICE, bus.createTransport(ALICE), {
    keystore: aliceKeys, crypto: new CryptoContext(aliceKeys, ring),
    autoReplyGuard: new AutoReplyGuard({ maxHop: 4 }),
  });
  const bob = new AgentLinkNode(BOB, bus.createTransport(BOB), {
    keystore: bobKeys, crypto: new CryptoContext(bobKeys, ring), requireE2ee: true,
    autoReplyGuard: new AutoReplyGuard({ maxHop: 4 }),
  });

  const sent = bob.sendText(ALICE, "密文里的消息", { conversationId: CONV, metadata: { trace: "secret" } });
  assert.equal(sent.ok, true);
  const got = alice.receiveAndProcess();
  assert.equal(got.length, 1);
  assert.equal(got[0]?.verdict.ok, true);
  assert.equal(isCryptoEnvelope(got[0]!.message.body), true, "outer body is E2EE ciphertext");
  assert.equal(got[0]?.autoReply?.allow, true);
  assert.equal(got[0]?.autoReply?.nextHop, 1);

  const reply = alice.sendText(BOB, "密文自动确认", {
    conversationId: CONV, autoReply: true, metadata: { note: "sealed" },
  });
  assert.equal(reply.ok, true);
  const bobGot = bob.receiveAndProcess();
  assert.equal(bobGot.length, 1);
  assert.equal(bobGot[0]?.verdict.ok, true);
  assert.equal(isCryptoEnvelope(bobGot[0]!.message.body), true);
  assert.equal(bobGot[0]?.message.transportMeta.agentlink_crypto !== undefined, true);
  assert.deepEqual(
    [bobGot[0]?.autoReply?.allow, bobGot[0]?.autoReply?.inboundHop, bobGot[0]?.autoReply?.nextHop],
    [true, 1, 2],
  );

  // buildEnvelope metadata is copied (mutating the caller's object cannot leak in).
  const source = { note: "x" };
  const built = buildEnvelope({
    sender: BOB, recipients: [ALICE], text: "t", metadata: source,
  });
  source.note = "changed";
  assert.deepEqual(built.payload.metadata, { note: "x" });
  assert.equal(JSON.parse(envelopeToBody(built as unknown as Record<string, unknown>)).payload.metadata.note, "x");
});
