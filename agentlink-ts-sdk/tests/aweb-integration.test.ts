/**
 * Integration tests: real local aWeb stack + TypeScript AwebAdapter.
 * Mirrors Python `tests/test_integration.py`; auto-skips when the Docker stack
 * or the `aw` binary is unavailable.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  AgentLinkNode, CryptoContext, IdentityRegistry, IdentityStore, KeyStore,
  PeerKeyRing, b64encode, buildDidBinding, didKeyOfKeystore,
  envelopeFromBody, isCryptoEnvelope,
} from "../src/index.js";
import type { ProcessedMessage } from "../src/index.js";
import { AwebAdapter } from "../src/adapters/aweb.js";

const POC = fileURLToPath(new URL("../../../agentlink-poc/", import.meta.url));
const AW_BIN = join(POC, "tools", "node_modules", ".bin", "aw");
const ALICE_WS = join(POC, "workspaces", "alice");
const BOB_WS = join(POC, "workspaces", "bob");
const AID_ALICE = "agentlink://local/alice";
const AID_BOB = "agentlink://local/bob";
const HEALTH_URL = "http://localhost:8000/health";

async function healthUp(): Promise<boolean> {
  try {
    const response = await fetch(HEALTH_URL, { signal: AbortSignal.timeout(2000) });
    return response.ok;
  } catch {
    return false;
  }
}

const stackReady = existsSync(AW_BIN) && existsSync(ALICE_WS) && existsSync(BOB_WS)
  && await healthUp();
const skip = !stackReady && "local aWeb stack not running (or aw binary missing)";

async function waitForMessage(node: AgentLinkNode, transportMessageId: string,
                              timeoutMs = 30_000): Promise<ProcessedMessage | null> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    for (const result of node.receiveAndProcess({ limit: 200 })) {
      if (result.message.transportMeta.message_id === transportMessageId) {
        return result;
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  return null;
}

test("real aWeb: TS AwebAdapter plaintext roundtrip", { skip }, async () => {
  const tag = randomBytes(4).toString("hex");
  const base = mkdtempSync(join(tmpdir(), "agentlink-aweb-it-"));
  const addressBook = { [AID_BOB]: "bob", [AID_ALICE]: "alice" };
  const alice = new AgentLinkNode(
    AID_ALICE,
    new AwebAdapter({ awBin: AW_BIN, workspaceDir: ALICE_WS, agentId: AID_ALICE }),
    { stateDir: join(base, "alice"), addressBook },
  );
  const bob = new AgentLinkNode(
    AID_BOB,
    new AwebAdapter({ awBin: AW_BIN, workspaceDir: BOB_WS, agentId: AID_BOB }),
    { stateDir: join(base, "bob"), addressBook },
  );

  const text = `TS AwebAdapter 明文往返 ${tag}`;
  const idem = `ts-aweb-it-${tag}`;
  const receipt = alice.sendText(AID_BOB, text, { idempotencyKey: idem });
  assert.equal(receipt.ok, true, receipt.error ?? "");
  assert.equal(receipt.status, "delivered");
  const transportId = receipt.transportMessageId;
  assert.ok(transportId, "missing aWeb transport message id");

  const got = await waitForMessage(bob, transportId);
  assert.ok(got, "message not received within 30s");
  assert.equal(got.message.transport, "aweb");
  assert.equal(got.message.transportVerified, true); // aWeb verified the sender identity
  assert.equal(got.verdict.ok, true, got.verdict.notes.join("; "));
  assert.deepEqual(got.verdict.statesVisited, [
    "Accepted", "Persisted", "Delivered", "Read", "Processed", "Replied",
  ]);
  const envelope = envelopeFromBody(got.message.body) as unknown as Record<string, any>;
  assert.equal(envelope.sender, AID_ALICE);
  assert.deepEqual(envelope.recipients, [AID_BOB]);
  assert.equal(envelope.idempotency_key, idem);
  assert.equal(envelope.payload.parts[0].text, text);
});

test("real aWeb: TS AwebAdapter E2EE + identity chain roundtrip", { skip }, async () => {
  const tag = randomBytes(4).toString("hex");
  const base = mkdtempSync(join(tmpdir(), "agentlink-aweb-e2ee-"));
  const aliceKs = KeyStore.generate(AID_ALICE);
  const bobKs = KeyStore.generate(AID_BOB);
  const didStore = KeyStore.generate("did:key:ts-aweb-adapter");
  const did = didKeyOfKeystore(didStore);
  const binding = buildDidBinding(AID_ALICE, 0, b64encode(aliceKs.ed25519Public), didStore);
  const store = IdentityStore.create(
    AID_ALICE, aliceKs,
    [{ transport: "aweb", address: "local/alice", did }],
    { didBinding: binding },
  );
  const registry = new IdentityRegistry(join(base, "registry.json"));
  const published = registry.publish(store.exportChain());
  assert.equal(published.ok, true, published.message);

  const aliceRing = new PeerKeyRing([aliceKs.publicBundle(), bobKs.publicBundle()]);
  const bobRing = new PeerKeyRing([bobKs.publicBundle(), aliceKs.publicBundle()]);
  const alice = new AgentLinkNode(
    AID_ALICE,
    new AwebAdapter({
      awBin: AW_BIN,
      workspaceDir: ALICE_WS,
      agentId: AID_ALICE,
      nativeE2ee: true, // stacked aWeb --e2ee as defence in depth
    }),
    {
      stateDir: join(base, "alice"),
      addressBook: { [AID_BOB]: "bob" },
      crypto: new CryptoContext(aliceKs, aliceRing),
      keystore: aliceKs,
    },
  );
  const bob = new AgentLinkNode(
    AID_BOB,
    new AwebAdapter({ awBin: AW_BIN, workspaceDir: BOB_WS, agentId: AID_BOB }),
    {
      stateDir: join(base, "bob"),
      addressBook: { [AID_ALICE]: "alice" },
      crypto: new CryptoContext(bobKs, bobRing),
      identityRegistry: registry,
      requireIdentity: true,
    },
  );

  const secret = `TS_E2EE_ON_AWEB_${tag}`;
  const receipt = alice.sendText(AID_BOB, secret, { idempotencyKey: `ts-aweb-e2ee-${tag}` });
  assert.equal(receipt.ok, true, receipt.error ?? "");
  assert.equal(receipt.status, "delivered");
  const transportId = receipt.transportMessageId;
  assert.ok(transportId, "missing aWeb transport message id");

  const got = await waitForMessage(bob, transportId);
  assert.ok(got, "encrypted message not received within 30s");
  assert.equal(got.message.transport, "aweb");
  assert.equal(got.message.transportVerified, true);
  assert.equal(isCryptoEnvelope(got.message.body), true);
  assert.equal(got.verdict.ok, true, got.verdict.notes.join("; "));
  assert.deepEqual(got.verdict.statesVisited, [
    "Accepted", "Persisted", "Delivered", "Read", "Processed", "Replied",
  ]);
  const cryptoMeta = got.message.transportMeta.agentlink_crypto as Record<string, unknown>;
  assert.equal(cryptoMeta.app_signature_verified, true);
  assert.ok(got.verdict.notes.some((note) => note.includes("E2EE opened")));
  const identityMeta = got.message.transportMeta.agentlink_identity as Record<string, unknown>;
  assert.equal(identityMeta.epoch, 0);
  assert.ok(got.verdict.notes.some((note) => note.includes("identity chain verified")));
});
