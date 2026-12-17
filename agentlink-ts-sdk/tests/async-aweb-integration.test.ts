/**
 * Real-stack integration test for the async transport/node path:
 * AsyncAwebAdapter + AsyncAgentLinkNode + createNodePoller at a 100ms interval
 * must receive an E2EE message without blocking the event loop (heartbeat gap
 * < 20ms). Auto-skips when the local Docker aWeb stack is unavailable.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  AsyncAgentLinkNode, CryptoContext, KeyStore, PeerKeyRing, buildEnvelope,
  createNodePoller, isCryptoEnvelope,
} from "../src/index.js";
import type { ProcessedMessage } from "../src/index.js";
import { AsyncAwebAdapter } from "../src/adapters/aweb.js";

const POC = fileURLToPath(new URL("../../../agentlink-poc/", import.meta.url));
const AW_BIN = join(POC, "tools", "node_modules", ".bin", "aw");
const ALICE_WS = join(POC, "workspaces", "alice");
const BOB_WS = join(POC, "workspaces", "bob");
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

const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms));

interface Heartbeat {
  stop: () => {
    maxGapMs: number; ticks: number; elapsedMs: number;
    gaps: Array<{ atMs: number; gapMs: number }>;
  };
}

function startHeartbeat(intervalMs = 5): Heartbeat {
  const started = performance.now();
  let lastTick = started;
  const gaps: Array<{ atMs: number; gapMs: number }> = [];
  let ticks = 0;
  const timer = setInterval(() => {
    const now = performance.now();
    gaps.push({ atMs: Math.round((now - started) * 10) / 10, gapMs: now - lastTick });
    lastTick = now;
    ticks += 1;
  }, intervalMs);
  return {
    stop() {
      clearInterval(timer);
      const end = performance.now();
      gaps.push({ atMs: Math.round((end - started) * 10) / 10, gapMs: end - lastTick });
      const maxGap = gaps.reduce((max, entry) => Math.max(max, entry.gapMs), 0);
      return {
        maxGapMs: Math.round(maxGap * 10) / 10,
        ticks,
        elapsedMs: Math.round((end - started) * 10) / 10,
        gaps,
      };
    },
  };
}

test("real aWeb: async node E2EE roundtrip under 100ms polling keeps event loop gap < 20ms",
  { skip }, async (t) => {
    const tag = randomBytes(4).toString("hex");
    const aliceId = `agentlink://ts.example/async-alice-${tag}`;
    const bobId = `agentlink://ts.example/async-bob-${tag}`;
    const dir = mkdtempSync(join(tmpdir(), "agentlink-async-aweb-it-"));
    const aliceKs = KeyStore.generate(aliceId);
    const bobKs = KeyStore.generate(bobId);
    const ring = new PeerKeyRing([aliceKs.publicBundle(), bobKs.publicBundle()]);
    const aliceCtx = new CryptoContext(aliceKs, ring);
    const bobCtx = new CryptoContext(bobKs, ring);

    const alice = new AsyncAgentLinkNode(
      aliceId,
      new AsyncAwebAdapter({ awBin: AW_BIN, workspaceDir: ALICE_WS, agentId: aliceId }),
      {
        stateDir: join(dir, "alice-state"),
        addressBook: { [bobId]: "bob" },
        crypto: aliceCtx,
        keystore: aliceKs,
      },
    );
    const bobAdapter = new AsyncAwebAdapter({
      awBin: AW_BIN, workspaceDir: BOB_WS, agentId: bobId,
    });
    assert.equal(bobAdapter.identity(), bobId);
    assert.equal(bobAdapter.capabilities().transport, "aweb");
    assert.equal(bobAdapter.capabilities().native_e2ee_enabled, false);
    const bob = new AsyncAgentLinkNode(bobId, bobAdapter, {
      stateDir: join(dir, "bob-state"),
      addressBook: { [aliceId]: "alice" },
      crypto: bobCtx,
    });

    // Drain any historical unread mail before measuring steady-state polling.
    for (let i = 0; i < 10; i += 1) {
      const drained = await bob.receiveAndProcess({ limit: 200 });
      if (drained.length === 0) {
        break;
      }
    }

    // Warm up the E2EE open/signature-verify path (crypto init + JIT) and the
    // poller/adapter machinery outside the measured heartbeat window.
    const warmBody = aliceCtx.sealEnvelope(buildEnvelope({
      sender: aliceId, recipients: [bobId], text: "warmup", idempotencyKey: "warmup",
    }), bobId);
    assert.equal(bobCtx.openEnvelope(warmBody).info.app_signature_verified, true);

    let targetTransportId: string | null = null;
    let resolveFound!: (value: ProcessedMessage) => void;
    const foundPromise = new Promise<ProcessedMessage>((resolve) => {
      resolveFound = resolve;
    });
    const received: ProcessedMessage[] = [];
    const poller = createNodePoller(bob, {
      intervalMs: 100,
      limit: 200,
      onBatch: (results) => {
        for (const result of results) {
          received.push(result);
          if (targetTransportId !== null &&
              result.message.transportMeta.message_id === targetTransportId) {
            resolveFound(result);
          }
        }
      },
    });
    poller.start();
    await sleep(250);
    await sleep(30);
    const heartbeat = startHeartbeat(5);
    let timeoutHandle: NodeJS.Timeout | undefined;
    try {
      // Let several empty poll cycles run under the heartbeat before sending.
      await sleep(600);
      const receipt = await alice.sendText(bobId, `async-poll-${tag}`, {
        idempotencyKey: `async-poll-it-${tag}`,
      });
      assert.equal(receipt.ok, true, receipt.error ?? "");
      assert.equal(receipt.status, "delivered");
      const transportId = receipt.transportMessageId;
      assert.ok(transportId, "missing aWeb transport message id");
      targetTransportId = transportId;
      // The message may already have been consumed by a poll that raced sendText.
      const existing = received.find((result) =>
        result.message.transportMeta.message_id === transportId);
      if (existing) {
        resolveFound(existing);
      }
      const got = await Promise.race([
        foundPromise,
        new Promise<never>((_, reject) => {
          timeoutHandle = setTimeout(
            () => reject(new Error("async message not polled within 15s")), 15_000);
        }),
      ]);
      // Keep polling a couple more cycles while the heartbeat still measures.
      await sleep(300);
      assert.equal(got.verdict.ok, true, got.verdict.notes.join("; "));
      assert.equal(got.message.transport, "aweb");
      assert.equal(got.message.transportVerified, true);
      assert.equal(isCryptoEnvelope(got.message.body), true);
      const cryptoMeta = got.message.transportMeta.agentlink_crypto as Record<string, unknown>;
      assert.equal(cryptoMeta.app_signature_verified, true);
      assert.ok(got.verdict.notes.some((note) => note.includes("E2EE opened")));
      assert.ok(got.verdict.statesVisited.includes("Replied"));
      const statusBeforeStop = poller.status();
      assert.equal(statusBeforeStop.errors, 0);
      assert.ok(statusBeforeStop.polls >= 4,
        `expected multiple 100ms poll cycles, got ${statusBeforeStop.polls}`);
    } finally {
      if (timeoutHandle) {
        clearTimeout(timeoutHandle);
      }
      await poller.stopAndWait();
    }

    const beat = heartbeat.stop();
    const status = poller.status();
    // Robust metric: drop the single largest 5ms-tick gap (one host scheduling
    // hiccup), then require the next-largest gap < 20ms. A blocking adapter
    // stalls on every 100ms poll, so its second-largest gap stays ~25-30ms.
    const sortedGaps = beat.gaps.map((g) => g.gapMs).sort((a, b) => b - a);
    const maxGap = sortedGaps[0] ?? 0;
    const trimmedMaxGap = sortedGaps[1] ?? maxGap;
    const outliers = [...beat.gaps].sort((a, b) => b.gapMs - a.gapMs).slice(0, 3)
      .map((g) => `${g.gapMs.toFixed(1)}ms@${g.atMs}ms`).join(", ");
    t.diagnostic(
      `async poll heartbeat: maxGap=${maxGap.toFixed(1)}ms `
      + `trimmedMaxGap=${trimmedMaxGap.toFixed(1)}ms ticks=${beat.ticks} `
      + `elapsed=${beat.elapsedMs}ms polls=${status.polls} items=${status.items} `
      + `outliers=[${outliers}]`);
    assert.equal(status.running, false);
    assert.equal(status.inFlight, false);
    assert.equal(status.nextPollAt, null);
    assert.equal(status.errors, 0);
    assert.ok(status.polls >= 4);
    assert.ok(status.successes >= 4);
    assert.ok(status.items >= 1);
    assert.ok(beat.ticks >= 50, `too few heartbeat ticks: ${beat.ticks}`);
    assert.ok(trimmedMaxGap < 20,
      `event loop blocked during 100ms polling: trimmedMaxGap=${trimmedMaxGap.toFixed(1)}ms`);
    assert.ok(maxGap < 60,
      `event loop stalled: maxGap=${maxGap.toFixed(1)}ms`);
  });
