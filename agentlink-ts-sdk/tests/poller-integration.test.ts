/**
 * Integration test: PollingRunner + real AwebAdapter against the local aWeb
 * stack. Auto-skips when the Docker stack or the `aw` binary is unavailable.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { AgentLinkNode, KeyStore, createNodePoller } from "../src/index.js";
import type { ProcessedMessage } from "../src/index.js";
import { AwebAdapter } from "../src/adapters/aweb.js";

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

test("real aWeb: createNodePoller polls aWeb inbox, delivers messages and stops",
  { skip }, async () => {
    const tag = randomBytes(4).toString("hex");
    const aliceId = `agentlink://ts.example/poller-alice-${tag}`;
    const bobId = `agentlink://ts.example/poller-bob-${tag}`;
    const dir = mkdtempSync(join(tmpdir(), "agentlink-poller-it-"));
    const aliceKs = KeyStore.generate(aliceId);

    const alice = new AgentLinkNode(
      aliceId,
      new AwebAdapter({ awBin: AW_BIN, workspaceDir: ALICE_WS, agentId: aliceId }),
      {
        stateDir: join(dir, "alice-state"),
        addressBook: { [bobId]: "bob" },
        keystore: aliceKs,
      },
    );
    const bob = new AgentLinkNode(
      bobId,
      new AwebAdapter({ awBin: AW_BIN, workspaceDir: BOB_WS, agentId: bobId }),
      {
        stateDir: join(dir, "bob-state"),
        addressBook: { [aliceId]: "alice" },
      },
    );

    const receipt = alice.sendText(bobId, `poller-${tag}`, {
      idempotencyKey: `poller-it-${tag}`,
    });
    assert.equal(receipt.ok, true, receipt.error ?? "");
    assert.equal(receipt.status, "delivered");
    const transportId = receipt.transportMessageId;
    assert.ok(transportId, "missing aWeb transport message id");

    let resolveFound!: (value: ProcessedMessage) => void;
    const foundPromise = new Promise<ProcessedMessage>((resolve) => {
      resolveFound = resolve;
    });
    let timeoutHandle: NodeJS.Timeout | undefined;
    const poller = createNodePoller(bob, {
      intervalMs: 150,
      limit: 200,
      onBatch: (results) => {
        for (const result of results) {
          if (result.message.transportMeta.message_id === transportId) {
            resolveFound(result);
          }
        }
      },
    });

    poller.start();
    try {
      const got = await Promise.race([
        foundPromise,
        new Promise<never>((_, reject) => {
          timeoutHandle = setTimeout(
            () => reject(new Error("message not polled within 20s")), 20_000);
        }),
      ]);
      assert.equal(got.verdict.ok, true, got.verdict.notes.join("; "));
      assert.equal(got.message.transport, "aweb");
      assert.equal(got.message.transportVerified, true);
      assert.ok(got.verdict.statesVisited.includes("Replied"));
    } finally {
      if (timeoutHandle) {
        clearTimeout(timeoutHandle);
      }
      await poller.stopAndWait();
    }

    const status = poller.status();
    assert.equal(status.running, false);
    assert.equal(status.inFlight, false);
    assert.equal(status.nextPollAt, null);
    assert.equal(status.errors, 0);
    assert.ok(status.polls >= 1);
    assert.ok(status.successes >= 1);
    assert.ok(status.items >= 1);
    assert.ok(status.lastPollAt);
  });
