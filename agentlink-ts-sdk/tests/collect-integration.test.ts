/**
 * Integration test: auto-collect a verification bundle from a real local aWeb
 * stack (E2EE message in Bob's inbox + Bob's gateway audit log + receipts).
 * Auto-skips when the Docker stack or the `aw` binary is unavailable.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  AgentLinkNode, CryptoContext, IdentityRegistry, IdentityStore, KeyStore,
  PeerKeyRing, signReceipt, verifyBundle,
} from "../src/index.js";
import type { ProcessedMessage } from "../src/index.js";
import { AwebAdapter } from "../src/adapters/aweb.js";

const POC = fileURLToPath(new URL("../../../agentlink-poc/", import.meta.url));
const AW_BIN = join(POC, "tools", "node_modules", ".bin", "aw");
const ALICE_WS = join(POC, "workspaces", "alice");
const BOB_WS = join(POC, "workspaces", "bob");
const HEALTH_URL = "http://localhost:8000/health";
const VERIFY_CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));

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
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  return null;
}

test("real aWeb: collect CLI auto-gathers chains, E2EE inbox message, receipts and audit",
  { skip }, async () => {
    const tag = randomBytes(4).toString("hex");
    const aliceId = `agentlink://ts.example/alice-${tag}`;
    const bobId = `agentlink://ts.example/bob-${tag}`;
    const dir = mkdtempSync(join(tmpdir(), "agentlink-collect-it-"));

    const aliceKs = KeyStore.generate(aliceId);
    const bobKs = KeyStore.generate(bobId);
    const aliceIdentityPath = join(dir, "alice-identity.json");
    const bobIdentityPath = join(dir, "bob-identity.json");
    const aliceStore = IdentityStore.create(aliceId, aliceKs, [
      { transport: "aweb", address: "local/alice" },
    ], { path: aliceIdentityPath });
    const bobStore = IdentityStore.create(bobId, bobKs, [
      { transport: "aweb", address: "local/bob" },
    ], { path: bobIdentityPath });
    const registryPath = join(dir, "registry.json");
    const registry = new IdentityRegistry(registryPath);
    assert.equal(registry.publish(aliceStore.exportChain()).ok, true);
    assert.equal(registry.publish(bobStore.exportChain()).ok, true);
    registry.save();

    const ring = new PeerKeyRing([aliceKs.publicBundle(), bobKs.publicBundle()]);
    const peersPath = join(dir, "peers.json");
    ring.save(peersPath);
    const bobKeystorePath = join(dir, "bob-ks.json");
    bobKs.save(bobKeystorePath);

    const aliceStateDir = join(dir, "alice-state");
    const bobStateDir = join(dir, "bob-state");
    const alice = new AgentLinkNode(
      aliceId,
      new AwebAdapter({ awBin: AW_BIN, workspaceDir: ALICE_WS, agentId: aliceId }),
      {
        stateDir: aliceStateDir,
        addressBook: { [bobId]: "bob" },
        crypto: new CryptoContext(aliceKs, ring),
        keystore: aliceKs,
      },
    );
    const bob = new AgentLinkNode(
      bobId,
      new AwebAdapter({ awBin: AW_BIN, workspaceDir: BOB_WS, agentId: bobId }),
      {
        stateDir: bobStateDir,
        addressBook: { [aliceId]: "alice" },
        crypto: new CryptoContext(bobKs, ring),
        identityRegistry: registry,
        requireIdentity: true,
      },
    );

    const receipt = alice.sendText(bobId, `collect-me-${tag}`, {
      idempotencyKey: `collect-it-${tag}`,
    });
    assert.equal(receipt.ok, true, receipt.error ?? "");
    assert.equal(receipt.status, "delivered");
    const transportId = receipt.transportMessageId;
    assert.ok(transportId, "missing aWeb transport message id");

    const got = await waitForMessage(bob, transportId);
    assert.ok(got, "message not received within 30s");
    assert.equal(got.verdict.ok, true, got.verdict.notes.join("; "));
    const messageId = got.verdict.messageId;
    assert.ok(messageId, "verdict has no message_id");
    assert.ok((got.message.transportMeta.agentlink_crypto as Record<string, unknown>)
      .app_signature_verified === true);

    // receipts file: one signed receipt from Bob + one unsigned receipt
    const now = new Date().toISOString();
    const signedReceipt = signReceipt({
      protocol: "agentlink", protocol_version: "1.0.0",
      message_id: messageId, state: "delivered", actor: bobId,
      occurred_at: now, detail: "collect integration",
    }, bobKs);
    const unsignedReceipt = {
      protocol: "agentlink", protocol_version: "1.0.0",
      message_id: messageId, state: "read", actor: bobId,
      occurred_at: now, detail: "manual",
    };
    const receiptsPath = join(dir, "receipts.jsonl");
    writeFileSync(receiptsPath,
      JSON.stringify(signedReceipt) + "\n" + JSON.stringify(unsignedReceipt) + "\n", "utf8");

    // Bob's gateway wrote audit.jsonl while processing the message
    const auditPath = join(bobStateDir, "audit.jsonl");
    assert.ok(existsSync(auditPath), "gateway audit log missing");
    assert.ok(readFileSync(auditPath, "utf8").includes(messageId));

    const bundlePath = join(dir, "collected-bundle.json");
    const cli = spawnSync(process.execPath, [
      VERIFY_CLI, "collect",
      "--identity", bobIdentityPath,
      "--registry", registryPath,
      "--keystore", bobKeystorePath,
      "--aw-bin", AW_BIN,
      "--workspace", BOB_WS,
      "--agent-id", bobId,
      "--peers", peersPath,
      "--receipts", receiptsPath,
      "--state-dir", bobStateDir,
      "--limit", "200",
      "--no-snapshot",
      "-o", bundlePath,
    ], { encoding: "utf8", timeout: 60_000 });
    assert.equal(cli.status, 0, cli.stderr);
    assert.match(cli.stderr, /messages=1\//);
    assert.match(cli.stderr, /signed=1/);
    assert.ok(existsSync(bundlePath), "bundle file not written");

    const bundle = JSON.parse(readFileSync(bundlePath, "utf8"));
    assert.equal(bundle.identities.length, 2);
    const verified = verifyBundle(bundle);
    assert.equal(verified.ok, true, verified.toText());
    assert.equal(verified.summary.messages, 1);
    assert.equal(verified.summary.signed_receipts, 1);
    assert.ok(verified.summary.receipts >= 6, `receipts=${verified.summary.receipts}`);
    const auditReceipts = (bundle.messages[0].receipts as Array<Record<string, unknown>>)
      .filter((r) => r.detail === "gateway audit");
    assert.ok(auditReceipts.length >= 4, `audit receipts=${auditReceipts.length}`);

    // offline verify via CLI as well
    const verifyRun = spawnSync(process.execPath, [VERIFY_CLI, "verify", bundlePath], {
      encoding: "utf8", timeout: 30_000,
    });
    assert.equal(verifyRun.status, 0, verifyRun.stdout + verifyRun.stderr);
    assert.ok(verifyRun.stdout.includes("PASS"));
  });
