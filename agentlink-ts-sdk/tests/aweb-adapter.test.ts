/** Unit tests for the aWeb TransportAdapter (src/adapters/aweb.ts) with a fake `aw` binary. */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
  AwebAdapter, AwebAdapterError, type AwebAdapterOptions,
} from "../src/adapters/aweb.js";

const AGENT = "agentlink://local/alice";

const FAKE_AW_SCRIPT = `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
const logPath = process.env.FAKE_AW_LOG;
let body = null;
let bodyFile = null;
const bodyIndex = args.indexOf("--body-file");
if (bodyIndex >= 0) {
  bodyFile = args[bodyIndex + 1];
  try { body = fs.readFileSync(bodyFile, "utf8"); } catch (err) { body = null; }
}
if (logPath) {
  fs.appendFileSync(logPath, JSON.stringify({
    args, body, bodyFile,
    cwd: process.cwd(),
    registry: process.env.AWID_REGISTRY_URL || null,
    custom: process.env.FAKE_AW_CUSTOM || null,
  }) + "\\n");
}
const mode = process.env.FAKE_AW_MODE || "ok";
if (mode === "fail") {
  process.stderr.write("aw: simulated failure\\n");
  process.exit(3);
}
if (mode === "badjson") {
  process.stdout.write("not json{");
  process.exit(0);
}
if (mode === "hang") {
  setInterval(() => {}, 1000);
} else if (args[0] === "mail" && args[1] === "send") {
  process.stdout.write(JSON.stringify({
    message_id: "aw-msg-123", status: "delivered",
    conversation_id: "conv-1", recipient_did: "did:key:z6MkTest",
    delivered_at: "2026-12-16T10:00:00Z",
  }));
} else if (args[0] === "mail" && args[1] === "inbox") {
  process.stdout.write(JSON.stringify({
    has_more: false,
    messages: [
      { body: "{\\"hello\\":1}", verification_status: "verified", message_id: "m1",
        conversation_id: "c1", from_alias: "alice", from_did: "did:key:zAlice",
        subject: "AgentLink 1234", created_at: "2026-12-16T10:00:00Z",
        extra_ignored: true },
      { body: "plain", verification_status: "UNVERIFIED", message_id: "m2",
        conversation_id: null, from_alias: "eve", from_did: "did:key:zEve",
        subject: "AgentLink x", created_at: "2026-12-16T10:00:01Z" },
      { body: "no-status", message_id: "m3" },
      "not-an-object",
    ],
  }));
} else {
  process.stderr.write("unsupported args: " + args.join(" "));
  process.exit(2);
}
`;

interface FakeAw {
  awBin: string;
  workspaceDir: string;
  logPath: string;
  root: string;
}

interface LogEntry {
  args: string[];
  body: string | null;
  bodyFile: string | null;
  cwd: string;
  registry: string | null;
  custom: string | null;
}

function setupFakeAw(): FakeAw {
  const root = mkdtempSync(join(tmpdir(), "agentlink-aweb-unit-"));
  const workspaceDir = join(root, "workspace");
  mkdirSync(workspaceDir);
  const awBin = join(root, "fake-aw.cjs");
  writeFileSync(awBin, FAKE_AW_SCRIPT, { encoding: "utf8" });
  chmodSync(awBin, 0o755);
  return { awBin, workspaceDir, logPath: join(root, "aw-log.jsonl"), root };
}

function makeAdapter(fake: FakeAw,
                    overrides: Partial<AwebAdapterOptions> = {}): AwebAdapter {
  return new AwebAdapter({
    awBin: fake.awBin,
    workspaceDir: fake.workspaceDir,
    agentId: AGENT,
    ...overrides,
    env: { FAKE_AW_LOG: fake.logPath, ...(overrides.env ?? {}) },
  });
}

function readLogs(logPath: string): LogEntry[] {
  if (!existsSync(logPath)) {
    return [];
  }
  return readFileSync(logPath, "utf8")
    .split("\n")
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line) as LogEntry);
}

test("constructor validates aw binary, workspace and options", () => {
  const fake = setupFakeAw();
  assert.throws(() => new AwebAdapter({
    awBin: join(fake.root, "missing-aw"),
    workspaceDir: fake.workspaceDir,
    agentId: AGENT,
  }), /aw executable not found/);
  assert.throws(() => new AwebAdapter({
    awBin: fake.awBin,
    workspaceDir: join(fake.root, "missing-workspace"),
    agentId: AGENT,
  }), /workspace dir not found/);
  assert.throws(() => new AwebAdapter({
    awBin: fake.awBin, workspaceDir: fake.workspaceDir, agentId: "   ",
  }), /agentId is required/);
  assert.throws(() => new AwebAdapter({
    awBin: fake.awBin, workspaceDir: fake.workspaceDir, agentId: AGENT, timeoutMs: 0,
  }), /timeoutMs must be a positive number/);
  assert.throws(() => new AwebAdapter({
    awBin: fake.awBin, workspaceDir: fake.workspaceDir, agentId: AGENT, registryUrl: "",
  }), /registryUrl must be a non-empty string/);

  const adapter = makeAdapter(fake);
  assert.equal(adapter.identity(), AGENT);
  assert.deepEqual(adapter.capabilities(), {
    transport: "aweb",
    durable_delivery: true,
    transport_signature: true,
    identity_verification: true,
    e2ee: true,
    native_e2ee_enabled: false,
    chat: true,
    max_body_note: "aWeb mail body carries either the plaintext AgentLink "
      + "envelope JSON or the al-e2ee-v1 CryptoEnvelope",
  });
});

test("send invokes aw mail send with body file, env and parses receipt", () => {
  const fake = setupFakeAw();
  const adapter = makeAdapter(fake, { env: { FAKE_AW_CUSTOM: "custom-value" } });
  const receipt = adapter.send("bob", '{"text":"hello 你好"}', {
    subject: "AgentLink 0199a1b2",
    agentlinkMessageId: "0199a1b2-c3d4-7e5f-8a90-112233445566",
    agentlink_trace: "trace-1",
  });
  assert.deepEqual(receipt, {
    ok: true,
    transportMessageId: "aw-msg-123",
    status: "delivered",
    error: null,
    transportMeta: {
      conversation_id: "conv-1",
      recipient_did: "did:key:z6MkTest",
      delivered_at: "2026-12-16T10:00:00Z",
      agentlink_message_id: "0199a1b2-c3d4-7e5f-8a90-112233445566",
      agentlink_trace: "trace-1",
    },
  });

  const logs = readLogs(fake.logPath);
  assert.equal(logs.length, 1);
  const entry = logs[0];
  assert.deepEqual(entry.args.slice(0, 7), [
    "mail", "send", "--to", "bob", "--subject", "AgentLink 0199a1b2", "--body-file",
  ]);
  const bodyFile = entry.args[7];
  assert.equal(entry.args.length, 9);
  assert.equal(entry.args[8], "--json");
  assert.equal(entry.body, '{"text":"hello 你好"}');
  assert.equal(entry.bodyFile, bodyFile);
  assert.equal(entry.cwd, realpathSync(fake.workspaceDir));
  assert.equal(entry.registry, "http://localhost:8010");
  assert.equal(entry.custom, "custom-value");
  // temporary body file/dir must be cleaned up after send
  assert.equal(existsSync(bodyFile), false);
  assert.equal(existsSync(dirname(bodyFile)), false);
});

test("send adds --e2ee with nativeE2ee and env overrides registryUrl", () => {
  const fake = setupFakeAw();
  const e2ee = makeAdapter(fake, {
    nativeE2ee: true,
    registryUrl: "http://127.0.0.1:9999",
  });
  const first = e2ee.send("bob", "ciphertext-body");
  assert.equal(first.ok, true);
  assert.equal(e2ee.capabilities().native_e2ee_enabled, true);
  const log1 = readLogs(fake.logPath)[0];
  assert.equal(log1.args.at(-1), "--e2ee");
  assert.equal(log1.registry, "http://127.0.0.1:9999");
  assert.equal(log1.args[5], "AgentLink"); // default subject

  // Python semantics: explicit env overrides registryUrl
  const overridden = makeAdapter(fake, {
    registryUrl: "http://127.0.0.1:9999",
    env: { AWID_REGISTRY_URL: "http://override.local:8010" },
  });
  const second = overridden.send("bob", "plain-body");
  assert.equal(second.ok, true);
  const log2 = readLogs(fake.logPath)[1];
  assert.equal(log2.registry, "http://override.local:8010");
  assert.equal(log2.args.includes("--e2ee"), false);
  assert.equal(overridden.capabilities().native_e2ee_enabled, false);
});

test("send maps failure, malformed JSON and timeout to failed receipts", () => {
  const fake = setupFakeAw();
  const failed = makeAdapter(fake, { env: { FAKE_AW_MODE: "fail" } });
  const rFail = failed.send("bob", "x");
  assert.equal(rFail.ok, false);
  assert.equal(rFail.transportMessageId, null);
  assert.equal(rFail.status, null);
  assert.deepEqual(rFail.transportMeta, {});
  assert.match(rFail.error ?? "", /aw mail send: aw: simulated failure/);
  const failedLog = readLogs(fake.logPath)[0];
  assert.equal(existsSync(failedLog.bodyFile ?? ""), false);

  const badJson = makeAdapter(fake, { env: { FAKE_AW_MODE: "badjson" } });
  const rBad = badJson.send("bob", "x");
  assert.equal(rBad.ok, false);
  assert.match(rBad.error ?? "", /^bad aw json output/);

  const hanging = makeAdapter(fake, { env: { FAKE_AW_MODE: "hang" }, timeoutMs: 150 });
  const started = Date.now();
  const rTimeout = hanging.send("bob", "x");
  const elapsed = Date.now() - started;
  assert.equal(rTimeout.ok, false);
  assert.match(rTimeout.error ?? "", /aw mail send timed out after 150ms/);
  assert.ok(elapsed < 5000, `timeout took too long: ${elapsed}ms`);
  const hangLog = readLogs(fake.logPath).at(-1);
  assert.ok(hangLog);
  assert.equal(existsSync(hangLog.bodyFile ?? ""), false);

  // argument validation
  assert.match(failed.send("", "x").error ?? "", /recipient address is required/);
  assert.match(failed.send("bob", 123 as unknown as string).error ?? "",
    /message body must be a string/);
});

test("receive maps inbox messages and verification flags", () => {
  const fake = setupFakeAw();
  const adapter = makeAdapter(fake);
  const messages = adapter.receive(7);
  assert.equal(messages.length, 3); // non-object entry skipped
  assert.deepEqual(messages[0], {
    body: '{"hello":1}',
    transport: "aweb",
    transportVerified: true,
    transportMeta: {
      message_id: "m1",
      conversation_id: "c1",
      from_alias: "alice",
      from_did: "did:key:zAlice",
      subject: "AgentLink 1234",
      created_at: "2026-12-16T10:00:00Z",
    },
  });
  assert.equal(messages[1].transportVerified, false);
  assert.equal(messages[1].body, "plain");
  assert.equal(messages[2].transportVerified, false);
  assert.deepEqual(messages[2].transportMeta, {
    message_id: "m3",
    conversation_id: null,
    from_alias: null,
    from_did: null,
    subject: null,
    created_at: null,
  });

  const log1 = readLogs(fake.logPath)[0];
  assert.deepEqual(log1.args, ["mail", "inbox", "--json", "--limit", "7"]);

  const all = adapter.receive(25, false);
  assert.equal(all.length, 3);
  const log2 = readLogs(fake.logPath)[1];
  assert.deepEqual(log2.args, [
    "mail", "inbox", "--json", "--limit", "25", "--show-all",
  ]);
});

test("receive throws AwebAdapterError on failure, bad JSON and timeout", () => {
  const fake = setupFakeAw();
  const failed = makeAdapter(fake, { env: { FAKE_AW_MODE: "fail" } });
  assert.throws(() => failed.receive(), (err: unknown) => {
    assert.ok(err instanceof AwebAdapterError);
    assert.equal(err.exitCode, 3);
    assert.equal(err.timedOut, false);
    assert.match(err.message, /aw mail inbox: aw: simulated failure/);
    return true;
  });

  const badJson = makeAdapter(fake, { env: { FAKE_AW_MODE: "badjson" } });
  assert.throws(() => badJson.receive(), (err: unknown) => {
    assert.ok(err instanceof AwebAdapterError);
    assert.equal(err.exitCode, null);
    assert.match(err.message, /bad aw inbox json output/);
    return true;
  });

  const hanging = makeAdapter(fake, { env: { FAKE_AW_MODE: "hang" }, timeoutMs: 150 });
  assert.throws(() => hanging.receive(), (err: unknown) => {
    assert.ok(err instanceof AwebAdapterError);
    assert.equal(err.timedOut, true);
    assert.match(err.message, /aw mail inbox timed out after 150ms/);
    return true;
  });
});
