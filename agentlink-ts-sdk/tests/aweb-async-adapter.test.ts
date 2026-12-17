/** Unit tests for the async aWeb adapter (AsyncAwebAdapter) with a fake `aw` binary. */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync,
  unlinkSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
  AwebAdapter, AwebAdapterError, AsyncAwebAdapter,
  type AwebAdapterOptions,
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
} else {
  const respond = () => {
    if (args[0] === "mail" && args[1] === "send") {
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
  };
  if (mode === "slow") {
    setTimeout(respond, 160);
  } else {
    respond();
  }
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
  const root = mkdtempSync(join(tmpdir(), "agentlink-aweb-async-unit-"));
  const workspaceDir = join(root, "workspace");
  mkdirSync(workspaceDir);
  const awBin = join(root, "fake-aw.cjs");
  writeFileSync(awBin, FAKE_AW_SCRIPT, { encoding: "utf8" });
  chmodSync(awBin, 0o755);
  return { awBin, workspaceDir, logPath: join(root, "aw-log.jsonl"), root };
}

function makeOptions(fake: FakeAw,
                     overrides: Partial<AwebAdapterOptions> = {}): AwebAdapterOptions {
  return {
    awBin: fake.awBin,
    workspaceDir: fake.workspaceDir,
    agentId: AGENT,
    ...overrides,
    env: { FAKE_AW_LOG: fake.logPath, ...(overrides.env ?? {}) },
  };
}

function makeSync(fake: FakeAw, overrides: Partial<AwebAdapterOptions> = {}): AwebAdapter {
  return new AwebAdapter(makeOptions(fake, overrides));
}

function makeAsync(fake: FakeAw,
                  overrides: Partial<AwebAdapterOptions> = {}): AsyncAwebAdapter {
  return new AsyncAwebAdapter(makeOptions(fake, overrides));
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

async function expectAsyncAwebError(fn: () => Promise<unknown>): Promise<AwebAdapterError> {
  try {
    await fn();
  } catch (ex) {
    assert.ok(ex instanceof AwebAdapterError, `expected AwebAdapterError, got ${String(ex)}`);
    return ex;
  }
  assert.fail("expected AwebAdapterError");
}

test("AsyncAwebAdapter validates options and reports identity/capabilities like sync", () => {
  const fake = setupFakeAw();
  assert.throws(() => new AsyncAwebAdapter({
    awBin: join(fake.root, "missing-aw"),
    workspaceDir: fake.workspaceDir,
    agentId: AGENT,
  }), /aw executable not found/);
  assert.throws(() => new AsyncAwebAdapter({
    awBin: fake.awBin,
    workspaceDir: join(fake.root, "missing-workspace"),
    agentId: AGENT,
  }), /workspace dir not found/);
  assert.throws(() => new AsyncAwebAdapter({
    awBin: fake.awBin, workspaceDir: fake.workspaceDir, agentId: "  ",
  }), /agentId is required/);
  assert.throws(() => new AsyncAwebAdapter({
    awBin: fake.awBin, workspaceDir: fake.workspaceDir, agentId: AGENT, timeoutMs: 0,
  }), /timeoutMs must be a positive number/);
  assert.throws(() => new AsyncAwebAdapter({
    awBin: fake.awBin, workspaceDir: fake.workspaceDir, agentId: AGENT, registryUrl: "",
  }), /registryUrl must be a non-empty string/);

  const sync = makeSync(fake);
  const asyncAdapter = makeAsync(fake);
  assert.equal(asyncAdapter.identity(), AGENT);
  assert.deepEqual(asyncAdapter.capabilities(), sync.capabilities());
  assert.equal(asyncAdapter.awBin, sync.awBin);
  assert.equal(asyncAdapter.workspaceDir, sync.workspaceDir);
  assert.equal(asyncAdapter.registryUrl, sync.registryUrl);
  assert.equal(asyncAdapter.timeoutMs, sync.timeoutMs);
  assert.equal(asyncAdapter.nativeE2ee, sync.nativeE2ee);
});

test("AsyncAwebAdapter send matches sync receipt/args/env and cleans temp body files", async () => {
  const fake = setupFakeAw();
  const sync = makeSync(fake);
  const asyncAdapter = makeAsync(fake);
  const body = '{"text":"hello 你好"}';
  const options = {
    subject: "AgentLink 0199a1b2",
    agentlinkMessageId: "0199a1b2-c3d4-7e5f-8a90-112233445566",
    agentlink_trace: "trace-1",
  };

  const syncReceipt = sync.send("bob", body, options);
  const asyncReceipt = await asyncAdapter.send("bob", body, options);
  assert.deepEqual(asyncReceipt, syncReceipt);
  assert.deepEqual(asyncReceipt, {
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
  assert.equal(logs.length, 2);
  for (const entry of logs) {
    assert.deepEqual(entry.args.slice(0, 7), [
      "mail", "send", "--to", "bob", "--subject", "AgentLink 0199a1b2", "--body-file",
    ]);
    assert.equal(entry.args.length, 9);
    assert.equal(entry.args[8], "--json");
    assert.equal(entry.body, body);
    assert.equal(entry.cwd, realpathSync(fake.workspaceDir));
    assert.equal(entry.registry, "http://localhost:8010");
    assert.equal(existsSync(entry.bodyFile ?? ""), false);
    assert.equal(existsSync(dirname(entry.bodyFile ?? "")), false);
  }

  // native --e2ee + explicit env registry override (Python semantics)
  const e2ee = makeAsync(fake, {
    nativeE2ee: true,
    registryUrl: "http://127.0.0.1:9999",
    env: { AWID_REGISTRY_URL: "http://override.local:8010", FAKE_AW_CUSTOM: "custom" },
  });
  const e2eeReceipt = await e2ee.send("bob", "cipher", {});
  assert.equal(e2eeReceipt.ok, true);
  assert.equal(e2ee.capabilities().native_e2ee_enabled, true);
  const e2eeLog = readLogs(fake.logPath).at(-1);
  assert.ok(e2eeLog);
  assert.equal(e2eeLog.args.at(-1), "--e2ee");
  assert.equal(e2eeLog.args[5], "AgentLink"); // default subject
  assert.equal(e2eeLog.registry, "http://override.local:8010");
  assert.equal(e2eeLog.custom, "custom");

  const invalidTo = await asyncAdapter.send("", "x");
  assert.equal(invalidTo.ok, false);
  assert.match(invalidTo.error ?? "", /recipient address is required/);
  const invalidBody = await asyncAdapter.send("bob", 123 as unknown as string);
  assert.equal(invalidBody.ok, false);
  assert.match(invalidBody.error ?? "", /message body must be a string/);
});

test("AsyncAwebAdapter send maps failures, malformed JSON, timeout and spawn errors", async () => {
  const fake = setupFakeAw();
  const failing = makeAsync(fake, { env: { FAKE_AW_MODE: "fail" } });
  const failed = await failing.send("bob", "x");
  assert.deepEqual(failed, {
    ok: false, transportMessageId: null, status: null,
    error: "aw mail send: aw: simulated failure", transportMeta: {},
  });
  const failLog = readLogs(fake.logPath).at(-1);
  assert.ok(failLog);
  assert.equal(existsSync(failLog.bodyFile ?? ""), false);

  const badJson = makeAsync(fake, { env: { FAKE_AW_MODE: "badjson" } });
  const bad = await badJson.send("bob", "x");
  assert.equal(bad.ok, false);
  assert.match(bad.error ?? "", /^bad aw json output/);

  const hanging = makeAsync(fake, { env: { FAKE_AW_MODE: "hang" }, timeoutMs: 150 });
  const started = Date.now();
  const timedOut = await hanging.send("bob", "x");
  const elapsed = Date.now() - started;
  assert.equal(timedOut.ok, false);
  assert.match(timedOut.error ?? "", /aw mail send timed out after 150ms/);
  assert.ok(elapsed < 5000, `timeout took too long: ${elapsed}ms`);
  const hangLog = readLogs(fake.logPath).at(-1);
  assert.ok(hangLog);
  assert.equal(existsSync(hangLog.bodyFile ?? ""), false);

  // spawn 'error' event: binary disappears after construction
  const fake2 = setupFakeAw();
  const disappearing = makeAsync(fake2);
  unlinkSync(fake2.awBin);
  const spawnFailed = await disappearing.send("bob", "x");
  assert.equal(spawnFailed.ok, false);
  assert.match(spawnFailed.error ?? "", /^aw mail send failed:/);
  const receiveErr = await expectAsyncAwebError(() => disappearing.receive());
  assert.match(receiveErr.message, /^aw mail inbox failed:/);
  assert.equal(receiveErr.exitCode, null);
});

test("AsyncAwebAdapter receive matches sync mapping, args and error taxonomy", async () => {
  const fake = setupFakeAw();
  const sync = makeSync(fake);
  const asyncAdapter = makeAsync(fake);

  const syncMessages = sync.receive(7);
  const asyncMessages = await asyncAdapter.receive(7);
  assert.deepEqual(asyncMessages, syncMessages);
  assert.equal(asyncMessages.length, 3);
  assert.deepEqual(asyncMessages[0], {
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
  assert.equal(asyncMessages[1].transportVerified, false);
  assert.equal(asyncMessages[2].transportVerified, false);
  assert.deepEqual(asyncMessages[2].transportMeta, {
    message_id: "m3", conversation_id: null, from_alias: null,
    from_did: null, subject: null, created_at: null,
  });

  const all = await asyncAdapter.receive(25, false);
  assert.equal(all.length, 3);
  const logs = readLogs(fake.logPath);
  assert.deepEqual(logs[0].args, ["mail", "inbox", "--json", "--limit", "7"]);
  assert.deepEqual(logs[1].args, ["mail", "inbox", "--json", "--limit", "7"]);
  assert.deepEqual(logs[2].args, ["mail", "inbox", "--json", "--limit", "25", "--show-all"]);

  const failing = makeAsync(fake, { env: { FAKE_AW_MODE: "fail" } });
  const failed = await expectAsyncAwebError(() => failing.receive());
  assert.equal(failed.exitCode, 3);
  assert.equal(failed.timedOut, false);
  assert.match(failed.message, /^aw mail inbox: aw: simulated failure$/);

  const badJson = makeAsync(fake, { env: { FAKE_AW_MODE: "badjson" } });
  const bad = await expectAsyncAwebError(() => badJson.receive());
  assert.equal(bad.exitCode, null);
  assert.match(bad.message, /^bad aw inbox json output/);

  const hanging = makeAsync(fake, { env: { FAKE_AW_MODE: "hang" }, timeoutMs: 150 });
  const timeout = await expectAsyncAwebError(() => hanging.receive());
  assert.equal(timeout.timedOut, true);
  assert.match(timeout.message, /^aw mail inbox timed out after 150ms$/);
});

test("AsyncAwebAdapter.receive does not block the event loop while aw is slow", async () => {
  const fake = setupFakeAw();
  const adapter = makeAsync(fake, {
    env: { FAKE_AW_MODE: "slow" },
    timeoutMs: 5000,
  });
  let ticks = 0;
  const timer = setInterval(() => { ticks += 1; }, 10);
  const started = Date.now();
  try {
    const messages = await adapter.receive(5);
    assert.equal(messages.length, 3);
  } finally {
    clearInterval(timer);
  }
  const elapsed = Date.now() - started;
  assert.ok(elapsed >= 100, `expected slow response, elapsed=${elapsed}ms`);
  assert.ok(ticks >= 3, `event loop was blocked: only ${ticks} timer ticks in ${elapsed}ms`);
});
