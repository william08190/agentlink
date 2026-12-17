/** CLI tests for the TypeScript human console (src/console-cli.ts). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import {
  existsSync, mkdtempSync, readFileSync, statSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  IdentityRegistry, IdentityStore, KeyStore, defaultPolicy,
} from "../src/index.js";
import { loadUsers, verifyPassword } from "../src/console.js";

const CLI = fileURLToPath(new URL("../src/console-cli.js", import.meta.url));
const ALICE = "agentlink://console-cli.example/alice";
const BOB = "agentlink://console-cli.example/bob";

function tmp(): string {
  return mkdtempSync(join(tmpdir(), "agentlink-console-cli-"));
}

function run(args: string[], input?: string) {
  const result = spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    input,
    env: { ...process.env, AGENTLINK_CONSOLE_PASSWORD: "" },
  });
  return { code: result.status ?? -1, out: result.stdout ?? "", err: result.stderr ?? "" };
}

function setupFixture(dir: string) {
  const aliceKs = KeyStore.generate(ALICE);
  const bobKs = KeyStore.generate(BOB);
  const identityPath = join(dir, "identity.json");
  const aliceStore = IdentityStore.create(ALICE, aliceKs, [
    { transport: "aweb", address: "a/alice", host_id: "ws-1" },
  ], { path: identityPath });
  const keystorePath = join(dir, "keystore.json");
  aliceKs.save(keystorePath);
  const policyPath = join(dir, "policy.json");
  writeFileSync(policyPath, JSON.stringify(defaultPolicy(), null, 2) + "\n", "utf8");
  const registryPath = join(dir, "registry.json");
  const registry = new IdentityRegistry(registryPath);
  assert.equal(registry.publish(aliceStore.exportChain()).ok, true);
  const bobStore = IdentityStore.create(BOB, bobKs, [
    { transport: "aweb", address: "a/bob" },
  ]);
  assert.equal(registry.publish(bobStore.exportChain()).ok, true);
  registry.save();
  return { identityPath, keystorePath, policyPath, registryPath };
}

test("console-cli status and export render state; usage errors exit 2", () => {
  const dir = tmp();
  const fixture = setupFixture(dir);
  const common = [
    "--identity", fixture.identityPath,
    "--keystore", fixture.keystorePath,
    "--policy", fixture.policyPath,
    "--registry", fixture.registryPath,
  ];
  const status = run(["status", ...common]);
  assert.equal(status.code, 0, status.err);
  assert.ok(status.out.includes("== AgentLink Console =="));
  assert.ok(status.out.includes(`Identity: ${ALICE}`));
  assert.ok(status.out.includes("Policy:"));
  assert.ok(status.out.includes("Registry: 2 agent chain(s)"));

  const reportPath = join(dir, "nested", "report.html");
  const exported = run(["export", "-o", reportPath, ...common]);
  assert.equal(exported.code, 0, exported.err);
  assert.ok(exported.out.includes("report written:"));
  assert.ok(existsSync(reportPath));
  const html = readFileSync(reportPath, "utf8");
  assert.ok(html.startsWith("<!doctype html>"));
  assert.ok(html.includes("Identity chain"));
  assert.ok(html.includes("Policy editor") === false); // export is read-only report
  assert.ok(html.includes(">Identity<") || html.includes("Identity chain"));

  const noOutput = run(["export", ...common]);
  assert.equal(noOutput.code, 2);
  assert.match(noOutput.err, /requires -o\/--output/);

  assert.equal(run(["--help"]).code, 0);
  assert.equal(run(["help"]).code, 0);
  assert.equal(run([]).code, 2);
  assert.equal(run(["bogus"]).code, 2);
  assert.equal(run(["status", "extra", ...common]).code, 2);
  assert.equal(run(["status", "--bogus", ...common]).code, 2);
});

test("console-cli add-user reads the password from stdin and writes 0600 users", () => {
  const dir = tmp();
  const usersPath = join(dir, "users.json");
  const first = run([
    "add-user", "--users", usersPath, "--username", "alice",
    "--role", "admin", "--password-stdin",
  ], "alicepass1\n");
  assert.equal(first.code, 0, first.err);
  assert.ok(first.out.includes("user added: alice (admin)"));
  assert.equal(statSync(usersPath).mode & 0o777, 0o600);
  let users = loadUsers(usersPath);
  assert.equal(users.alice.role, "admin");
  assert.equal(verifyPassword("alicepass1", users.alice.password_hash), true);

  const second = run([
    "add-user", "--users", usersPath, "--username", "bob",
    "--role", "viewer", "--password-stdin",
  ], "bobpass12\n");
  assert.equal(second.code, 0, second.err);
  users = loadUsers(usersPath);
  assert.equal(Object.keys(users).sort().join(","), "alice,bob");

  const short = run([
    "add-user", "--users", usersPath, "--username", "carol",
    "--password-stdin",
  ], "short\n");
  assert.equal(short.code, 2);
  assert.match(short.err, /at least 8 characters/);

  const noPassword = run([
    "add-user", "--users", usersPath, "--username", "carol",
  ]);
  assert.equal(noPassword.code, 2);
  assert.match(noPassword.err, /--password-stdin/);

  const badRole = run([
    "add-user", "--users", usersPath, "--username", "carol",
    "--role", "root", "--password-stdin",
  ], "carolpass1\n");
  assert.equal(badRole.code, 2);
  assert.match(badRole.err, /--role must be one of/);

  const missingUsername = run([
    "add-user", "--users", usersPath, "--password-stdin",
  ], "carolpass1\n");
  assert.equal(missingUsername.code, 2);

  const badName = run([
    "add-user", "--users", usersPath, "--username", "bad name",
    "--password-stdin",
  ], "carolpass1\n");
  assert.equal(badName.code, 2);
  assert.match(badName.err, /add-user failed: username must match/);
});

test("console-cli serve fails cleanly when the users file is invalid", () => {
  const dir = tmp();
  const badUsers = join(dir, "bad-users.json");
  writeFileSync(badUsers, JSON.stringify({ version: 2, users: {} }), "utf8");
  const res = run(["serve", "--port", "0", "--users", badUsers]);
  assert.equal(res.code, 2);
  assert.match(res.err, /console serve failed: users file must be an object with version=1/);
});

test("console-cli serve starts, serves requests and shuts down on SIGTERM", async () => {
  const dir = tmp();
  const fixture = setupFixture(dir);
  const child = spawn(process.execPath, [
    CLI, "serve", "--host", "127.0.0.1", "--port", "0",
    "--identity", fixture.identityPath,
    "--keystore", fixture.keystorePath,
    "--policy", fixture.policyPath,
    "--registry", fixture.registryPath,
  ], { stdio: ["ignore", "pipe", "pipe"] });

  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk: string) => { stderr += chunk; });
  const url = await new Promise<string>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`console serve did not start in time; stderr=${stderr}`));
    }, 8_000);
    child.stdout.on("data", (chunk: string) => {
      stdout += chunk;
      const match = stdout.match(/AgentLink console: (http:\/\/127\.0\.0\.1:\d+\/)/);
      if (match) {
        clearTimeout(timer);
        resolve(match[1]);
      }
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`console serve exited early (${code}); stderr=${stderr}`));
    });
  });

  try {
    const me = await fetch(`${url}api/me`);
    assert.equal(me.status, 200);
    const meJson = await me.json() as Record<string, unknown>;
    assert.equal(meJson.username, "local");
    assert.equal(meJson.role, "admin");
    assert.equal(meJson.auth_required, false);

    const state = await fetch(`${url}api/state`);
    assert.equal(state.status, 200);
    const stateJson = await state.json() as Record<string, any>;
    assert.equal(stateJson.identity.agent_id, ALICE);
  } finally {
    child.kill("SIGTERM");
  }
  const code = await new Promise<number | null>((resolve) => {
    child.once("exit", (exitCode) => resolve(exitCode));
  });
  assert.equal(code, 0);
  assert.ok(stdout.includes("AgentLink console:"));
});
