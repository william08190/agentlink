/** CLI tests for `agentlink-verify collect` (non-aWeb sources). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  IdentityRegistry, IdentityStore, KeyStore, verifyBundle,
} from "../src/index.js";

const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));
const ALICE = "agentlink://collect-cli.example/alice";
const BOB = "agentlink://collect-cli.example/bob";

function tmp(): string {
  return mkdtempSync(join(tmpdir(), "agentlink-collect-cli-"));
}

function run(args: string[]) {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
  return { code: result.status ?? -1, out: result.stdout ?? "", err: result.stderr ?? "" };
}

function setupFixture(dir: string) {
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
  const keystorePath = join(dir, "alice-ks.json");
  aliceKs.save(keystorePath);
  const registryPath = join(dir, "registry.json");
  const registry = new IdentityRegistry(registryPath);
  assert.equal(registry.publish(aliceStore.exportChain()).ok, true);
  assert.equal(registry.publish(bobStore.exportChain()).ok, true);
  registry.save();
  return { aliceIdentityPath, bobIdentityPath, keystorePath, registryPath };
}

test("collect builds a signed bundle from identity + registry and prints stats", () => {
  const dir = tmp();
  const fixture = setupFixture(dir);
  const output = join(dir, "out", "bundle.json");
  const res = run([
    "collect",
    "--identity", fixture.aliceIdentityPath,
    "--registry", fixture.registryPath,
    "--keystore", fixture.keystorePath,
    "--no-snapshot",
    "-o", output,
  ]);
  assert.equal(res.code, 0, res.err);
  assert.match(res.err, /collected: chains=2 messages=0\/0 receipts=0/);
  assert.ok(res.err.includes("bundle written:"));
  assert.ok(existsSync(output));
  const bundle = JSON.parse(readFileSync(output, "utf8"));
  assert.equal(bundle.identities.length, 2);
  assert.deepEqual(bundle.messages, []);
  assert.equal(bundle.manifest.signature.algorithm, "Ed25519");
  const verified = verifyBundle(bundle);
  assert.equal(verified.ok, true, verified.toText());
  assert.equal(verified.summary.messages, 0);

  // stdout output when -o is omitted (explicit --chain source)
  const stdoutRun = run([
    "collect",
    "--chain", fixture.aliceIdentityPath,
    "--registry", fixture.registryPath,
    "--keystore", fixture.keystorePath,
    "--no-snapshot",
  ]);
  assert.equal(stdoutRun.code, 0, stdoutRun.err);
  const bundle2 = JSON.parse(stdoutRun.out);
  assert.equal(verifyBundle(bundle2).ok, true);
});

test("collect reports usage errors with exit code 2", () => {
  const dir = tmp();
  const fixture = setupFixture(dir);
  assert.equal(run(["collect"]).code, 2);
  const noChains = run(["collect", "--keystore", fixture.keystorePath]);
  assert.equal(noChains.code, 2);
  assert.match(noChains.err, /at least one of --identity, --registry or --chain/);

  const partialAweb = run([
    "collect", "--keystore", fixture.keystorePath,
    "--identity", fixture.aliceIdentityPath, "--aw-bin", "/tmp/aw",
  ]);
  assert.equal(partialAweb.code, 2);
  assert.match(partialAweb.err, /--aw-bin, --workspace and --agent-id together/);

  const badLimit = run([
    "collect", "--keystore", fixture.keystorePath,
    "--identity", fixture.aliceIdentityPath, "--limit", "0",
  ]);
  assert.equal(badLimit.code, 2);
  assert.match(badLimit.err, /--limit must be a positive integer/);

  const badExpected = run([
    "collect", "--keystore", fixture.keystorePath,
    "--identity", fixture.aliceIdentityPath, "--expected-did", "nope",
  ]);
  assert.equal(badExpected.code, 2);
  assert.match(badExpected.err, /invalid --expected-did/);

  const unknownOption = run(["collect", "--bogus"]);
  assert.equal(unknownOption.code, 2);

  const help = run(["collect", "--help"]);
  assert.equal(help.code, 0);
  assert.ok(help.out.includes("collect"));
});

test("collect maps runtime input errors to exit code 1", () => {
  const dir = tmp();
  const fixture = setupFixture(dir);
  const missingIdentity = run([
    "collect", "--keystore", fixture.keystorePath,
    "--identity", join(dir, "missing.json"),
  ]);
  assert.equal(missingIdentity.code, 1);
  assert.match(missingIdentity.err, /collect failed: cannot read identity file/);

  const missingPeers = run([
    "collect", "--keystore", fixture.keystorePath,
    "--identity", fixture.aliceIdentityPath,
    "--peers", join(dir, "missing-peers.json"),
  ]);
  assert.equal(missingPeers.code, 1);
  assert.match(missingPeers.err, /peers file not found/);

  const missingStateDir = run([
    "collect", "--keystore", fixture.keystorePath,
    "--identity", fixture.aliceIdentityPath,
    "--state-dir", join(dir, "missing-state"),
  ]);
  assert.equal(missingStateDir.code, 1);
  assert.match(missingStateDir.err, /state dir not found/);

  // exporter keystore does not belong to the collected identity chain
  const wrongChain = run([
    "collect", "--keystore", fixture.keystorePath,
    "--identity", fixture.bobIdentityPath,
  ]);
  assert.equal(wrongChain.code, 1);
  assert.match(wrongChain.err, /no identity chain in bundle for exporter/);

  const badKeystore = join(dir, "bad-keystore.json");
  writeFileSync(badKeystore, "not json", "utf8");
  const badKs = run([
    "collect", "--keystore", badKeystore,
    "--identity", fixture.aliceIdentityPath,
  ]);
  assert.equal(badKs.code, 1);
  assert.match(badKs.err, /collect failed:/);
});
