/** CLI tests for the TypeScript verification bundle CLI (src/cli.ts). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import {
  IdentityStore, KeyStore, b64encode, buildDidBinding, buildEnvelope,
  buildVerificationBundle, didKeyOfKeystore, signEnvelope, signReceipt,
  verifyBundle,
} from "../src/index.js";
import type { VerificationBundle } from "../src/index.js";

const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));
const ALICE = "agentlink://example.com/alice";
const BOB = "agentlink://partner.org/bob";
const WEB_DID = "did:web:example.com";

interface BundleFixture {
  agent_ids: { alice: string; bob: string };
  web_did: string;
  bob_did: string;
  exporter_keystore: Record<string, unknown>;
  inputs: { chains: Array<Record<string, unknown>> };
  bundle: VerificationBundle;
}

const fixture = JSON.parse(
  readFileSync(new URL("../../tests/fixtures/python-bundle.json", import.meta.url), "utf8"),
) as BundleFixture;

function run(args: string[], input?: string) {
  const result = spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    input,
  });
  return { code: result.status ?? -1, out: result.stdout ?? "", err: result.stderr ?? "" };
}

function tmpDir(): string {
  return mkdtempSync(join(tmpdir(), "agentlink-cli-"));
}

function miniFixture() {
  const dir = tmpDir();
  const ks = KeyStore.generate(ALICE);
  const ksPath = join(dir, "alice-ks.json");
  ks.save(ksPath);
  const didStore = KeyStore.fromSeeds("did:key:test", Buffer.alloc(32, 231), Buffer.alloc(32, 232));
  const did = didKeyOfKeystore(didStore);
  const binding = buildDidBinding(ALICE, 0, b64encode(ks.ed25519Public), didStore);
  const store = IdentityStore.create(ALICE, ks, [
    { transport: "aweb", address: "example.com/alice", did, host_id: "ws-1" },
  ], { didBinding: binding });
  const chainPath = join(dir, "alice-chain.json");
  writeFileSync(chainPath, JSON.stringify(store.exportChain(), null, 2));
  const env = signEnvelope(buildEnvelope({
    sender: ALICE, recipients: [BOB], text: "cli bundle 你好",
    idempotencyKey: "cli-key",
    conversationId: "0199a1b0-0000-7000-8000-000000000001",
  }) as unknown as Record<string, unknown>, ks);
  const receipt = signReceipt({
    protocol: "agentlink", protocol_version: "1.0.0",
    message_id: env.message_id, state: "delivered", actor: ALICE,
    occurred_at: "2026-12-16T10:00:01Z", detail: "ok",
  } as unknown as Record<string, unknown>, ks);
  const messagesPath = join(dir, "messages.json");
  writeFileSync(messagesPath, JSON.stringify({
    messages: [{ envelope: env, receipts: [receipt] }],
  }, null, 2));
  return { dir, ks, ksPath, chainPath, messagesPath, did, store };
}

test("CLI usage, help and usage errors exit with code 2", () => {
  let r = run([]);
  assert.equal(r.code, 2);
  assert.match(r.err, /Usage:/);

  r = run(["--help"]);
  assert.equal(r.code, 0);
  assert.match(r.out, /agentlink-verify build/);

  r = run(["verify", "--help"]);
  assert.equal(r.code, 0);
  assert.match(r.out, /Exit codes: 0/);

  r = run(["bogus"]);
  assert.equal(r.code, 2);
  assert.match(r.err, /unknown command/);

  r = run(["build"]);
  assert.equal(r.code, 2);
  assert.match(r.err, /--chain is required/);

  r = run(["build", "--chain", "x.json"]);
  assert.equal(r.code, 2);
  assert.match(r.err, /--keystore is required/);

  r = run(["build", "--chain", "x.json", "--bogus"]);
  assert.equal(r.code, 2);
  assert.match(r.err, /Unknown option|unknown/i);

  r = run(["verify"]);
  assert.equal(r.code, 2);
  assert.match(r.err, /exactly one bundle path/);

  r = run(["verify", "a.json", "b.json"]);
  assert.equal(r.code, 2);

  r = run(["build", "--chain", "x.json", "--keystore", "k.json", "--expected-did", "nodid"]);
  assert.equal(r.code, 2);
  assert.match(r.err, /expected AGENT_ID=DID/);
});

test("verify Python-built bundle offline: text, JSON, flags and exit codes", () => {
  const dir = tmpDir();
  const path = join(dir, "bundle.json");
  writeFileSync(path, JSON.stringify(fixture.bundle, null, 2));

  let r = run(["verify", path]);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /AgentLink Verification Bundle: PASS/);
  assert.match(r.out, /\[PASS\] manifest/);
  assert.match(r.out, /did_documents=1/);
  assert.ok(r.out.includes(ALICE));

  r = run(["verify", path, "--json"]);
  assert.equal(r.code, 0, r.err);
  const report = JSON.parse(r.out) as any;
  assert.equal(report.ok, true);
  assert.equal(report.summary.messages, 1);
  assert.equal(report.summary.receipts, 2);
  assert.equal(report.summary.signed_receipts, 1);
  assert.equal(report.summary.agents[ALICE].epoch, 1);
  assert.ok(report.checks.some((c: any) => c.name === "manifest" && c.ok));

  r = run([
    "verify", path, "--require-did-binding", "--require-did-host-match",
    "--expected-did", `${ALICE}=${WEB_DID}`,
    "--expected-did", `${BOB}=${fixture.bob_did}`,
  ]);
  assert.equal(r.code, 0, r.out + r.err);
  assert.match(r.out, /PASS/);
});

test("verify tampered bundle exits 1 and reports failures", () => {
  const dir = tmpDir();
  const tampered = structuredClone(fixture.bundle) as any;
  tampered.messages[0].envelope.payload.parts[0].text = "tampered";
  const path = join(dir, "tampered.json");
  writeFileSync(path, JSON.stringify(tampered));

  let r = run(["verify", path]);
  assert.equal(r.code, 1);
  assert.match(r.out, /AgentLink Verification Bundle: FAIL/);
  assert.match(r.out, /\[FAIL\] manifest/);
  assert.match(r.out, /\[FAIL\] message\[0\]/);

  r = run(["verify", path, "--json"]);
  assert.equal(r.code, 1);
  const report = JSON.parse(r.out) as any;
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e: string) => e.startsWith("manifest:")));
  assert.ok(report.errors.some((e: string) => e.startsWith("message[0]:")));

  r = run(["verify", join(dir, "bundle.json"), "--expected-did", `${ALICE}=did:web:other.example`]);
  // fixture bundle not written in this dir -> input error 2
  assert.equal(r.code, 2);

  const goodPath = join(dir, "good.json");
  writeFileSync(goodPath, JSON.stringify(fixture.bundle));
  r = run(["verify", goodPath, "--expected-did", `${ALICE}=did:web:other.example`, "--json"]);
  assert.equal(r.code, 1);
  const wrong = JSON.parse(r.out) as any;
  assert.equal(wrong.ok, false);
  assert.ok(wrong.checks.some((c: any) => c.name === "identities" && !c.ok
    && /ERR_DID_ASSERTION_INVALID/.test(c.detail)));
});

test("verify missing/invalid bundle files are input errors (exit 2)", () => {
  const dir = tmpDir();
  let r = run(["verify", join(dir, "missing.json")]);
  assert.equal(r.code, 2);
  assert.match(r.err, /cannot read bundle/);

  const bad = join(dir, "bad.json");
  writeFileSync(bad, "{not json");
  r = run(["verify", bad]);
  assert.equal(r.code, 2);
  assert.match(r.err, /cannot read bundle/);
});

test("live-resolve path resolves did:web and surfaces resolution failures", async () => {
  const dir = tmpDir();
  const fixturePath = join(dir, "bundle.json");
  writeFileSync(fixturePath, JSON.stringify(fixture.bundle));

  // allowedDomains blocks did:web:example.com before any network fetch
  let r = run(["verify", fixturePath, "--live-resolve", "--allowed-domain", "allowed.example"]);
  assert.equal(r.code, 1);
  assert.match(r.out, /FAIL/);
  assert.match(r.out, /did_resolve/);
  assert.match(r.out, /allowedDomains/);

  r = run(["verify", fixturePath, "--live-resolve", "--allowed-domain", "allowed.example", "--json"]);
  assert.equal(r.code, 1);
  const report = JSON.parse(r.out) as any;
  assert.equal(report.ok, false);
  assert.equal(report.checks[0].name, "did_resolve");

  // did:key-only bundle with --live-resolve has no did:web targets -> no fetch, passes
  const dir2 = tmpDir();
  const ks = KeyStore.generate(ALICE);
  const store = IdentityStore.create(ALICE, ks, [
    { transport: "aweb", address: "example.com/alice" },
  ]);
  const bundle = await buildVerificationBundle(store.exportChain(), {
    keystore: ks, createdAt: "2026-12-16T10:00:00Z",
  });
  const noWeb = join(dir2, "noweb.json");
  writeFileSync(noWeb, JSON.stringify(bundle));
  r = run(["verify", noWeb, "--live-resolve"]);
  assert.equal(r.code, 0, r.out + r.err);
  assert.match(r.out, /PASS/);
});

test("build CLI writes a bundle that verify accepts (JSON and text output)", () => {
  const m = miniFixture();
  const out = join(m.dir, "nested", "bundle.json");
  let r = run([
    "build", "--chain", m.chainPath, "--keystore", m.ksPath,
    "--messages", m.messagesPath, "-o", out,
    "--require-did-binding", "--expected-did", `${ALICE}=${m.did}`,
  ]);
  assert.equal(r.code, 0, r.out + r.err);
  assert.match(r.err, /bundle written:/);
  const built = JSON.parse(readFileSync(out, "utf8")) as VerificationBundle;
  assert.equal(built.bundle_type, "verification");
  assert.equal(built.verification_policy.require_did_binding, true);
  assert.equal(built.verification_policy.expected_dids[ALICE], m.did);
  assert.equal(built.messages.length, 1);
  assert.equal(built.messages[0].receipts.length, 1);

  r = run(["verify", out]);
  assert.equal(r.code, 0, r.out + r.err);
  assert.match(r.out, /AgentLink Verification Bundle: PASS/);
  assert.match(r.out, /receipts=1 \(signed=1\)/);
  assert.equal(verifyBundle(built).ok, true);

  // default output is stdout JSON (parseable)
  r = run(["build", "--chain", m.chainPath, "--keystore", m.ksPath]);
  assert.equal(r.code, 0, r.err);
  const stdoutBundle = JSON.parse(r.out) as VerificationBundle;
  assert.equal(verifyBundle(stdoutBundle).ok, true);
  assert.equal(stdoutBundle.messages.length, 0);
});

test("build CLI supports multiple chains and --no-snapshot", () => {
  const m = miniFixture();
  const bobKs = KeyStore.generate(BOB);
  const bobStore = IdentityStore.create(BOB, bobKs, [
    { transport: "aweb", address: "partner.org/bob" },
  ]);
  const bobChainPath = join(m.dir, "bob-chain.json");
  writeFileSync(bobChainPath, JSON.stringify(bobStore.exportChain()));

  const r = run([
    "build", "--chain", m.chainPath, "--chain", bobChainPath,
    "--keystore", m.ksPath, "--no-snapshot",
  ]);
  assert.equal(r.code, 0, r.err);
  const bundle = JSON.parse(r.out) as VerificationBundle;
  assert.equal(bundle.identities.length, 2);
  assert.deepEqual(bundle.did_documents, []);
  assert.equal(verifyBundle(bundle).ok, true);
});

test("build CLI enforces did:web allowedDomains before fetching and reports failures", () => {
  const dir = tmpDir();
  const aliceChainPath = join(dir, "alice-chain.json");
  const bobChainPath = join(dir, "bob-chain.json");
  writeFileSync(aliceChainPath, JSON.stringify(fixture.inputs.chains[0]));
  writeFileSync(bobChainPath, JSON.stringify(fixture.inputs.chains[1]));
  const ksPath = join(dir, "ks.json");
  writeFileSync(ksPath, JSON.stringify(fixture.exporter_keystore));

  let r = run([
    "build", "--chain", aliceChainPath, "--chain", bobChainPath,
    "--keystore", ksPath, "--require-did-binding",
    "--expected-did", `${ALICE}=${WEB_DID}`,
    "--expected-did", `${BOB}=${fixture.bob_did}`,
    "--require-did-host-match",
    "--allowed-domain", "allowed.example",
  ]);
  assert.equal(r.code, 1);
  assert.match(r.err, /build failed:/);
  assert.match(r.err, /allowedDomains/);

  // missing input files are build failures (exit 1)
  r = run(["build", "--chain", join(dir, "missing.json"), "--keystore", ksPath]);
  assert.equal(r.code, 1);
  assert.match(r.err, /build failed:/);

  // encrypted message file is rejected
  const encPath = join(dir, "enc.json");
  writeFileSync(encPath, JSON.stringify([{
    envelope: { protocol: "agentlink", crypto: "al-e2ee-v1" }, receipts: [],
  }]));
  const m = miniFixture();
  r = run(["build", "--chain", m.chainPath, "--keystore", m.ksPath, "--messages", encPath]);
  assert.equal(r.code, 1);
  assert.match(r.err, /E2EE encrypted envelopes/);
});
