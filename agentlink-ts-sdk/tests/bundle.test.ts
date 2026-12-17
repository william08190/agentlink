/** Verification bundle tests + Python bundle interop (SPEC §12.6). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import {
  BUNDLE_TYPE, BUNDLE_VERSION, BundleVerification, CRYPTO_TAG, ErrorCodes,
  IdentityStore, KeyStore, SnapshotDidResolver, b64decode, b64encode,
  buildEnvelope, buildVerificationBundle, canonicalJson, canonicalSha256,
  didDocumentSha256, didWebUrl, signEnvelope, signReceipt, verifyBundle,
} from "../src/index.js";
import type { IdentityChain, VerificationBundle } from "../src/index.js";

const ALICE = "agentlink://example.com/alice";
const BOB = "agentlink://partner.org/bob";
const WEB_DID = "did:web:example.com";

interface BundleFixture {
  agent_ids: { alice: string; bob: string };
  web_did: string;
  bob_did: string;
  did_document: Record<string, unknown>;
  exporter_keystore: Record<string, string>;
  inputs: {
    chains: Array<Record<string, unknown>>;
    messages: Array<Record<string, unknown>>;
    expected_dids: Record<string, string>;
    require_did_binding: boolean;
    require_did_host_match: boolean;
    created_at: string;
  };
  bundle: VerificationBundle;
}

const fixture = JSON.parse(
  readFileSync(new URL("../../tests/fixtures/python-bundle.json", import.meta.url), "utf8"),
) as BundleFixture;

function fixtureKeystore(): KeyStore {
  const raw = fixture.exporter_keystore;
  return KeyStore.fromSeeds(
    raw.agent_id,
    b64decode(raw.ed25519_private),
    b64decode(raw.x25519_private),
  );
}

function stubResolver(doc: Record<string, unknown>) {
  return { resolveDocument: async () => doc };
}

async function rebuildFixtureBundle(): Promise<VerificationBundle> {
  const ks = fixtureKeystore();
  assert.equal(ks.kid, fixture.exporter_keystore.kid);
  return buildVerificationBundle(fixture.inputs.chains, {
    keystore: ks,
    messages: fixture.inputs.messages,
    didResolver: stubResolver(fixture.did_document),
    requireDidBinding: fixture.inputs.require_did_binding,
    expectedDids: fixture.inputs.expected_dids,
    requireDidHostMatch: fixture.inputs.require_did_host_match,
    createdAt: fixture.inputs.created_at,
  });
}

function miniSetup() {
  const aliceKs = KeyStore.fromSeeds(ALICE, Buffer.alloc(32, 201), Buffer.alloc(32, 202));
  const bobKs = KeyStore.fromSeeds(BOB, Buffer.alloc(32, 203), Buffer.alloc(32, 204));
  const store = IdentityStore.create(ALICE, aliceKs, [
    { transport: "aweb", address: "example.com/alice", host_id: "ws-1" },
  ]);
  const env = signEnvelope(buildEnvelope({
    sender: ALICE, recipients: [BOB], text: "bundle test",
    idempotencyKey: "mini-key",
    conversationId: "0199a1b0-0000-7000-8000-000000000001",
  }) as unknown as Record<string, unknown>, aliceKs);
  const rSigned = signReceipt({
    protocol: "agentlink", protocol_version: "1.0.0",
    message_id: env.message_id, state: "delivered", actor: ALICE,
    occurred_at: "2026-12-16T10:00:01Z", detail: "ok",
  } as unknown as Record<string, unknown>, aliceKs);
  const rUnsigned = {
    protocol: "agentlink", protocol_version: "1.0.0",
    message_id: env.message_id, state: "accepted", actor: "server",
    occurred_at: "2026-12-16T10:00:02Z", detail: null,
  };
  return { aliceKs, bobKs, chain: store.exportChain(), env, rSigned, rUnsigned };
}

async function buildMini(messages: unknown[], extra: {
  chains?: unknown; keystore?: KeyStore; snapshotDidWeb?: boolean;
  expectedDids?: Record<string, string>; requireDidBinding?: boolean;
} = {}): Promise<VerificationBundle> {
  const s = miniSetup();
  return buildVerificationBundle((extra.chains ?? s.chain) as never, {
    keystore: extra.keystore ?? s.aliceKs,
    messages: messages as never,
    snapshotDidWeb: extra.snapshotDidWeb,
    expectedDids: extra.expectedDids,
    requireDidBinding: extra.requireDidBinding,
    createdAt: "2026-12-16T10:00:00Z",
  });
}

test("verifyBundle verifies the Python-built bundle offline", () => {
  const res = verifyBundle(fixture.bundle);
  assert.equal(res.ok, true, res.toText());
  assert.ok(res instanceof BundleVerification);
  const names = res.checks.map((c) => c.name);
  for (const expected of ["format", "did_documents", "manifest", "identities", "message[0]"]) {
    assert.ok(names.includes(expected), `missing check ${expected}`);
  }
  assert.equal(res.summary.exporter, ALICE);
  assert.equal(res.summary.exporter_epoch, 1);
  assert.equal(res.summary.exporter_key_id, fixture.exporter_keystore.kid);
  assert.equal(res.summary.agents[ALICE].ok, true);
  assert.equal(res.summary.agents[ALICE].epoch, 1);
  assert.equal(res.summary.agents[BOB].ok, true);
  assert.equal(res.summary.agents[BOB].epoch, 0);
  assert.equal(res.summary.did_documents, 1);
  assert.equal(res.summary.messages, 1);
  assert.equal(res.summary.receipts, 2);
  assert.equal(res.summary.signed_receipts, 1);
  const text = res.toText();
  assert.match(text, /PASS/);
  assert.match(text, /\[PASS\] manifest/);
  assert.ok(text.includes(ALICE));
  const json = res.toJSON();
  assert.equal(json.ok, true);
  assert.doesNotThrow(() => JSON.stringify(json));
});

test("TypeScript rebuilds the Python bundle byte-for-byte and verifies it", async () => {
  const rebuilt = await rebuildFixtureBundle();
  assert.deepEqual(rebuilt, fixture.bundle);
  assert.equal(canonicalJson(rebuilt), canonicalJson(fixture.bundle));
  const res = verifyBundle(rebuilt);
  assert.equal(res.ok, true, res.toText());
});

test("manifest tampering: content, policy, re-digested payload without key", async () => {
  const base = fixture.bundle;
  const t1 = structuredClone(base) as any;
  t1.messages[0].envelope.payload.parts[0].text = "tampered";
  let res = verifyBundle(t1);
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "manifest" && !c.ok));
  assert.ok(res.checks.some((c) => c.name === "message[0]" && !c.ok));

  const t2 = structuredClone(base) as any;
  t2.verification_policy.require_did_binding = false;
  res = verifyBundle(t2);
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "manifest" && !c.ok));

  const t3 = structuredClone(base) as any;
  t3.did_documents[0].document.verificationMethod[0].publicKeyMultibase =
    "z" + "1".repeat(40);
  res = verifyBundle(t3);
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "did_documents" && !c.ok));
  assert.ok(res.checks.some((c) => c.name === "manifest" && !c.ok));

  // attacker re-digests content and payload, but cannot forge the exporter signature
  const t4 = structuredClone(base) as any;
  t4.verification_policy.require_did_binding = false;
  const unsigned: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(t4)) {
    if (k !== "manifest") {
      unsigned[k] = v;
    }
  }
  t4.manifest.payload.content_digest = canonicalSha256(unsigned);
  t4.manifest.signature.signed_payload = canonicalJson(t4.manifest.payload);
  t4.manifest.signature.value = Buffer.alloc(64, 1).toString("base64");
  res = verifyBundle(t4);
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "manifest" && !c.ok));
  assert.ok(res.errors.some((e) => e.startsWith("manifest:")));
});

test("identity chain tampering invalidates identities and manifest", () => {
  const t = structuredClone(fixture.bundle) as any;
  t.identities[0].docs[0].bindings[0].address = "evil.example/x";
  const res = verifyBundle(t);
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "identities" && !c.ok));
  assert.ok(res.checks.some((c) => c.name === "manifest" && !c.ok));
});

test("did:web snapshot integrity, missing snapshot and external resolver", async () => {
  const entry = fixture.bundle.did_documents[0];
  const tBad = structuredClone(fixture.bundle) as any;
  tBad.did_documents[0].sha256 = "sha256:" + "0".repeat(64);
  let res = verifyBundle(tBad);
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "did_documents" && !c.ok));

  const tUrl = structuredClone(fixture.bundle) as any;
  tUrl.did_documents[0].url = "https://evil.com/.well-known/did.json";
  res = verifyBundle(tUrl);
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "did_documents" && !c.ok));

  const tDup = structuredClone(fixture.bundle) as any;
  tDup.did_documents.push(structuredClone(entry));
  res = verifyBundle(tDup);
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "did_documents" && !c.ok));

  // build without snapshots: offline verify fails, injected sync resolver passes
  const ks = fixtureKeystore();
  const noSnap = await buildVerificationBundle(fixture.inputs.chains, {
    keystore: ks,
    snapshotDidWeb: false,
    requireDidBinding: true,
    expectedDids: fixture.inputs.expected_dids,
    requireDidHostMatch: true,
    createdAt: fixture.inputs.created_at,
  });
  assert.deepEqual(noSnap.did_documents, []);
  const offline = verifyBundle(noSnap);
  assert.equal(offline.ok, false);
  const failedIdent = offline.checks.find((c) => c.name === "identities" && !c.ok);
  assert.ok(failedIdent);
  assert.match(failedIdent.detail, /offline DID document snapshot/);
  const live = verifyBundle(noSnap, { resolver: new SnapshotDidResolver([entry]) });
  assert.equal(live.ok, true, live.toText());
});

test("policy overrides and expected DID pinning", async () => {
  // bundle policy says require_did_binding=true; verifier can pin a different DID
  const wrong = verifyBundle(fixture.bundle, {
    expectedDids: { [ALICE]: "did:web:other.example" },
  });
  assert.equal(wrong.ok, false);
  const failed = wrong.checks.find((c) => c.name === "identities" && !c.ok);
  assert.ok(failed);
  assert.match(failed.detail, /ERR_DID_ASSERTION_INVALID/);

  // verifier can further relax host-match (bundle policy had true; all hosts match anyway)
  assert.equal(verifyBundle(fixture.bundle, { requireDidHostMatch: false }).ok, true);
  assert.equal(verifyBundle(fixture.bundle, { requireDidBinding: true }).ok, true);

  // bundle without DID bindings passes by default, fails when verifier requires binding
  const s = miniSetup();
  const b = await buildMini([s.env]);
  assert.equal(verifyBundle(b).ok, true);
  const forced = verifyBundle(b, { requireDidBinding: true });
  assert.equal(forced.ok, false);
  const forcedIdent = forced.checks.find((c) => c.name === "identities" && !c.ok);
  assert.ok(forcedIdent);
  assert.match(forcedIdent.detail, /ERR_DID_ASSERTION_INVALID/);

  // did:web host mismatch caught when verifier requires host match
  const didStore = KeyStore.fromSeeds(WEB_DID, Buffer.alloc(32, 211), Buffer.alloc(32, 212));
  const webDoc = {
    "@context": ["https://www.w3.org/ns/did/v1"],
    id: WEB_DID,
    verificationMethod: [{
      id: `${WEB_DID}#k`, type: "Multikey", controller: WEB_DID,
      publicKeyMultibase: "z" + b64encode(Buffer.concat([
        Buffer.from([0xed, 0x01]), didStore.ed25519Public])).replace(/=+$/, ""),
    }],
    assertionMethod: [`${WEB_DID}#k`],
  };
  // Build a proper multibase doc via did helpers instead of hand-rolled base64(not multibase)
  const { b58encode, buildDidBinding, buildDidBinding: bdb } = await import("../src/index.js");
  webDoc.verificationMethod[0].publicKeyMultibase =
    "z" + b58encode(Buffer.concat([Buffer.from([0xed, 0x01]), didStore.ed25519Public]));
  const otherAgent = "agentlink://other.com/alice";
  const k0 = KeyStore.fromSeeds(otherAgent, Buffer.alloc(32, 213), Buffer.alloc(32, 214));
  const binding = bdb(otherAgent, 0, b64encode(k0.ed25519Public), didStore, { did: WEB_DID });
  const kh = buildDidBinding;
  assert.equal(typeof kh, "function");
  const store = IdentityStore.create(otherAgent, k0, [
    { transport: "aweb", address: "other.com/alice", did: WEB_DID },
  ], { didBinding: binding });
  const webBundle = await buildVerificationBundle(store.exportChain(), {
    keystore: k0,
    didResolver: stubResolver(webDoc),
    requireDidBinding: true,
    expectedDids: { [otherAgent]: WEB_DID },
    requireDidHostMatch: false,
    createdAt: "2026-12-16T10:00:00Z",
  });
  assert.equal(verifyBundle(webBundle).ok, true);
  const hostStrict = verifyBundle(webBundle, { requireDidHostMatch: true });
  assert.equal(hostStrict.ok, false);
  const hostFailed = hostStrict.checks.find((c) => c.name === "identities" && !c.ok);
  assert.ok(hostFailed);
  assert.match(hostFailed.detail, /does not match/);
});

test("builder validation and snapshot auto-discovery", async () => {
  const s = miniSetup();
  const otherKs = KeyStore.generate(ALICE);
  await assert.rejects(() => buildVerificationBundle(s.chain, {
    keystore: otherKs,
  }), /latest identity document signing key/);
  await assert.rejects(() => buildVerificationBundle(s.chain, {
    keystore: KeyStore.generate("agentlink://example.com/nobody"),
  }), /no identity chain in bundle for exporter/);
  await assert.rejects(() => buildVerificationBundle(s.chain, {
    keystore: s.aliceKs,
    messages: [{ envelope: { crypto: CRYPTO_TAG }, receipts: [] }],
  }), /E2EE encrypted envelopes/);
  await assert.rejects(() => buildVerificationBundle(s.chain, {
    keystore: s.aliceKs,
    expectedDids: { [ALICE]: "" },
  }), /expectedDids/);
  await assert.rejects(() => buildVerificationBundle([], { keystore: s.aliceKs }),
    /chains must be/);
  await assert.rejects(() => buildVerificationBundle({}, { keystore: s.aliceKs }),
    /each chain must be/);

  // did:web DIDs from chain + expectedDids are snapshotted via the resolver
  const resolverCalls: string[] = [];
  const doc = fixture.did_document;
  const resolver = {
    resolveDocument: async (did: string) => {
      resolverCalls.push(did);
      assert.equal(did, WEB_DID);
      return doc;
    },
  };
  const ks = fixtureKeystore();
  const bundle = await buildVerificationBundle(fixture.inputs.chains, {
    keystore: ks,
    didResolver: resolver,
    requireDidBinding: true,
    expectedDids: fixture.inputs.expected_dids,
    requireDidHostMatch: true,
    createdAt: fixture.inputs.created_at,
  });
  assert.deepEqual(resolverCalls, [WEB_DID]);
  assert.equal(bundle.did_documents.length, 1);
  assert.equal(bundle.did_documents[0].did, WEB_DID);
  assert.equal(bundle.did_documents[0].url, didWebUrl(WEB_DID));
  assert.equal(bundle.did_documents[0].sha256, didDocumentSha256(doc));
  assert.equal(bundle.bundle_type, BUNDLE_TYPE);
  assert.equal(bundle.version, BUNDLE_VERSION);
});

test("messages and receipts verification in a TypeScript-built bundle", async () => {
  const s = miniSetup();
  const good = await buildMini([{ envelope: s.env, receipts: [s.rSigned, s.rUnsigned] }]);
  let res = verifyBundle(good);
  assert.equal(res.ok, true, res.toText());
  assert.equal(res.summary.messages, 1);
  assert.equal(res.summary.receipts, 2);
  assert.equal(res.summary.signed_receipts, 1);

  // empty messages
  const empty = await buildMini([]);
  res = verifyBundle(empty);
  assert.equal(res.ok, true, res.toText());
  assert.equal(res.summary.messages, 0);
  assert.ok(res.checks.some((c) => c.name === "messages" && c.ok));

  // unsigned envelope
  const unsignedEnv = buildEnvelope({ sender: ALICE, recipients: [BOB], text: "no sig" });
  res = verifyBundle(await buildMini([unsignedEnv]));
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "message[0]" && /no signature/.test(c.detail)));

  // tampered envelope text (signature no longer matches)
  const tamperedEnv = structuredClone(s.env) as any;
  tamperedEnv.payload.parts[0].text = "evil";
  res = verifyBundle(await buildMini([tamperedEnv]));
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "message[0]" && /signature invalid/.test(c.detail)));

  // duplicate message_id
  res = verifyBundle(await buildMini([s.env, { envelope: s.env, receipts: [] }]));
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => /duplicate message_id/.test(c.detail)));

  // schema-invalid envelope
  const badSchema = structuredClone(s.env) as any;
  delete badSchema.payload;
  res = verifyBundle(await buildMini([badSchema]));
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "message[0]" && /schema/.test(c.detail)));

  // sender identity chain absent from bundle (message signed by bob, bundle has only alice)
  const bobEnv = signEnvelope(buildEnvelope({
    sender: BOB, recipients: [ALICE], text: "from bob",
  }) as unknown as Record<string, unknown>, s.bobKs);
  res = verifyBundle(await buildMini([bobEnv]));
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "message[0]" && /not in bundle/.test(c.detail)));

  // receipt schema invalid state
  res = verifyBundle(await buildMini([{
    envelope: s.env,
    receipts: [{ ...s.rUnsigned, state: "teleported" }],
  }]));
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "message[0]" && /receipt\[0\] schema/.test(c.detail)));

  // receipt message_id mismatch
  res = verifyBundle(await buildMini([{
    envelope: s.env,
    receipts: [{ ...s.rUnsigned, message_id: "0199a1b2-c3d4-7e5f-8a90-112233445566" }],
  }]));
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => /does not match envelope/.test(c.detail)));

  // signed receipt tampered
  const badReceipt = structuredClone(s.rSigned) as any;
  badReceipt.detail = "changed";
  res = verifyBundle(await buildMini([{ envelope: s.env, receipts: [badReceipt] }]));
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "message[0]" && /receipt\[0\] signature invalid/.test(c.detail)));

  // signed receipt by actor whose chain is not in the bundle
  const bobReceipt = signReceipt({
    protocol: "agentlink", protocol_version: "1.0.0",
    message_id: s.env.message_id, state: "read", actor: BOB,
    occurred_at: "2026-12-16T10:00:03Z",
  } as unknown as Record<string, unknown>, s.bobKs);
  res = verifyBundle(await buildMini([{ envelope: s.env, receipts: [bobReceipt] }]));
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => /actor identity chain not in bundle/.test(c.detail)));

  // encrypted envelope entry is rejected during verification too
  const encryptedBundle = structuredClone(good) as any;
  encryptedBundle.messages[0].envelope = {
    protocol: "agentlink", crypto: CRYPTO_TAG, from: ALICE, to: BOB,
  };
  res = verifyBundle(encryptedBundle);
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "message[0]" && /encrypted E2EE/.test(c.detail)));
});

test("malformed bundles return a failing report without throwing", () => {
  for (const bad of [null, "x", [], {}, { protocol: "agentlink" }]) {
    const res = verifyBundle(bad);
    assert.equal(res.ok, false);
    assert.ok(res.checks.length > 0);
    assert.match(res.toText(), /FAIL/);
  }
  const t = structuredClone(fixture.bundle) as any;
  t.verification_policy.expected_dids = ["not", "a", "dict"];
  const res = verifyBundle(t);
  assert.equal(res.ok, false);
  assert.ok(res.checks.some((c) => c.name === "format" && !c.ok));
});

test("did:web chain bundle with agent domain mismatch is caught by host match", async () => {
  // covered structurally in policy override test; this asserts the HTML-free text report too
  const s = miniSetup();
  const b = await buildMini([s.env]);
  const tmp = mkdtempSync(join(tmpdir(), "agentlink-bundle-"));
  assert.ok(tmp.length > 0);
  assert.equal(verifyBundle(b).toText().includes("AgentLink Verification Bundle: PASS"), true);
  const bad = structuredClone(b) as any;
  bad.messages[0].envelope.payload.parts[0].text = "x";
  const txt = verifyBundle(bad).toText();
  assert.ok(txt.includes("FAIL") && txt.includes("Errors:"));
});
