/** did:web trust anchors in collect (SPEC §12.5 / §12.6): helpers, library and CLI. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CollectionVerificationError, DidWebResolver, DidWebTrustAnchorError,
  IdentityStore, KeyStore, SnapshotDidResolver, autoCollectVerificationBundle,
  b58encode, b64encode, buildDidBinding, didWebUrl, documentSha256,
  listDidWebAssertions, matchDidWebTrustAnchor, normalizeAllowedDomains,
  verifyBundle,
} from "../src/index.js";

const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));
const WEB_DID = "did:web:example.com";
const ALICE = "agentlink://example.com/alice";

function webDoc(did: string, publicKey: Buffer): Record<string, unknown> {
  return {
    "@context": ["https://www.w3.org/ns/did/v1"],
    id: did,
    verificationMethod: [{
      id: `${did}#key-1`, type: "Multikey", controller: did,
      publicKeyMultibase: "z" + b58encode(Buffer.concat([Buffer.from([0xed, 0x01]), publicKey])),
    }],
    assertionMethod: [`${did}#key-1`],
  };
}

function jsonFetcher(doc: unknown, calls?: string[]) {
  return async (url: string): Promise<string> => {
    calls?.push(url);
    return JSON.stringify(doc);
  };
}

function didWebFixture(migrate = false) {
  const didKey = KeyStore.fromSeeds(WEB_DID, Buffer.alloc(32, 51), Buffer.alloc(32, 52));
  const k0 = KeyStore.fromSeeds(ALICE, Buffer.alloc(32, 53), Buffer.alloc(32, 54));
  const k1 = KeyStore.fromSeeds(ALICE, Buffer.alloc(32, 55), Buffer.alloc(32, 56));
  const doc = webDoc(WEB_DID, didKey.ed25519Public);
  const resolver = new SnapshotDidResolver([{
    did: WEB_DID, url: didWebUrl(WEB_DID), retrieved_at: "2026-12-16T00:00:00Z",
    sha256: documentSha256(doc), document: doc,
  }]);
  const bindings = [{ transport: "aweb", address: "example.com/alice", did: WEB_DID }];
  const store = IdentityStore.create(ALICE, k0, bindings, {
    didBinding: buildDidBinding(ALICE, 0, b64encode(k0.ed25519Public), didKey,
      { did: WEB_DID }),
  });
  let keystore = k0;
  if (migrate) {
    store.migrate(k0, k1, bindings, {
      reason: "key-rotation",
      didBinding: buildDidBinding(ALICE, 1, b64encode(k1.ed25519Public), didKey,
        { did: WEB_DID }),
      resolver,
    });
    keystore = k1;
  }
  return { didKey, keystore, chain: store.exportChain(), doc };
}

test("normalizeAllowedDomains validates and normalizes trust anchors", () => {
  assert.deepEqual(
    normalizeAllowedDomains([" Example.COM. ", "example.com", "agents.example.com."]),
    ["example.com", "agents.example.com"],
  );
  const invalid: unknown[] = [
    [], [""], ["*.example.com"], ["https://example.com"], ["example.com:443"],
    ["a..b"], ["-a.com"], ["exa_mple.com"], [".example.com"], [123], "example.com",
  ];
  for (const bad of invalid) {
    assert.throws(() => normalizeAllowedDomains(bad as string[]),
      /invalid allowed domain|must not be empty|must be strings|must be an array/);
  }
  assert.throws(() => new DidWebResolver({ allowedDomains: ["https://example.com"] }),
    /invalid allowed domain/);
});

test("matchDidWebTrustAnchor covers pins, domains, host match and failures", () => {
  const did = WEB_DID;
  const none = matchDidWebTrustAnchor(did, ALICE, {});
  assert.equal(none.anchored, false);
  assert.equal(none.via, null);
  assert.match(none.detail, /not covered by any trust anchor \(no anchors configured\)/);

  // exact expected DID pin (exact string, including #fragment)
  assert.equal(matchDidWebTrustAnchor(did, ALICE, { expectedDids: { [ALICE]: did } }).via,
    "expected_did");
  assert.equal(matchDidWebTrustAnchor(`${did}#key-1`, ALICE,
    { expectedDids: { [ALICE]: did } }).anchored, false); // pin is exact, fragment differs
  assert.equal(matchDidWebTrustAnchor(`${did}#key-1`, ALICE,
    { expectedDids: { [ALICE]: `${did}#key-1` } }).via, "expected_did");

  // allowedDomains exact / subdomain / port; rejects lookalike and sibling
  assert.equal(matchDidWebTrustAnchor(did, ALICE, { allowedDomains: ["example.com"] }).via,
    "allowed_domain");
  assert.equal(matchDidWebTrustAnchor("did:web:agents.example.com", ALICE,
    { allowedDomains: ["example.com"] }).via, "allowed_domain");
  assert.equal(matchDidWebTrustAnchor("did:web:example.com%3A8443", ALICE,
    { allowedDomains: ["example.com"] }).via, "allowed_domain");
  assert.equal(matchDidWebTrustAnchor("did:web:evil-example.com", ALICE,
    { allowedDomains: ["example.com"] }).anchored, false);
  assert.equal(matchDidWebTrustAnchor("did:web:example.com.evil.org", ALICE,
    { allowedDomains: ["example.com"] }).anchored, false);

  // host match only when enabled and host equals agent_id domain
  assert.equal(matchDidWebTrustAnchor(did, ALICE, { requireDidHostMatch: true }).via, "host_match");
  assert.equal(matchDidWebTrustAnchor(did, "agentlink://partner.org/bob",
    { requireDidHostMatch: true }).anchored, false);
  assert.equal(matchDidWebTrustAnchor("did:web:example.com%3A8443", ALICE,
    { requireDidHostMatch: true }).anchored, false); // port mismatch
  assert.equal(matchDidWebTrustAnchor(did, ALICE, { requireDidHostMatch: false }).anchored, false);

  // failure detail lists every configured anchor
  const expected = { [ALICE]: did };
  const miss = matchDidWebTrustAnchor("did:web:other.org", ALICE, {
    expectedDids: expected, allowedDomains: ["example.com"], requireDidHostMatch: true,
  });
  assert.equal(miss.anchored, false);
  assert.match(miss.detail, /expectedDids\[agentlink:\/\/example\.com\/alice\]=did:web:example\.com/);
  assert.match(miss.detail, /allowedDomains=\[example\.com\]/);
  assert.match(miss.detail, /requireDidHostMatch/);

  // invalid did:web is reported as such
  assert.match(matchDidWebTrustAnchor("did:web:example.com:..", ALICE, {}).detail,
    /invalid did:web/);
});

test("listDidWebAssertions scans every epoch, dedupes and ignores did:key", () => {
  const chains = [{
    agent_id: ALICE,
    docs: [
      { did_binding: { did: `${WEB_DID}#key-1` } },
      { did_binding: { did: `${WEB_DID}#key-1` } },
      { did_binding: { did: "did:key:z6MkExample" } },
      {},
    ],
    proofs: [],
  }];
  assert.deepEqual(listDidWebAssertions(chains),
    [{ agentId: ALICE, did: `${WEB_DID}#key-1` }]);
  assert.deepEqual(listDidWebAssertions([{ agent_id: ALICE, docs: [null, 1] }]), []);
});

test("autoCollect rejects unanchored did:web before fetching snapshots", async () => {
  const { keystore, chain, doc } = didWebFixture();
  const calls: string[] = [];
  const resolver = new DidWebResolver({ fetcher: jsonFetcher(doc, calls) });
  await assert.rejects(
    () => autoCollectVerificationBundle({
      keystore, chains: [chain], didResolver: resolver,
    }),
    (err: unknown) => {
      assert.ok(err instanceof DidWebTrustAnchorError);
      assert.deepEqual(err.dids, [WEB_DID]);
      assert.match(err.message, /trust anchor check failed before snapshot fetch/);
      assert.match(err.message, /not covered by any trust anchor/);
      return true;
    },
  );
  assert.equal(calls.length, 0);

  // default is strict; explicit opt-out allows packaging without anchors
  const calls2: string[] = [];
  const open = await autoCollectVerificationBundle({
    keystore, chains: [chain],
    didResolver: new DidWebResolver({ fetcher: jsonFetcher(doc, calls2) }),
    requireDidWebTrust: false,
  });
  assert.equal(calls2.length, 1);
  assert.equal(open.stats.didWebAssertions, 1);
  assert.equal(open.stats.didWebAnchored, 0);
  assert.equal(verifyBundle(open.bundle).ok, true);
});

test("autoCollect anchors did:web by domain, pin or host match and verifies", async () => {
  const { keystore, chain, doc } = didWebFixture();

  // domain whitelist + resolver snapshots the document once
  const calls: string[] = [];
  const byDomain = await autoCollectVerificationBundle({
    keystore, chains: [chain],
    allowedDomains: [" Example.COM. "],
    didResolver: new DidWebResolver({ fetcher: jsonFetcher(doc, calls) }),
    requireDidBinding: true,
    expectedDids: { [ALICE]: WEB_DID },
    createdAt: "2026-12-16T12:00:00Z",
  });
  assert.equal(byDomain.stats.didWebAssertions, 1);
  assert.equal(byDomain.stats.didWebAnchored, 1);
  assert.deepEqual(calls, [didWebUrl(WEB_DID)]);
  const docs = byDomain.bundle.did_documents;
  assert.equal(docs.length, 1);
  assert.equal(docs[0].did, WEB_DID);
  assert.equal(docs[0].url, didWebUrl(WEB_DID));
  assert.equal((docs[0].document as Record<string, unknown>).id, WEB_DID);
  assert.equal(docs[0].sha256, documentSha256(docs[0].document));
  assert.equal(byDomain.bundle.verification_policy.require_did_binding, true);
  assert.deepEqual(byDomain.bundle.verification_policy.expected_dids, { [ALICE]: WEB_DID });
  const verified = verifyBundle(byDomain.bundle);
  assert.equal(verified.ok, true, verified.toText());
  assert.equal(verified.summary.did_documents, 1);

  // exact pin alone anchors (no domain whitelist)
  const pinned = await autoCollectVerificationBundle({
    keystore, chains: [chain],
    didResolver: new DidWebResolver({ fetcher: jsonFetcher(doc) }),
    expectedDids: { [ALICE]: WEB_DID },
    requireDidBinding: true,
  });
  assert.equal(pinned.stats.didWebAnchored, 1);
  assert.equal(verifyBundle(pinned.bundle).ok, true);

  // wrong pin does not anchor; rejected before fetch
  const wrongCalls: string[] = [];
  await assert.rejects(() => autoCollectVerificationBundle({
    keystore, chains: [chain],
    didResolver: new DidWebResolver({ fetcher: jsonFetcher(doc, wrongCalls) }),
    expectedDids: { [ALICE]: "did:web:other.org" },
  }), DidWebTrustAnchorError);
  assert.equal(wrongCalls.length, 0);

  // host match anchors because agent_id domain equals the did:web host
  const hosted = await autoCollectVerificationBundle({
    keystore, chains: [chain],
    didResolver: new DidWebResolver({ fetcher: jsonFetcher(doc) }),
    requireDidHostMatch: true, requireDidBinding: true,
  });
  assert.equal(hosted.stats.didWebAssertions, 1);
  assert.equal(hosted.stats.didWebAnchored, 1);
  assert.equal(verifyBundle(hosted.bundle).ok, true, verifyBundle(hosted.bundle).toText());
});

test("autoCollect anchors every epoch document and snapshots once", async () => {
  const { keystore, chain, doc } = didWebFixture(true);
  assert.equal(chain.docs.length, 2);
  const calls: string[] = [];
  const { bundle, stats } = await autoCollectVerificationBundle({
    keystore, chains: [chain],
    allowedDomains: ["example.com"],
    didResolver: new DidWebResolver({ fetcher: jsonFetcher(doc, calls) }),
    expectedDids: { [ALICE]: WEB_DID },
    requireDidBinding: true, requireDidHostMatch: true,
  });
  assert.equal(stats.didWebAssertions, 1); // same DID across both epochs -> deduped
  assert.equal(stats.didWebAnchored, 1);
  assert.equal(calls.length, 1);
  assert.equal(bundle.did_documents.length, 1);
  const verified = verifyBundle(bundle);
  assert.equal(verified.ok, true, verified.toText());

  // an unanchored did:web in the second epoch also blocks collection
  const second = chain.docs[1] as unknown as Record<string, unknown>;
  const binding = second.did_binding as Record<string, unknown>;
  const tamperedChain = {
    ...chain,
    docs: [chain.docs[0], { ...second, did_binding: { ...binding, did: "did:web:other.org" } }],
  };
  const calls2: string[] = [];
  await assert.rejects(() => autoCollectVerificationBundle({
    keystore, chains: [tamperedChain],
    allowedDomains: ["example.com"],
    didResolver: new DidWebResolver({ fetcher: jsonFetcher(doc, calls2) }),
  }), (err: unknown) => {
    assert.ok(err instanceof DidWebTrustAnchorError);
    assert.deepEqual(err.dids, ["did:web:other.org"]);
    return true;
  });
  assert.equal(calls2.length, 0);
});

test("autoCollect verifies collected chains before signing", async () => {
  const { keystore, chain } = didWebFixture();

  // did:web assertion cannot be verified at collect time without snapshots
  await assert.rejects(() => autoCollectVerificationBundle({
    keystore, chains: [chain], allowedDomains: ["example.com"], snapshotDidWeb: false,
  }), (err: unknown) => {
    assert.ok(err instanceof CollectionVerificationError);
    assert.equal(err.failures.length, 1);
    assert.equal(err.failures[0].agentId, ALICE);
    assert.match(err.failures[0].message, /did:web requires a resolver or snapshot/);
    return true;
  });

  // explicit skip still builds a bundle (but it has no DID snapshot)
  const skipped = await autoCollectVerificationBundle({
    keystore, chains: [chain], allowedDomains: ["example.com"],
    snapshotDidWeb: false, verifyChains: false,
  });
  assert.equal(skipped.bundle.did_documents.length, 0);

  // missing binding when requireDidBinding is enabled
  const ks2 = KeyStore.fromSeeds(ALICE, Buffer.alloc(32, 41), Buffer.alloc(32, 42));
  const noBinding = IdentityStore.create(ALICE, ks2, [
    { transport: "aweb", address: "example.com/alice" },
  ]).exportChain();
  await assert.rejects(() => autoCollectVerificationBundle({
    keystore: ks2, chains: [noBinding], requireDidBinding: true, snapshotDidWeb: false,
  }), (err: unknown) => {
    assert.ok(err instanceof CollectionVerificationError);
    assert.match(err.failures[0].message, /did_binding required but absent/);
    return true;
  });
});

function runCli(args: string[]) {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
  return { code: result.status ?? -1, out: result.stdout ?? "", err: result.stderr ?? "" };
}

test("collect CLI enforces did:web trust anchors and chain verification", () => {
  const dir = mkdtempSync(join(tmpdir(), "agentlink-collect-trust-"));
  const { keystore, chain } = didWebFixture();
  const ksPath = join(dir, "ks.json");
  const chainPath = join(dir, "chain.json");
  keystore.save(ksPath);
  writeFileSync(chainPath, JSON.stringify(chain), "utf8");
  const base = ["collect", "--keystore", ksPath, "--chain", chainPath];

  // strict default: unanchored did:web rejected before fetch
  const unanchored = runCli(base);
  assert.equal(unanchored.code, 1, unanchored.err);
  assert.match(unanchored.err, /collect failed: did:web trust anchor check failed/);
  assert.match(unanchored.err, /not covered by any trust anchor/);

  // invalid trust-anchor domain is a usage error
  const badDomain = runCli([...base, "--allowed-domain", "https://example.com"]);
  assert.equal(badDomain.code, 2);
  assert.match(badDomain.err, /invalid allowed domain/);

  // host match anchors the did:web host, but without snapshots chain verification fails
  const hostMatched = runCli([...base, "--require-did-host-match", "--no-snapshot"]);
  assert.equal(hostMatched.code, 1, hostMatched.err);
  assert.match(hostMatched.err, /collected identity chain verification failed/);
  assert.doesNotMatch(hostMatched.err, /trust anchor check failed/);

  // domain whitelist anchors; skipping snapshots/verification packages offline
  const output = join(dir, "out", "bundle.json");
  const allowed = runCli([
    ...base, "--allowed-domain", "example.com", "--no-snapshot",
    "--no-verify-chains", "-o", output,
  ]);
  assert.equal(allowed.code, 0, allowed.err);
  assert.match(allowed.err, /collected: chains=1 messages=0\/0 receipts=0/);
  assert.match(allowed.err, /did:web trust anchors: anchored=1\/1/);
  const bundle = JSON.parse(readFileSync(output, "utf8"));
  assert.equal(bundle.identities.length, 1);
  assert.deepEqual(bundle.did_documents, []);
  assert.equal(bundle.verification_policy.require_did_host_match, false);

  // expected-DID pin alone anchors without a domain whitelist
  const pinned = runCli([
    ...base, "--expected-did", `${ALICE}=${WEB_DID}`, "--require-did-binding",
    "--no-snapshot", "--no-verify-chains",
  ]);
  assert.equal(pinned.code, 0, pinned.err);
  assert.match(pinned.err, /did:web trust anchors: anchored=1\/1/);
  const pinnedBundle = JSON.parse(pinned.out);
  assert.equal(pinnedBundle.verification_policy.require_did_binding, true);
  assert.deepEqual(pinnedBundle.verification_policy.expected_dids, { [ALICE]: WEB_DID });

  // explicit opt-out allows unanchored evidence
  const optOut = runCli([
    ...base, "--allow-unanchored-did-web", "--no-snapshot", "--no-verify-chains",
  ]);
  assert.equal(optOut.code, 0, optOut.err);
  assert.match(optOut.err, /did:web trust anchors: anchored=0\/1/);
  assert.equal(JSON.parse(optOut.out).identities.length, 1);
});
