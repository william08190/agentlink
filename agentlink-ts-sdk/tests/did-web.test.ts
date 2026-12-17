/** did:web URL/parsing/resolvers + identity integration tests (SPEC §12.5). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  DidResolutionError, DidWebResolver, IdentityStore, KeyStore,
  SnapshotDidResolver, b58encode, buildDidBinding, buildDocument,
  didDocumentSha256, didWebUrl, ed25519PublicFromDidWebDocument,
  verifyChain, verifyDidBinding, verifyDocument, defaultDidWebFetcher,
} from "../src/index.js";
import type { IdentityBinding } from "../src/index.js";

const ALICE = "agentlink://example.com/alice";
const WEB_DID = "did:web:example.com";

interface BundleFixture {
  web_did: string;
  bob_did: string;
  did_document: Record<string, unknown>;
  bundle: Record<string, any>;
}
const bundleFixture = JSON.parse(
  readFileSync(new URL("../../tests/fixtures/python-bundle.json", import.meta.url), "utf8"),
) as BundleFixture;

function multibase(pub: Buffer): string {
  return "z" + b58encode(Buffer.concat([Buffer.from([0xed, 0x01]), pub]));
}

function b64u(buf: Buffer): string {
  return buf.toString("base64url");
}

function webDoc(did: string, pub: Buffer, options: {
  frag?: string; type?: string; material?: Record<string, unknown>;
} = {}): Record<string, unknown> {
  const vm: Record<string, unknown> = {
    id: `${did}#${options.frag ?? "key-1"}`,
    type: options.type ?? "Multikey",
    controller: did,
    publicKeyMultibase: multibase(pub),
  };
  if (options.material) {
    delete vm.publicKeyMultibase;
    Object.assign(vm, options.material);
  }
  return {
    "@context": ["https://www.w3.org/ns/did/v1"],
    id: did,
    verificationMethod: [vm],
    assertionMethod: [vm.id],
  };
}

function jsonFetcher(doc: Record<string, unknown>, urls?: string[]) {
  return async (url: string) => {
    if (urls) {
      urls.push(url);
    }
    return JSON.stringify(doc);
  };
}

test("didWebUrl derivation vectors and injection rejection", () => {
  assert.equal(didWebUrl("did:web:example.com"), "https://example.com/.well-known/did.json");
  assert.equal(didWebUrl("did:web:example.com#key-1"), "https://example.com/.well-known/did.json");
  assert.equal(didWebUrl("did:web:example.com:u:alice"), "https://example.com/u/alice/did.json");
  assert.equal(didWebUrl("did:web:example.com:org:team:a"), "https://example.com/org/team/a/did.json");
  assert.equal(didWebUrl("did:web:example.com%3A8443"), "https://example.com:8443/.well-known/did.json");
  assert.equal(didWebUrl("did:web:example.com%3A8443:u:alice"), "https://example.com:8443/u/alice/did.json");
  assert.equal(didWebUrl("did:web:EXAMPLE.com"), "https://example.com/.well-known/did.json");
  // matches Python quote(safe="-._~") escaping for path characters
  assert.equal(didWebUrl("did:web:example.com:a!b"), "https://example.com/a%21b/did.json");

  const bad = [
    "did:key:z6Mkabc", "did:web:", "did:web:example.com:", "did:web::example.com",
    "did:web:example.com#", "did:web:example.com#bad fragment",
    "did:web:example.com:..:did.json", "did:web:example.com:a%2Fb",
    "did:web:example.com:a%5Cb", "did:web:example.com:a%3Fb",
    "did:web:example.com%2Fevil", "did:web:user%40example.com",
    "did:web:example.com%3A99999", "did:web:example.com%3Aabc",
    "did:web:example.com%ZZ", "did:web:exa mple.com", "did:web:https://example.com",
    "did:web:exämple.com",
  ];
  for (const did of bad) {
    assert.throws(() => didWebUrl(did), DidResolutionError, did);
  }
  for (const did of ["did:web:example.com", "did:web:example.com%3A80", "did:web:example.com:a:b"]) {
    assert.ok(didWebUrl(did).startsWith("https://"));
  }
});

test("did:web document key encodings and selection rules", () => {
  const priv = KeyStore.fromSeeds(WEB_DID, Buffer.alloc(32, 5), Buffer.alloc(32, 6));
  const pub = priv.ed25519Public;
  const did = WEB_DID;
  const variants: Array<[string, Record<string, unknown>]> = [
    ["multibase-z", { publicKeyMultibase: multibase(pub) }],
    ["multibase-u", { type: "Multikey",
      publicKeyMultibase: "u" + b64u(Buffer.concat([Buffer.from([0xed, 0x01]), pub])) }],
    ["jwk", { type: "JsonWebKey2020",
      publicKeyJwk: { kty: "OKP", crv: "Ed25519", x: b64u(pub) } }],
    ["base58-legacy", { type: "Ed25519VerificationKey2018", publicKeyBase58: b58encode(pub) }],
    ["vk2020", { type: "Ed25519VerificationKey2020", publicKeyMultibase: multibase(pub) }],
  ];
  for (const [name, material] of variants) {
    const doc = webDoc(did, pub, { material });
    assert.deepEqual(ed25519PublicFromDidWebDocument(doc, did), pub, name);
  }
  const invalidMaterials: Array<Record<string, unknown>> = [
    { publicKeyMultibase: "z" + b58encode(Buffer.concat([Buffer.from([0xec, 0x01]), pub])) },
    { publicKeyMultibase: "z" + b58encode(Buffer.alloc(31, 1)) },
    { publicKeyMultibase: "mabc" },
    { type: "JsonWebKey2020", publicKeyJwk: { kty: "OKP", crv: "X25519", x: b64u(Buffer.alloc(32, 1)) } },
    { type: "JsonWebKey2020", publicKeyJwk: { kty: "OKP", crv: "Ed25519", x: b64u(Buffer.alloc(31, 1)) } },
    { type: "JsonWebKey2020",
      publicKeyJwk: { kty: "OKP", crv: "Ed25519", x: b64u(pub), d: "AAAA" } },
    { type: "Ed25519VerificationKey2018", publicKeyBase58: b58encode(Buffer.alloc(31, 1)) },
    { type: "X25519KeyAgreementKey2020", publicKeyMultibase: multibase(pub) },
    {},
  ];
  for (const material of invalidMaterials) {
    const doc = webDoc(did, pub, { material });
    assert.throws(() => ed25519PublicFromDidWebDocument(doc, did), DidResolutionError);
  }

  const p256 = {
    id: `${did}#p256`, type: "JsonWebKey2020", controller: did,
    publicKeyJwk: { kty: "EC", crv: "P-256", x: "AA", y: "BB" },
  };
  const edVm = { id: `${did}#ed`, type: "Multikey", controller: did, publicKeyMultibase: multibase(pub) };
  const mixed = { id: did, verificationMethod: [p256, edVm], assertionMethod: [p256.id, edVm.id] };
  assert.deepEqual(ed25519PublicFromDidWebDocument(mixed, did), pub);

  // ambiguous when multiple distinct Ed25519 assertion keys
  const other = KeyStore.fromSeeds("did:web:other", Buffer.alloc(32, 7), Buffer.alloc(32, 8));
  const two = {
    id: did,
    verificationMethod: [
      { id: `${did}#a`, type: "Multikey", controller: did, publicKeyMultibase: multibase(pub) },
      { id: `${did}#b`, type: "Multikey", controller: did, publicKeyMultibase: multibase(other.ed25519Public) },
    ],
  };
  assert.throws(() => ed25519PublicFromDidWebDocument(two, did), /ambiguous/);
  assert.deepEqual(ed25519PublicFromDidWebDocument(two, `${did}#a`), pub);
  assert.throws(() => ed25519PublicFromDidWebDocument(two, `${did}#missing`), /not found/);

  const noAssertion = {
    id: did,
    verificationMethod: [{ id: `${did}#a`, type: "Multikey", controller: did,
      publicKeyMultibase: multibase(pub) }],
    assertionMethod: [`${did}#other`],
  };
  assert.throws(() => ed25519PublicFromDidWebDocument(noAssertion, did), /no usable/);
  assert.deepEqual(ed25519PublicFromDidWebDocument(two, `${did}#b`), other.ed25519Public);

  const embedded = { id: did, verificationMethod: [edVm], assertionMethod: [
    { id: `${did}#embedded`, type: "Multikey", controller: did, publicKeyMultibase: multibase(other.ed25519Public) },
  ] };
  assert.deepEqual(ed25519PublicFromDidWebDocument(embedded, did), other.ed25519Public);
});

test("did:web document structure validation", () => {
  const priv = KeyStore.fromSeeds(WEB_DID, Buffer.alloc(32, 11), Buffer.alloc(32, 12));
  const um = webDoc(WEB_DID, priv.ed25519Public);
  const cases: Array<Record<string, unknown>> = [
    { ...um, id: "did:web:evil.com" },
    { ...um, deactivated: true },
    { id: WEB_DID },
    { id: WEB_DID, verificationMethod: [] },
    { id: WEB_DID, verificationMethod: [(um.verificationMethod as unknown[])[0],
      (um.verificationMethod as unknown[])[0]] },
    { id: WEB_DID, verificationMethod: [{ ...(um.verificationMethod as any)[0], controller: "did:web:evil.com" }] },
    { id: WEB_DID, verificationMethod: [{ ...(um.verificationMethod as any)[0], id: "did:web:evil.com#k" }] },
    { id: WEB_DID, verificationMethod: [{ ...(um.verificationMethod as any)[0], id: WEB_DID }] },
    { ...um, assertionMethod: [] },
    { ...um, assertionMethod: [123] },
  ];
  for (const doc of cases) {
    assert.throws(() => ed25519PublicFromDidWebDocument(doc, WEB_DID), DidResolutionError);
  }
  assert.throws(() => ed25519PublicFromDidWebDocument(null, WEB_DID), DidResolutionError);
});

test("SnapshotDidResolver validates integrity and resolves offline", () => {
  const doc = bundleFixture.did_document;
  const entry = {
    did: WEB_DID,
    url: didWebUrl(WEB_DID),
    retrieved_at: "2026-12-16T10:00:00Z",
    sha256: didDocumentSha256(doc),
    document: doc,
  };
  const resolver = new SnapshotDidResolver([entry]);
  const key = resolver.resolvePublicKey(WEB_DID);
  assert.equal(key.length, 32);
  assert.deepEqual(resolver.resolvePublicKey(`${WEB_DID}#key-1`), key);
  assert.throws(() => resolver.resolvePublicKey("did:web:unknown.example"), DidResolutionError);
  assert.throws(() => new SnapshotDidResolver([{ ...entry, sha256: "sha256:" + "0".repeat(64) }]),
    DidResolutionError);
  assert.throws(() => new SnapshotDidResolver([entry, entry]), /duplicate/);
  assert.throws(() => new SnapshotDidResolver([{ ...entry, did: `${WEB_DID}#key-1` }]),
    DidResolutionError);
  assert.throws(() => new SnapshotDidResolver([{ ...entry, document: { ...doc, id: "did:web:x" } }]),
    /does not match/);
  assert.throws(() => new SnapshotDidResolver("not array"), DidResolutionError);
});

test("DidWebResolver fetches with URL derivation, cache, TTL and force refresh", async () => {
  const priv = KeyStore.fromSeeds(WEB_DID, Buffer.alloc(32, 21), Buffer.alloc(32, 22));
  const doc = webDoc(WEB_DID, priv.ed25519Public);
  const calls: string[] = [];
  let now = 1000;
  const resolver = new DidWebResolver({
    fetcher: jsonFetcher(doc, calls), ttlMs: 1000, clock: () => now,
  });
  await resolver.resolveDocument(WEB_DID);
  await resolver.resolveDocument(`${WEB_DID}#key-1`);
  assert.equal(calls.length, 1);
  assert.equal(calls[0], "https://example.com/.well-known/did.json");
  now += 999;
  await resolver.resolveDocument(WEB_DID);
  assert.equal(calls.length, 1);
  now += 2;
  await resolver.resolveDocument(WEB_DID);
  assert.equal(calls.length, 2);
  resolver.invalidate(WEB_DID);
  await resolver.resolveDocument(WEB_DID);
  assert.equal(calls.length, 3);
  await resolver.resolveDocument(WEB_DID, { forceRefresh: true });
  assert.equal(calls.length, 4);
  resolver.clear();

  const callsTtl0: string[] = [];
  const noCache = new DidWebResolver({ fetcher: jsonFetcher(doc, callsTtl0), ttlMs: 0 });
  await noCache.resolveDocument(WEB_DID);
  await noCache.resolveDocument(WEB_DID);
  assert.equal(callsTtl0.length, 2);

  // fetcher may return an object, Uint8Array or string; malformed values rejected
  for (const raw of [doc, Buffer.from(JSON.stringify(doc)), new TextEncoder().encode(JSON.stringify(doc))]) {
    const r = new DidWebResolver({ fetcher: () => raw });
    assert.deepEqual(await r.resolvePublicKey(WEB_DID), priv.ed25519Public);
  }
  for (const raw of ["not json", "[]", [1, 2, 3], Buffer.from(""), null]) {
    const r = new DidWebResolver({ fetcher: () => raw });
    await assert.rejects(() => r.resolveDocument(WEB_DID), DidResolutionError);
  }
});

test("DidWebResolver allowedDomains whitelist blocks before fetch and contains errors", async () => {
  const priv = KeyStore.fromSeeds(WEB_DID, Buffer.alloc(32, 23), Buffer.alloc(32, 24));
  const doc = webDoc(WEB_DID, priv.ed25519Public);
  const calls: string[] = [];
  const resolver = new DidWebResolver({
    fetcher: jsonFetcher(doc, calls), allowedDomains: ["example.com"],
  });
  await resolver.resolveDocument(WEB_DID);
  const sub = "did:web:agents.example.com";
  await resolver.resolveDocument(sub).catch(() => undefined); // fetch returns doc with wrong id only at key-selection
  assert.equal(calls.length, 2);
  const calls2: string[] = [];
  const strict = new DidWebResolver({
    fetcher: jsonFetcher(doc, calls2), allowedDomains: ["example.com"],
  });
  await assert.rejects(() => strict.resolveDocument("did:web:evil.com"), /allowedDomains/);
  assert.equal(calls2.length, 0);
  assert.throws(() => new DidWebResolver({ allowedDomains: [] }), /must not be empty/);

  const failing = new DidWebResolver({ fetcher: () => { throw new Error("network down"); } });
  await assert.rejects(() => failing.resolveDocument(WEB_DID), /fetch failed/);
  const broken = new DidWebResolver({ fetcher: () => raiseResolveError() });
  await assert.rejects(() => broken.resolveDocument(WEB_DID), DidResolutionError);

  const big = new DidWebResolver({
    fetcher: () => Buffer.alloc(100, 0x20), maxBytes: 32,
  });
  await assert.rejects(() => big.resolveDocument(WEB_DID), /size limit/);
});

function raiseResolveError(): never {
  throw new DidResolutionError("custom resolver failure");
}

test("toSnapshotResolver produces a sync snapshot usable by verifyDidBinding", async () => {
  const priv = KeyStore.fromSeeds(WEB_DID, Buffer.alloc(32, 25), Buffer.alloc(32, 26));
  const doc = webDoc(WEB_DID, priv.ed25519Public);
  const resolver = new DidWebResolver({ fetcher: jsonFetcher(doc) });
  const snapshot = await resolver.toSnapshotResolver([WEB_DID, `${WEB_DID}#key-1`]);
  assert.deepEqual(snapshot.resolvePublicKey(WEB_DID), priv.ed25519Public);

  const alice = KeyStore.fromSeeds(ALICE, Buffer.alloc(32, 27), Buffer.alloc(32, 28));
  const didKey = KeyStore.fromSeeds("did:web:example.com", Buffer.alloc(32, 25), Buffer.alloc(32, 26));
  const binding = buildDidBinding(ALICE, 0, Buffer.from(alice.ed25519Public).toString("base64"),
    didKey, { did: WEB_DID });
  assert.deepEqual(verifyDidBinding(binding, {
    agentId: ALICE, epoch: 0,
    signingKeyB64: Buffer.from(alice.ed25519Public).toString("base64"),
    resolver: snapshot, requireDidHostMatch: true,
  }), [true, ""]);
  const noResolver = verifyDidBinding(binding, {
    agentId: ALICE, epoch: 0,
    signingKeyB64: Buffer.from(alice.ed25519Public).toString("base64"),
  });
  assert.equal(noResolver[0], false);
  assert.match(noResolver[1], /resolver or snapshot/);
  const mismatch = verifyDidBinding(binding, {
    agentId: "agentlink://evil.com/alice", epoch: 0,
    signingKeyB64: Buffer.from(alice.ed25519Public).toString("base64"),
    resolver: snapshot, requireDidHostMatch: true,
  });
  assert.equal(mismatch[0], false);
  assert.match(mismatch[1], /does not match/);
  assert.throws(() => buildDidBinding(ALICE, 0, "AAAA", didKey, { did: "did:web:example.com:.." }),
    DidResolutionError);
});

test("identity document/chain/migration with did:web snapshot resolver", async () => {
  const didStore = KeyStore.fromSeeds(WEB_DID, Buffer.alloc(32, 31), Buffer.alloc(32, 32));
  const k0 = KeyStore.fromSeeds(ALICE, Buffer.alloc(32, 33), Buffer.alloc(32, 34));
  const k1 = KeyStore.fromSeeds(ALICE, Buffer.alloc(32, 35), Buffer.alloc(32, 36));
  const doc = webDoc(WEB_DID, didStore.ed25519Public);
  const snapshot = await new DidWebResolver({ fetcher: jsonFetcher(doc) })
    .toSnapshotResolver([WEB_DID]);
  const bindsOld: IdentityBinding[] = [{
    transport: "aweb", address: "example.com/alice", host_id: "ws-old", did: WEB_DID,
  }];
  const bindsNew: IdentityBinding[] = [{
    transport: "aweb", address: "example.com/alice", host_id: "ws-new", did: WEB_DID,
  }];
  const b0 = buildDidBinding(ALICE, 0, Buffer.from(k0.ed25519Public).toString("base64"),
    didStore, { did: WEB_DID });
  const store = IdentityStore.create(ALICE, k0, bindsOld, { didBinding: b0 });
  const ver0 = store.verify({
    requireDidBinding: true, expectedDid: WEB_DID,
    resolver: snapshot, requireDidHostMatch: true,
  });
  assert.equal(ver0.ok, true, ver0.message);
  assert.equal(ver0.epoch, 0);

  const b1 = buildDidBinding(ALICE, 1, Buffer.from(k1.ed25519Public).toString("base64"),
    didStore, { did: WEB_DID });
  store.migrate(k0, k1, bindsNew, {
    reason: "host-migration", didBinding: b1,
    resolver: snapshot, requireDidHostMatch: true,
  });
  const ver1 = store.verify({
    requireDidBinding: true, expectedDid: WEB_DID,
    resolver: snapshot, requireDidHostMatch: true,
  });
  assert.equal(ver1.ok, true, ver1.message);
  assert.equal(ver1.epoch, 1);
  assert.equal(verifyChain(store.exportChain().docs, store.exportChain().proofs, {
    requireDidBinding: true, expectedDid: WEB_DID, resolver: snapshot,
    requireDidHostMatch: true,
  }).ok, true);

  // missing snapshot -> DID assertion invalid with code
  const noResolver = store.verify({ requireDidBinding: true, expectedDid: WEB_DID });
  assert.equal(noResolver.ok, false);
  assert.equal(noResolver.code, "ERR_DID_ASSERTION_INVALID");

  // expected DID mismatch
  assert.equal(verifyDocument(store.current as unknown as Record<string, unknown>, {
    requireDidBinding: true, expectedDid: "did:web:other.example",
    resolver: snapshot, requireDidHostMatch: true,
  })[0], false);

  // host mismatch when agent domain != did:web host
  const otherAgent = "agentlink://other.com/alice";
  const otherKey = KeyStore.fromSeeds(otherAgent, Buffer.alloc(32, 41), Buffer.alloc(32, 42));
  const otherBinding = buildDidBinding(otherAgent, 0,
    Buffer.from(otherKey.ed25519Public).toString("base64"), didStore, { did: WEB_DID });
  const otherDoc = buildDocument(otherAgent, 0, otherKey, bindsOld, { didBinding: otherBinding });
  assert.equal(verifyDocument(otherDoc as unknown as Record<string, unknown>, {
    requireDidBinding: true, expectedDid: WEB_DID, resolver: snapshot,
    requireDidHostMatch: true,
  })[0], false);
  assert.equal(verifyDocument(otherDoc as unknown as Record<string, unknown>, {
    requireDidBinding: true, expectedDid: WEB_DID, resolver: snapshot,
    requireDidHostMatch: false,
  })[0], true);
});

test("defaultDidWebFetcher rejects non-https schemes", async () => {
  await assert.rejects(() => defaultDidWebFetcher("http://example.com/.well-known/did.json", 1000, 1024),
    DidResolutionError);
  await assert.rejects(() => defaultDidWebFetcher("file:///etc/passwd", 1000, 1024),
    DidResolutionError);
});

test("live did:web samples over HTTPS (skipped when offline)", async (t) => {
  const resolver = new DidWebResolver({ timeoutMs: 6000 });
  try {
    await resolver.resolveDocument("did:web:veramo.io");
  } catch (ex) {
    t.skip(`network unavailable: ${(ex as Error).message}`);
    return;
  }
  const k2 = await resolver.resolvePublicKey("did:web:veramo.io#root-2");
  const k3 = await resolver.resolvePublicKey("did:web:veramo.io#root-3");
  assert.equal(k2.length, 32);
  assert.deepEqual(k2, k3); // legacy base58 and multibase agree
  await assert.rejects(() => resolver.resolvePublicKey("did:web:veramo.io#root-1"),
    DidResolutionError); // secp256k1
  await assert.rejects(() => resolver.resolvePublicKey("did:web:identity.foundation"),
    DidResolutionError); // P-256 only
});
