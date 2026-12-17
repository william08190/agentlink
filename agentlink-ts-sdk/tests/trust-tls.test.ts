/** did:web trust anchors in `build` + TLS certificate pinning (local HTTPS server). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createServer } from "node:https";
import { X509Certificate } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  DidWebResolver, DidWebTrustAnchorError, IdentityStore, KeyStore,
  SnapshotDidResolver, autoCollectVerificationBundle, b58encode, b64encode,
  buildDidBinding, buildVerificationBundle, createPinnedDidWebFetcher,
  didWebHost, didWebUrl, documentSha256, mergeCaWithSystemRoots,
  normalizeSpkiPins, systemCaCertificates, tlsSpkiPin, verifyBundle,
} from "../src/index.js";
import { makeLocalCert } from "./helpers/local-cert.js";

const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));
const CERT = makeLocalCert();

const WEB_DID = "did:web:example.com";
const ALICE = "agentlink://example.com/alice";

function makeWebDoc(id: string, pub: Buffer): Record<string, unknown> {
  return {
    "@context": ["https://www.w3.org/ns/did/v1"],
    id,
    verificationMethod: [{
      id: `${id}#key-1`, type: "Multikey", controller: id,
      publicKeyMultibase: "z" + b58encode(Buffer.concat([Buffer.from([0xed, 0x01]), pub])),
    }],
    assertionMethod: [`${id}#key-1`],
  };
}

function exampleFixture() {
  const didKey = KeyStore.fromSeeds(WEB_DID, Buffer.alloc(32, 61), Buffer.alloc(32, 62));
  const ks = KeyStore.fromSeeds(ALICE, Buffer.alloc(32, 63), Buffer.alloc(32, 64));
  const doc = makeWebDoc(WEB_DID, didKey.ed25519Public);
  const store = IdentityStore.create(ALICE, ks, [
    { transport: "aweb", address: "example.com/alice", did: WEB_DID },
  ], {
    didBinding: buildDidBinding(ALICE, 0, b64encode(ks.ed25519Public), didKey, { did: WEB_DID }),
  });
  return { ks, chain: store.exportChain(), doc };
}

test("SPKI pin helpers normalize hex/base64 and validate inputs", () => {
  assert.equal(CERT.pin, `sha256/${Buffer.from(CERT.spki_sha256_hex, "hex").toString("base64")}`);
  assert.equal(tlsSpkiPin(CERT.cert), CERT.pin);
  const der = new X509Certificate(CERT.cert).raw;
  assert.equal(tlsSpkiPin(der), CERT.pin);
  assert.equal(tlsSpkiPin(Buffer.from(CERT.cert, "utf8")), CERT.pin);

  for (const raw of [
    CERT.pin, CERT.spki_sha256_hex, `sha256:${CERT.spki_sha256_hex}`,
    `sha256/${CERT.spki_sha256_hex}`, CERT.pin.replace(/=$/, ""),
  ]) {
    assert.deepEqual(normalizeSpkiPins([raw, CERT.pin]), [CERT.pin], raw);
  }
  for (const bad of [[], [""], ["sha256/abc"], ["deadbeef"], ["sha256/" + "!".repeat(43)], [123]]) {
    assert.throws(() => normalizeSpkiPins(bad as string[]),
      /invalid TLS SPKI pin|must not be empty|must be a string|must be an array/);
  }
  assert.throws(() => tlsSpkiPin("not a certificate"), /invalid certificate/);
  assert.throws(() => tlsSpkiPin(Buffer.alloc(0)), /invalid certificate/);
  assert.throws(() => tlsSpkiPin(123 as never), /certificate must be/);

  // resolver rejects pins combined with a custom fetcher / invalid CA / empty pins
  assert.throws(() => new DidWebResolver({
    fetcher: () => "{}", spkiPins: [CERT.pin],
  }), /custom fetcher must enforce its own TLS policy/);
  assert.throws(() => new DidWebResolver({ spkiPins: [] }), /must not be empty/);
  assert.throws(() => new DidWebResolver({ ca: "" }), /ca must be a non-empty/);
  assert.throws(() => new DidWebResolver({ ca: [] as never }), /ca must be a non-empty/);
  assert.throws(() => createPinnedDidWebFetcher({}), /requires spkiPins or ca/);
});

test("custom CA bundles are appended to system roots instead of replacing them", () => {
  const defaults = systemCaCertificates();
  assert.ok(defaults.length > 0, "expected Node default CA roots");
  const uniqueDefaults = [...new Set(defaults.map((pem) => pem.trim()))];
  const merged = mergeCaWithSystemRoots(CERT.cert);
  assert.equal(merged.length, uniqueDefaults.length + 1);
  for (const pem of uniqueDefaults) {
    assert.ok(merged.some((entry) => entry.trim() === pem), "default root missing");
  }
  assert.ok(merged.some((entry) => entry.trim() === CERT.cert.trim()));

  // Buffer / array inputs and duplicate custom certificates are normalized
  const again = mergeCaWithSystemRoots([Buffer.from(CERT.cert), CERT.cert]);
  assert.equal(again.length, merged.length);
  assert.equal(mergeCaWithSystemRoots(CERT.cert).length, merged.length);

  // non-PEM / empty CA bundles are rejected early
  for (const bad of ["", "not a certificate", [CERT.cert, "nope"], []]) {
    assert.throws(() => mergeCaWithSystemRoots(bad as never),
      /ca must be a non-empty PEM certificate/);
  }
  assert.throws(() => new DidWebResolver({ ca: "not a certificate" }),
    /PEM certificate/);
});

test("build enforces did:web trust anchors before fetching", async () => {
  const { ks, chain, doc } = exampleFixture();
  let calls = 0;
  const resolver = {
    resolveDocument: async () => {
      calls += 1;
      return doc;
    },
  };

  await assert.rejects(() => buildVerificationBundle(chain, {
    keystore: ks, didResolver: resolver,
  }), (err: unknown) => {
    assert.ok(err instanceof DidWebTrustAnchorError);
    assert.deepEqual(err.dids, [WEB_DID]);
    assert.match(err.message, /did:web trust anchor check failed before snapshot fetch/);
    assert.match(err.message, /not covered by any trust anchor/);
    return true;
  });
  assert.equal(calls, 0);

  // exact expected-DID pin anchors
  const pinned = await buildVerificationBundle(chain, {
    keystore: ks, didResolver: resolver,
    expectedDids: { [ALICE]: WEB_DID }, requireDidBinding: true,
  });
  assert.equal(calls, 1);
  assert.equal(pinned.did_documents.length, 1);
  assert.equal(verifyBundle(pinned).ok, true, verifyBundle(pinned).toText());

  // domain whitelist anchors
  const byDomain = await buildVerificationBundle(chain, {
    keystore: ks, didResolver: resolver,
    allowedDomains: ["example.com"], requireDidBinding: true,
  });
  assert.equal(calls, 2);
  assert.equal(verifyBundle(byDomain).ok, true);

  // explicit opt-out skips the anchor gate
  const open = await buildVerificationBundle(chain, {
    keystore: ks, didResolver: resolver, requireDidWebTrust: false,
  });
  assert.equal(calls, 3);
  assert.equal(open.did_documents.length, 1);

  // pins/CA cannot be silently ignored with a custom resolver
  await assert.rejects(() => buildVerificationBundle(chain, {
    keystore: ks, didResolver: resolver,
    expectedDids: { [ALICE]: WEB_DID }, spkiPins: [CERT.pin],
  }), /custom didResolver must enforce its own TLS policy/);
  assert.equal(calls, 3);
});

async function startLocalHttps(
  handler: Parameters<typeof createServer>[1],
): Promise<{ port: number; origin: string; close: () => Promise<void> }> {
  const server = createServer({ cert: CERT.cert, key: CERT.key }, handler);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  return {
    port,
    origin: `https://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

test("build + DidWebResolver pin the leaf SPKI and verify TLS chains", async () => {
  const requests: string[] = [];
  let mode: "ok" | "redirect" | "evil" | "big" = "ok";
  const local = await startLocalHttps((req, res) => {
    requests.push(req.url ?? "");
    if (mode === "evil" && req.url === "/evil") {
      res.writeHead(302, { Location: "https://evil.example/.well-known/did.json" }).end();
      return;
    }
    if (mode === "redirect" && req.url === "/redirect") {
      res.writeHead(302, { Location: "/final" }).end();
      return;
    }
    if (mode === "redirect" && req.url === "/final") {
      res.writeHead(200, { "Content-Type": "application/json" }).end("{\"ok\":true}");
      return;
    }
    if (mode === "big" && req.url === "/big") {
      res.writeHead(200, { "Content-Type": "application/json" }).end("x".repeat(2048));
      return;
    }
    if (req.url === "/.well-known/did.json") {
      res.writeHead(200, { "Content-Type": "application/did+ld+json" })
        .end(JSON.stringify(localFixture.doc));
      return;
    }
    res.writeHead(404).end();
  });
  const baseDid = `did:web:127.0.0.1%3A${local.port}`;
  const agent = "agentlink://127.0.0.1/alice";
  const didKey = KeyStore.fromSeeds(baseDid, Buffer.alloc(32, 71), Buffer.alloc(32, 72));
  const ks = KeyStore.fromSeeds(agent, Buffer.alloc(32, 73), Buffer.alloc(32, 74));
  const localFixture = {
    baseDid, agent, ks, didKey,
    doc: makeWebDoc(baseDid, didKey.ed25519Public),
    chain: IdentityStore.create(agent, ks, [
      { transport: "aweb", address: "127.0.0.1/alice", did: baseDid },
    ], {
      didBinding: buildDidBinding(agent, 0, b64encode(ks.ed25519Public), didKey,
        { did: baseDid }),
    }).exportChain(),
  };
  try {
    assert.equal(didWebHost(baseDid), `127.0.0.1:${local.port}`);
    assert.equal(didWebUrl(baseDid), `https://127.0.0.1:${local.port}/.well-known/did.json`);

    // anchor + custom CA + SPKI pin -> real HTTPS fetch succeeds
    const pinned = await buildVerificationBundle(localFixture.chain, {
      keystore: ks,
      allowedDomains: ["127.0.0.1"],
      ca: CERT.cert,
      spkiPins: [CERT.pin],
      requireDidBinding: true,
      expectedDids: { [agent]: baseDid },
      createdAt: "2026-12-16T13:00:00Z",
    });
    assert.deepEqual(requests, ["/.well-known/did.json"]);
    assert.equal(pinned.did_documents.length, 1);
    assert.equal(pinned.did_documents[0].did, baseDid);
    assert.equal(pinned.did_documents[0].url, didWebUrl(baseDid));
    assert.equal(pinned.did_documents[0].sha256, documentSha256(localFixture.doc));
    const verified = verifyBundle(pinned);
    assert.equal(verified.ok, true, verified.toText());

    // CA bundle alone (no pin) still verifies chain + hostname
    requests.length = 0;
    const caOnly = await buildVerificationBundle(localFixture.chain, {
      keystore: ks, allowedDomains: ["127.0.0.1"], ca: CERT.cert,
      requireDidBinding: true,
    });
    assert.equal(caOnly.did_documents.length, 1);
    assert.equal(verifyBundle(caOnly).ok, true);

    // wrong pin fails during the TLS handshake, before any HTTP request
    requests.length = 0;
    const wrongPin = `sha256/${Buffer.alloc(32, 7).toString("base64")}`;
    await assert.rejects(() => buildVerificationBundle(localFixture.chain, {
      keystore: ks, allowedDomains: ["127.0.0.1"], ca: CERT.cert,
      spkiPins: [wrongPin], requireDidBinding: true,
    }), /SPKI pin mismatch/);
    assert.deepEqual(requests, []);

    // self-signed cert without a custom CA fails chain verification
    await assert.rejects(() => buildVerificationBundle(localFixture.chain, {
      keystore: ks, allowedDomains: ["127.0.0.1"], spkiPins: [CERT.pin],
      requireDidBinding: true,
    }), /did:web fetch failed/);
    assert.deepEqual(requests, []);

    // pinned fetcher handles same-origin redirects, rejects cross-origin, caps size
    const fetcher = createPinnedDidWebFetcher({ spkiPins: [CERT.pin], ca: CERT.cert });
    mode = "redirect";
    const redirected = await fetcher(`${local.origin}/redirect`, 2000, 1024);
    assert.equal(Buffer.from(redirected as Buffer).toString("utf8"), "{\"ok\":true}");
    mode = "evil";
    await assert.rejects(async () => { await fetcher(`${local.origin}/evil`, 2000, 1024); },
      /refusing did:web redirect to a different origin/);
    mode = "big";
    await assert.rejects(async () => { await fetcher(`${local.origin}/big`, 2000, 128); },
      /exceeds size limit/);
  } finally {
    await local.close();
  }
});

test("collect passes TLS pins/CA through to the build snapshot fetcher", async () => {
  const local = await startLocalHttps((req, res) => {
    if (req.url === "/.well-known/did.json") {
      res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify(localFixture.doc));
      return;
    }
    res.writeHead(404).end();
  });
  const baseDid = `did:web:127.0.0.1%3A${local.port}`;
  const agent = "agentlink://127.0.0.1/alice";
  const didKey = KeyStore.fromSeeds(baseDid, Buffer.alloc(32, 75), Buffer.alloc(32, 76));
  const ks = KeyStore.fromSeeds(agent, Buffer.alloc(32, 77), Buffer.alloc(32, 78));
  const localFixture = {
    doc: makeWebDoc(baseDid, didKey.ed25519Public),
    chain: IdentityStore.create(agent, ks, [
      { transport: "aweb", address: "127.0.0.1/alice", did: baseDid },
    ], {
      didBinding: buildDidBinding(agent, 0, b64encode(ks.ed25519Public), didKey,
        { did: baseDid }),
    }).exportChain(),
  };
  try {
    const { bundle, stats } = await autoCollectVerificationBundle({
      keystore: ks,
      chains: [localFixture.chain],
      allowedDomains: ["127.0.0.1"],
      ca: CERT.cert,
      spkiPins: [CERT.pin],
      requireDidBinding: true,
    });
    assert.equal(stats.didWebAnchored, 1);
    assert.equal(bundle.did_documents.length, 1);
    const verified = verifyBundle(bundle);
    assert.equal(verified.ok, true, verified.toText());

    // wrong pin surfaces from collect as a fetch failure
    await assert.rejects(() => autoCollectVerificationBundle({
      keystore: ks,
      chains: [localFixture.chain],
      allowedDomains: ["127.0.0.1"],
      ca: CERT.cert,
      spkiPins: [`sha256/${Buffer.alloc(32, 9).toString("base64")}`],
    }), /SPKI pin mismatch/);
  } finally {
    await local.close();
  }
});

function runCli(args: string[]) {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
  return { code: result.status ?? -1, out: result.stdout ?? "", err: result.stderr ?? "" };
}

test("CLI build trust gate, pin/CA flags and pin subcommand", () => {
  const dir = mkdtempSync(join(tmpdir(), "agentlink-trust-tls-"));
  const { ks, chain } = exampleFixture();
  const ksPath = join(dir, "ks.json");
  const chainPath = join(dir, "chain.json");
  const certPath = join(dir, "cert.pem");
  ks.save(ksPath);
  writeFileSync(chainPath, JSON.stringify(chain), "utf8");
  writeFileSync(certPath, CERT.cert, "utf8");
  const base = ["build", "--chain", chainPath, "--keystore", ksPath];

  // strict default: unanchored did:web rejected before fetch
  let r = runCli(base);
  assert.equal(r.code, 1, r.err);
  assert.match(r.err, /build failed: did:web trust anchor check failed before snapshot fetch/);
  assert.match(r.err, /not covered by any trust anchor/);

  // anchors anchor; no-snapshot + opt-out packages without network
  r = runCli([...base, "--expected-did", `${ALICE}=${WEB_DID}`, "--allow-unanchored-did-web",
    "--no-snapshot"]);
  assert.equal(r.code, 0, r.err);
  const bundle = JSON.parse(r.out);
  assert.equal(bundle.did_documents.length, 0);
  assert.deepEqual(bundle.verification_policy.expected_dids, { [ALICE]: WEB_DID });

  // explicit unanchored opt-out
  r = runCli([...base, "--allow-unanchored-did-web", "--no-snapshot"]);
  assert.equal(r.code, 0, r.err);

  // invalid TLS pin / CA file / allowed domain are usage errors
  r = runCli([...base, "--tls-pin", "not-a-pin"]);
  assert.equal(r.code, 2, r.err);
  assert.match(r.err, /invalid TLS SPKI pin/);
  r = runCli([...base, "--ca-cert", join(dir, "missing.pem")]);
  assert.equal(r.code, 2, r.err);
  assert.match(r.err, /cannot read --ca-cert/);
  const badCa = join(dir, "bad-ca.pem");
  writeFileSync(badCa, "not a certificate", "utf8");
  r = runCli([...base, "--ca-cert", badCa]);
  assert.equal(r.code, 2, r.err);
  assert.match(r.err, /--ca-cert .* does not contain a PEM certificate/);
  r = runCli([...base, "--allowed-domain", "https://example.com"]);
  assert.equal(r.code, 2, r.err);
  assert.match(r.err, /invalid allowed domain/);

  // pin subcommand computes the SPKI pin from a PEM certificate
  r = runCli(["pin", "--cert", certPath]);
  assert.equal(r.code, 0, r.err);
  assert.equal(r.out.trim(), CERT.pin);
  r = runCli(["pin"]);
  assert.equal(r.code, 2);
  assert.match(r.err, /--cert is required/);
  const badPem = join(dir, "bad.pem");
  writeFileSync(badPem, "not a certificate", "utf8");
  r = runCli(["pin", "--cert", badPem]);
  assert.equal(r.code, 2);
  assert.match(r.err, /error: /);
  r = runCli(["pin", "--cert", join(dir, "missing.pem")]);
  assert.equal(r.code, 2);

  // verify validates TLS flags even before touching the network
  const bundlePath = join(dir, "bundle.json");
  writeFileSync(bundlePath, JSON.stringify(bundle), "utf8");
  r = runCli(["verify", bundlePath, "--tls-pin", "bad"]);
  assert.equal(r.code, 2);
  assert.match(r.err, /invalid TLS SPKI pin/);
  r = runCli(["verify", bundlePath, "--live-resolve", "--allowed-domain", "https://x"]);
  assert.equal(r.code, 2);
  assert.match(r.err, /invalid allowed domain/);

  // collect validates TLS flags too (before any file/aWeb work)
  const idPath = join(dir, "alice-id.json");
  writeFileSync(idPath, JSON.stringify(chain), "utf8");
  r = runCli(["collect", "--keystore", ksPath, "--chain", idPath, "--tls-pin", "bad"]);
  assert.equal(r.code, 2);
  assert.match(r.err, /invalid TLS SPKI pin/);
});
