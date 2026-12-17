# AgentLink TypeScript Runtime SDK (v1.0.0)

TypeScript runtime SDK implementing the AgentLink v1 protocol minimal loop with
**zero runtime dependencies** (only `node:crypto`, `node:fs`, `node:path`) and
byte-level interoperability with the Python SDK.

## Install / build / test

```bash
cd agentlink-ts-sdk
npm install          # dev deps only: typescript, @types/node
npm run build        # tsc -> dist/
npm test             # build + node --test --test-concurrency=1 dist/tests/*.test.js (159 tests)
npm run typecheck    # tsc --noEmit (strict)
```

`npm test` runs test files serially (`--test-concurrency=1`): the real-aWeb
integration files share the local Docker workspaces/mailboxes and would
otherwise consume each other's test messages.

## Quickstart

```ts
import {
  AgentLinkNode, InMemoryBus, KeyStore, PolicyEngine, PolicyStore,
} from "@agentlink/sdk";

const aliceId = "agentlink://local/alice";
const bobId = "agentlink://local/bob";
const bus = new InMemoryBus();
const aliceKs = KeyStore.generate(aliceId);

const alice = new AgentLinkNode(aliceId, bus.createTransport(aliceId), {
  keystore: aliceKs,                         // signs outgoing §7 envelopes
});
const bob = new AgentLinkNode(bobId, bus.createTransport(bobId), {
  verifySignatures: true,                    // fail-closed §7 verification
  peerKeys: { [aliceId]: aliceKs.publicBundle().ed25519_public },
});

const receipt = alice.sendText(bobId, "hello from TypeScript");
const [result] = bob.receiveAndProcess();
console.log(receipt.ok, result.verdict.ok, result.verdict.statesVisited);
// true true [ 'Accepted', 'Persisted', 'Delivered', 'Read', 'Processed', 'Replied' ]
```

Using a policy file (same JSON format as Python `policies/default.json`):

```ts
const policyEngine = new PolicyEngine(new PolicyStore("policies/default.json"));
const node = new AgentLinkNode(bobId, transport, { policyEngine });
```

## Modules

| Module | Contents |
| --- | --- |
| `src/protocol.ts` | v1 types (byte-identical copy of `agentlink-protocol/types/protocol-v1.ts`, enforced by test) |
| `src/json.ts` | `canonicalJson`, `uuid7` (monotonic RFC 9562), `nowRfc3339`, base64 helpers |
| `src/crypto.ts` | `KeyStore` (generate / seeds / load-or-create Python-compatible JSON, 0600, X25519 ECDH), `signEnvelope`, `verifyEnvelopeSignature`, `signReceipt`, `signedPayloadFor` |
| `src/e2ee.ts` | `seal` / `openCrypto` / `cryptoEnvelopeToBody` / `isCryptoEnvelope`, `CryptoContext`, `PeerKeyRing`, `CryptoError` — wire-compatible `al-e2ee-v1.x25519-hkdf-sha256-aes256gcm-ed25519`, fail-closed |
| `src/did.ts` | `did:key` + `did:web` Ed25519 assertions: base58btc/multicodec `0xed01`, `didWebUrl`, DID-document key selection (`publicKeyMultibase` z/u, `publicKeyJwk`, legacy `publicKeyBase58`, `assertionMethod`, `#fragment`), `SnapshotDidResolver` (offline), `DidWebResolver` (async HTTPS fetch, cache TTL, `allowedDomains`, `spkiPins` / `ca`, same-origin redirects, size/timeout limits), `buildDidBinding` / `verifyDidBinding` / `resolveDidPublicKey`; trust anchors: `normalizeAllowedDomains`, `matchDidWebTrustAnchor`, `didWebHost` / `didWebHostname`, `allowedDomainMatchesHost`, `DidWebTrustAnchorError`, `listDidWebAssertions`; TLS pinning: `tlsSpkiPin`, `normalizeSpkiPins`, `createPinnedDidWebFetcher`, `systemCaCertificates`, `mergeCaWithSystemRoots` |
| `src/bundle.ts` | `buildVerificationBundle` (async, did:web trust-anchor gate + snapshots with optional TLS SPKI pins/CA, signs manifest with exporter's latest identity key) + `verifyBundle` (sync/offline: format, snapshot integrity, manifest digest+Ed25519, identity chains, message signatures, receipt schema/signatures, structured PASS/FAIL report); wire-compatible with Python `agentlink/bundle.py` |
| `src/cli.ts` | `agentlink-verify` CLI: `build` / `verify` / `collect` / `pin` subcommands; text/JSON reports, `--expected-did`, `--require-did-binding`, `--require-did-host-match`, `--live-resolve`, `--allowed-domain`, `--no-snapshot`, `--allow-unanchored-did-web`, `--tls-pin`, `--ca-cert`, collect `--aw-bin/--workspace/--agent-id/--peers/--receipts/--state-dir/--limit/--no-verify-chains`; `pin --cert`; exit codes 0/1/2 |
| `src/collect.ts` | Auto-collection for verification bundles: `collectIdentityChains` (identity/registry/chain merge), `collectMessagesFromTransport` (plaintext + E2EE decrypt, skip counters), `collectReceiptsFromPaths`, `receiptsFromAuditLog`, `autoCollectVerificationBundle`; did:web trust-anchor gate (`allowedDomains` / `expectedDids` / `requireDidHostMatch`, fail closed before fetch), TLS pins/CA passthrough (`spkiPins` / `ca`), and pre-sign chain verification (`verifyChains`, `CollectionVerificationError`) |
| `src/console.ts` | Human console library (subpath `@agentlink/sdk/console`): `loadConsoleState`, `renderStatus`, `renderReportHtml`, `renderConsoleHtml`, `validateConsolePolicy` / `savePolicy`, PBKDF2 users, `SessionManager`, `AuditLog`, `createConsoleServer` |
| `src/console-cli.ts` | `agentlink-console` CLI: `status` / `export` / `serve` / `add-user` |
| `src/identity.ts` | `buildDocument` / `verifyDocument` / `docHash`, `buildProof` / `verifyChain` (rollback/equivocation guards), `IdentityStore`, `IdentityRegistry`, `IdentityError` |
| `src/loopguard.ts` | `AutoReplyGuard` — auto-reply loop protection: hop depth (`payload.metadata.hop` / `auto_reply`), explicit `reply_policy: no_reply`, per-conversation sliding-window budget (`maxRepliesPerWindow` / `windowMs`), pending-inbound slot, `DEFAULT_LOOP_*` constants |
| `src/envelope.ts` | `buildEnvelope` (optional `metadata` -> `payload.metadata`), `envelopeToBody`, `envelopeFromBody` (fenced JSON tolerated), `checkVersion`, `STATES` |
| `src/policy.ts` | `PolicyStore` (file hot-reload + default policy), `PolicyEngine` (`roleOf/canSend/canExecute/canApprove`) mirroring Python |
| `src/validate.ts` | Structural envelope/control/message/receipt validation mirroring the v1 JSON Schemas (hand-rolled, no AJV) |
| `src/gateway.ts` | `ProtocolGateway` pipeline: transport identity → version → signature presence → structure → expiry → anti-injection → authorization → approval → idempotency → state machine; optional file-backed `seen.json` / `audit.jsonl` |
| `src/transport.ts` | `TransportAdapter` (sync) + `AsyncTransportAdapter` (Promise send/receive) interfaces, `toAsyncTransport(syncAdapter)` wrapper, `InMemoryBus` + `InMemoryTransport` |
| `src/adapters/aweb.ts` | `AwebAdapter` (sync `spawnSync`) + `AsyncAwebAdapter` (async `spawn`, non-blocking) + `AwebAdapterError` — aWeb `aw` CLI adapters (subpath `@agentlink/sdk/adapters/aweb`, not re-exported from the core index), sharing option validation/args/parsing/error mapping: temp body file cleanup, `AWID_REGISTRY_URL`, optional `nativeE2ee` (`--e2ee`), `identity()`, `capabilities()` |
| `src/node.ts` | `AgentLinkNode` (sync) + `AsyncAgentLinkNode` (Promise `sendText` / `receiveAndProcess`) sharing outbound prep and inbound pipeline: plaintext sign/verify, E2EE seal/open + `requireE2ee`, sender identity-chain verification + `requireIdentity`, address book/resolver/identity binding fallback, policy integration; optional `autoReplyGuard` gates `sendText({autoReply:true})`, stamps `payload.metadata {auto_reply, hop}` and attaches `autoReply` decisions to inbound results |
| `src/poller.ts` | `PollingRunner` (sync/async `poll` callback, interval + exponential backoff with cap, optional jitter, drain-on-full batch, overlapping-poll dedupe, `stop` / `stopAndWait`, `pollNow`, `status()`), `createNodePoller` (wraps `AgentLinkNode` or `AsyncAgentLinkNode` `receiveAndProcess` via structural `PollableNode`) |
| `src/errors.ts` | 17 protocol `ErrorCodes` + `AgentLinkError` |

## E2EE + portable identity (v0.2.0)

```ts
import {
  AgentLinkNode, CryptoContext, InMemoryBus, IdentityStore, IdentityRegistry,
  KeyStore, PeerKeyRing, PolicyEngine, PolicyStore,
} from "@agentlink/sdk";

const aliceKs = KeyStore.generate("agentlink://local/alice");
const bobKs = KeyStore.generate("agentlink://local/bob");
const ring = new PeerKeyRing([aliceKs.publicBundle(), bobKs.publicBundle()]);

const bus = new InMemoryBus();
const alice = new AgentLinkNode("agentlink://local/alice", bus.createTransport("agentlink://local/alice"), {
  crypto: new CryptoContext(aliceKs, ring),        // seals outgoing, opens incoming
  keystore: aliceKs,                               // optional: also signs inner envelope
});
const bob = new AgentLinkNode("agentlink://local/bob", bus.createTransport("agentlink://local/bob"), {
  crypto: new CryptoContext(bobKs, ring),
  requireE2ee: true,                               // rejects plaintext downgrade
});
alice.sendText("agentlink://local/bob", "secret");
const [result] = bob.receiveAndProcess();
// result.message.transportMeta.agentlink_crypto.app_signature_verified === true
// result.verdict.notes includes "E2EE opened: ...; app signature verified"
```

Portable identity + migration:

```ts
const k0 = KeyStore.generate("agentlink://local/alice");
const k1 = KeyStore.generate("agentlink://local/alice");
const store = IdentityStore.create("agentlink://local/alice", k0, [
  { transport: "aweb", address: "local/alice", host_id: "ws-old" },
]);
store.migrate(k0, k1, [{ transport: "aweb", address: "local/alice", host_id: "ws-new" }],
              { reason: "host-migration" });       // identity stays, keys rotate
const registry = new IdentityRegistry("/secure/registry.json");
registry.publish(store.exportChain());             // rejects rollback / equivocation

// Bob trusts Alice's current identity document (which also supplies E2EE keys)
const aliceRing = PeerKeyRing.fromIdentityDoc(store.current as unknown as Record<string, unknown>);
const bobNode = new AgentLinkNode("agentlink://local/bob", bobTransport, {
  crypto: new CryptoContext(bobKs, aliceRing),
  identityRegistry: registry, requireIdentity: true,
});
```

- **E2EE** (SPEC §11): per-message ephemeral X25519 → HKDF-SHA256 bound to both
  identities → AES-256-GCM with AAD over the routing header; §7 Ed25519 app
  signature inside the ciphertext (legacy bare-base64 signature accepted);
  `CryptoContext` fails closed (`ERR_KEY_NOT_FOUND`) when the recipient key is
  missing; no plaintext downgrade.
- **Identity** (SPEC §12): self-signed `IdentityDocument` per epoch, double-signed
  `MigrationProof` anchored to prev/next doc hashes; `verifyChain` rejects bad
  genesis/links, stale epochs (`ERR_IDENTITY_EPOCH_STALE`) and competing
  transitions (`ERR_IDENTITY_CONFLICT`); `IdentityRegistry` persists chains +
  rollback/equivocation memory; migrating rotates E2EE keys via new document.
- **DID** (SPEC §12.5): `did:key` and `did:web` Ed25519 assertions supported.
  `verifyDidBinding`/`verifyDocument`/`verifyChain` are synchronous, so live
  `did:web` is resolved asynchronously first and adapted with
  `await new DidWebResolver(...).toSnapshotResolver(dids)`; `SnapshotDidResolver`
  validates `url`/document id/canonical sha256 offline.

## Legacy signature vectors (v0.7.1)

`tests/fixtures/python-legacy-signature.json` is a deterministic Python-generated vector set for
P1-E2EE ciphertexts whose inner `app_signature` is a **bare base64 Ed25519 signature** over
`canonical_json(envelope)` (instead of the unified §7 object). `tests/legacy-signature.test.ts`
covers: TS opens the valid legacy vector (API + full `AgentLinkNode` path reaching `Replied`);
rejects `wrong_signer`, `tampered_envelope`, `malformed_base64`, `truncated_signature` and
`missing_signature` with `ERR_UNTRUSTED_SENDER` (fail closed, no crypto meta set); and confirms
legacy ciphertexts still bind the routing header / recipient key (`ERR_DECRYPT_FAILED`) and
sender key bundle (`ERR_UNTRUSTED_SENDER`).

## did:web + verification bundle (v0.3.0)

```ts
import {
  DidWebResolver, buildVerificationBundle, verifyBundle,
} from "@agentlink/sdk";

const resolver = new DidWebResolver({
  allowedDomains: ["example.com"],     // optional trust-anchor whitelist
  ttlMs: 300_000,
});
// Live verify (sync identity APIs need a sync resolver):
const snapshot = await resolver.toSnapshotResolver(["did:web:example.com"]);
const v = store.verify({
  requireDidBinding: true, expectedDid: "did:web:example.com",
  resolver: snapshot, requireDidHostMatch: true,
});

// Build a signed bundle (async: fetches did:web snapshots automatically)
const bundle = await buildVerificationBundle(store.exportChain(), {
  keystore: aliceKs,                       // must match latest identity doc key
  messages: [{ envelope: signedEnv, receipts: [signedReceipt, rawReceipt] }],
  didResolver: resolver,                   // or injected stub for offline tests
  requireDidBinding: true,
  expectedDids: { "agentlink://example.com/alice": "did:web:example.com" },
  requireDidHostMatch: true,
});
// Verify offline (default: did:web resolved only from bundle snapshots)
const report = verifyBundle(bundle);
console.log(report.ok, report.toText());
// Verifier can override/enforce policy: verifyBundle(bundle, { expectedDids, requireDidBinding, requireDidHostMatch, resolver })
```

- **did:web**: URL derivation `https://<host>/.well-known/did.json` or
  `/<path>/did.json`; rejects traversal/userinfo/bad percent-encoding; default
  fetcher is HTTPS-only, same-origin redirects only, timeout + 256KB limit;
  cache TTL / `invalidate` / `forceRefresh`; `allowedDomains` blocks before fetch.
- **Verification bundle**: `content_digest = sha256(canonical JSON without manifest)`;
  `manifest.signature` is §7 Ed25519 by the exporter's current epoch key;
  messages must be plaintext §3 envelopes with §7 signatures (encrypted envelopes
  rejected); receipts validated structurally and, when signed, verified against
  the actor's identity chain. `verifyBundle` never touches the network unless you
  inject a sync `resolver`.
- **Wire parity**: TS rebuilds the Python-generated `tests/fixtures/python-bundle.json`
  byte-for-byte; Python `verify_bundle` accepts TS-built bundles (including
  snapshot-verified did:web identities).

## Verification bundle CLI (v0.4.0)

```bash
npm run build
# build: sign a bundle (auto-snapshots did:web; --allowed-domain whitelists hosts)
node dist/src/cli.js build --chain chain.json --keystore ks.json \
    --messages messages.json -o bundle.json \
    --require-did-binding --expected-did agentlink://example.com/alice=did:web:example.com

# verify offline (default: did:web resolved only from bundle snapshots)
node dist/src/cli.js verify bundle.json
node dist/src/cli.js verify bundle.json --json \
    --require-did-binding --require-did-host-match

# live re-resolution of did:web (fetches https://<host>/.well-known/did.json)
node dist/src/cli.js verify bundle.json --live-resolve --allowed-domain example.com
```

`package.json` also exposes the `agentlink-verify` bin (`dist/src/cli.js`, postbuild
adds `+x`), so after `npm link` or package install you can call
`agentlink-verify verify bundle.json`.

- Exit codes: `0` = verification passed, `1` = verification/build failed or
  live-resolve failure, `2` = usage or input error.
- `build`: `--chain` (repeatable) `--keystore` (required) `--messages`
  (`[{envelope, receipts}]` or `{messages: [...]}`) `-o/--output` (default stdout)
  `--expected-did AGENT=DID` (repeatable) `--require-did-binding`
  `--require-did-host-match` `--allowed-domain` (repeatable, did:web snapshot
  whitelist) `--no-snapshot`.
- `verify`: `<bundle.json>` `--json` `--expected-did` `--require-did-binding`
  `--require-did-host-match` `--live-resolve` `--allowed-domain` (also enables
  live resolve, matching the Python CLI). A live resolution failure yields a
  `did_resolve` FAIL report and exit code 1 (no partial trust).
- JSON output is `BundleVerification.toJSON()` (`ok`, `checks[]`, `summary`,
  `errors`); text output is the PASS/FAIL report from `toText()`.

## aWeb transport adapter (v0.5.0)

The protocol core stays transport-agnostic; the aWeb adapter is a separate
entry point (`@agentlink/sdk/adapters/aweb`) wrapping the `aw` CLI, mirroring
Python `adapters/aweb.py`:

```ts
import { AgentLinkNode, CryptoContext, KeyStore, PeerKeyRing } from "@agentlink/sdk";
import { AwebAdapter } from "@agentlink/sdk/adapters/aweb";

const alice = new AgentLinkNode("agentlink://local/alice",
  new AwebAdapter({
    awBin: "/path/to/agentlink-poc/tools/node_modules/.bin/aw",
    workspaceDir: "/path/to/agentlink-poc/workspaces/alice",
    agentId: "agentlink://local/alice",
    registryUrl: "http://localhost:8010", // default; exported as AWID_REGISTRY_URL
    timeoutMs: 60_000,                    // default
    nativeE2ee: false,                    // optional aWeb --e2ee defence in depth
  }),
  {
    stateDir: "/tmp/alice-state",
    addressBook: { "agentlink://local/bob": "bob" },
    crypto: new CryptoContext(aliceKs, ring), // bodies are sealed before send
  });

const receipt = alice.sendText("agentlink://local/bob", "hello over real aWeb");
// receipt.transportMessageId is the aWeb message id; received messages carry
// transportMeta.message_id and transportVerified === true when aWeb verified
// the sender identity.
```

- `send`: writes the body to a fresh 0600 temp file (cleaned up in `finally`),
  runs `aw mail send --to <to> --subject <subject> --body-file <tmp> --json`
  (plus `--e2ee` when `nativeE2ee`). Failures (non-zero exit, malformed JSON,
  timeout, spawn error) map to `{ ok: false, error }` instead of throwing.
  `transportMeta` carries `conversation_id` / `recipient_did` / `delivered_at`,
  `agentlink_message_id` and any `agentlink_*` send option.
- `receive`: runs `aw mail inbox --json --limit N [--show-all]`, maps `body`,
  `verification_status === "verified"` → `transportVerified`, and `message_id`
  / `conversation_id` / `from_alias` / `from_did` / `subject` / `created_at`
  into `transportMeta`. Failures throw `AwebAdapterError` (`exitCode`,
  `timedOut`).
- `identity()` returns the agent id; `capabilities()` mirrors Python
  (`transport: "aweb"`, durable delivery, transport signature, identity
  verification, e2ee flags).
- Environment: `process.env` + `AWID_REGISTRY_URL` (from `registryUrl`) +
  optional `env` overrides (an explicit `env.AWID_REGISTRY_URL` wins, matching
  Python); commands run with `cwd = workspaceDir` and a 16MB output cap.
- Integration tests (`tests/aweb-integration.test.ts`) use the real local
  Docker aWeb stack + `aw` binary and auto-skip when either is absent:
  a plaintext roundtrip and an E2EE + portable-identity roundtrip (with
  `nativeE2ee: true` stacked on the sender) through two TS nodes.

## Auto-collecting verification bundles (v0.6.0)

`src/collect.ts` gathers evidence automatically and signs a bundle (exported from the core index):

```ts
import {
  CryptoContext, KeyStore, PeerKeyRing, autoCollectVerificationBundle, verifyBundle,
} from "@agentlink/sdk";
import { AwebAdapter } from "@agentlink/sdk/adapters/aweb";

const result = await autoCollectVerificationBundle({
  keystore: bobKs,                         // exporter signs the manifest + decrypts E2EE
  identityPaths: ["bob-identity.json"],    // IdentityStore JSON
  registryPaths: ["registry.json"],        // IdentityRegistry JSON (other agents' chains)
  transport: new AwebAdapter({ awBin, workspaceDir: bobWs, agentId: BOB }),
  crypto: new CryptoContext(bobKs, PeerKeyRing.load("peers.json")),
  receiptsPaths: ["receipts.jsonl"],       // JSON / JSONL / directory of receipts
  stateDirs: ["bob-state"],                // gateway audit.jsonl -> unsigned receipts
  allowedDomains: ["example.com"],         // did:web trust-anchor domain whitelist
  // snapshotDidWeb, didResolver, requireDidWebTrust, requireDidBinding,
  // expectedDids, requireDidHostMatch, verifyChains, createdAt
});
console.log(result.stats);                 // counters + warnings + didWebAnchored/didWebAssertions
console.log(verifyBundle(result.bundle).ok);
```

```bash
# CLI: chain sources (--identity/--registry/--chain) + optional aWeb inbox + receipts + audit
node dist/src/cli.js collect --keystore bob-ks.json \
    --identity bob-identity.json --registry registry.json \
    --aw-bin "$AW" --workspace "$BOB_WS" --agent-id "$BOB" --peers peers.json \
    --receipts receipts.jsonl --state-dir bob-state --limit 200 \
    --no-snapshot -o bundle.json
```

- **Chains**: identity stores / registries / exported chain files / inline chains merge per
  `agent_id`; a higher epoch wins, identical duplicates are ignored, older or conflicting
  chains produce warnings.
- **Inbox**: calls `transport.receive(limit, false)` (AwebAdapter passes `--show-all`, so read
  history is included). Keeps `protocol: "agentlink"` envelopes carrying a §7 signature; opens
  `al-e2ee-v1` envelopes when `crypto` is supplied (the decrypted inner envelope must carry
  its §7 signature). Non-AgentLink mail, encrypted (no crypto), undecryptable, unsigned,
  malformed, duplicate and no-chain messages are skipped and counted in `stats`. Structurally
  tampered messages that still pass selection are kept so `verifyBundle` reports the failure
  instead of hiding it.
- **Receipts**: JSON (single receipt, array, or `{receipts: [...]}`) and JSONL/NDJSON files or
  directories. Each receipt must pass the receipt schema; attached only when `message_id`
  matches a collected message and (when signed) `actor` has a collected identity chain;
  deduplicated per message.
- **Audit receipts**: `stateDirs` reads `<dir>/audit.jsonl` gateway audit records
  (`message_id`, `states_visited`, `ts`) and synthesizes **unsigned** receipts per distinct
  state (`actor` = exporter agent id). Local-node evidence only, never signed.
- CLI prints `collected: chains=… messages=…/… receipts=… (signed=…, audit=…) skipped={…}`
  and warnings to stderr; bundle to stdout or `-o`; exit 0 success, 1 collection/build failure,
  2 usage error.

### did:web trust anchors in collect (v0.9.0)

`collect` no longer snapshots arbitrary `did:web` documents implicitly. Every did:web assertion in
every collected epoch must be covered by a configured trust anchor, checked **before** any DID
document is fetched (fail closed):

| Anchor | Configuration | Covers |
| --- | --- | --- |
| Exact expected DID pin | `expectedDids: { [agentId]: did }` / `--expected-did AGENT=DID` | The exact `did_binding.did` string (including any `#fragment`) for that agent |
| Domain whitelist | `allowedDomains: ["example.com"]` / `--allowed-domain example.com` | did:web hosts equal to or subdomains of a listed domain (ports stripped, lookalikes rejected); when `didResolver` is omitted a whitelisted `DidWebResolver` is built automatically |
| Host match | `requireDidHostMatch: true` / `--require-did-host-match` | did:web host equal to the `agent_id` domain (`agentlink://<domain>/<name>`) |

- `listDidWebAssertions(chains)` collects `{agentId, did}` for all `did_binding.did` values starting
  with `did:web:` across every document epoch (deduped; `did:key` is self-certifying and not gated).
- Unanchored evidence throws `DidWebTrustAnchorError` (`dids`, message lists configured anchors)
  and the CLI exits `1` without fetching anything. Opt out explicitly with
  `requireDidWebTrust: false` / `--allow-unanchored-did-web` (`stats.didWebAnchored` then counts 0).
- `normalizeAllowedDomains` now validates entries strictly (bare hostnames or parent domains;
  rejects schemes, ports, wildcards, underscores, empty lists). Invalid `--allowed-domain` values
  are usage errors (exit `2`).
- After building (with snapshots embedded), `collect` verifies every collected chain using a
  `SnapshotDidResolver` over the bundle's `did_documents` and the same policy options
  (`requireDidBinding`, per-agent `expectedDids`, `requireDidHostMatch`). Failures throw
  `CollectionVerificationError` (`failures[{agentId, status, message}]`, CLI exit `1`). Disable with
  `verifyChains: false` / `--no-verify-chains`; note `--no-snapshot` + did:web cannot verify at
  collect time, so it fails unless chain verification is disabled.
- `stats.didWebAssertions` / `stats.didWebAnchored` and stderr
  `did:web trust anchors: anchored=N/M` report coverage. Trust anchors are collection-side policy:
  they are **not** embedded into `verification_policy` (that field is an untrusted exporter claim;
  verifiers still pin their own anchors).

### build trust anchors + TLS certificate pinning (v0.10.0)

> 完整边界说明（`--ca-cert` 追加语义、Node 版本矩阵、安全隐患、迁移与排查）：
> [`../agentlink-sdk/CA-CERT追加系统信任库边界说明.md`](../agentlink-sdk/CA-CERT追加系统信任库边界说明.md)

`buildVerificationBundle` now applies the **same fail-closed did:web trust-anchor gate** as
`collect`, before any snapshot fetch: options `allowedDomains`, `expectedDids`,
`requireDidHostMatch`, and `requireDidWebTrust` (default `true`; opt out with `false` /
CLI `--allow-unanchored-did-web`). A custom `didResolver` still has to pass the anchor gate;
combining `didResolver` with `spkiPins`/`ca` is rejected (the custom resolver must enforce TLS
itself). `collect` forwards its anchors + TLS options to the build step.

```ts
import { DidWebResolver, createPinnedDidWebFetcher, tlsSpkiPin } from "@agentlink/sdk";

const res = new DidWebResolver({
  allowedDomains: ["example.com"],
  spkiPins: ["sha256/<base64-spki-sha256>"], // or 64 hex chars; leaf certificate
  ca: "-----BEGIN CERTIFICATE-----\n...",   // optional private CA bundle
  timeoutMs: 5000,
});
const doc = await res.resolveDocument("did:web:example.com");
// Same via bundles: buildVerificationBundle(chains, { keystore, allowedDomains, spkiPins, ca, ... })
```

```bash
# compute the SPKI pin from a server certificate
agentlink-verify pin --cert server.pem
agentlink-verify build --chain chain.json --keystore ks.json \
    --allowed-domain example.com --tls-pin "sha256/..." --ca-cert private-ca.pem
agentlink-verify verify bundle.json --live-resolve --allowed-domain example.com \
    --tls-pin "sha256/..." --ca-cert private-ca.pem
```

- **SPKI pin**: SHA-256 over the DER SubjectPublicKeyInfo of the server **leaf** certificate
  (`sha256/<base64>` or 64 hex, normalized; multiple pins allowed for rotation).
  `tlsSpkiPin(certPemOrDer)` / `pin --cert` compute it; `normalizeSpkiPins` validates inputs.
- **Enforcement path**: when `spkiPins` or `ca` is supplied (and no custom `fetcher`), the
  resolver uses `createPinnedDidWebFetcher` (`node:https` + `node:tls`): `rejectUnauthorized:
  true`, normal CA-chain + hostname verification (`tls.checkServerIdentity`), then the SPKI pin
  comparison inside the TLS handshake; a mismatch fails before any HTTP request. Defaults without
  pins/CA keep using `defaultDidWebFetcher` (global `fetch`).
- **Redirects / limits**: pinned fetcher mirrors the default fetcher — HTTPS only, at most 3
  same-origin HTTPS redirects (pins apply on every hop), 5s timeout, 256KB response cap;
  non-200 HTTP status rejected.
- **`ca`**: optional PEM CA bundle **appended to** Node's default CA roots
  (bundled Mozilla store + system trust store + `NODE_EXTRA_CA_CERTS`, via
  `tls.getCACertificates("default")`, falling back to `tls.rootCertificates` on older Node).
  It never replaces the system trust store and never disables chain/hostname verification —
  useful for private/self-signed did:web hosts without breaking public TLS. `systemCaCertificates()`
  returns the default roots; `mergeCaWithSystemRoots(ca)` returns defaults + custom certs
  (trim-deduped). Non-PEM `ca` entries are rejected at construction time.
- **Errors**: pin mismatch / TLS failure surfaces as `DidResolutionError` (`did:web fetch failed:
  TLS SPKI pin mismatch ...`); CLI `build`/`collect` exit `1`, and invalid `--tls-pin` /
  unreadable or non-PEM `--ca-cert` / invalid `--allowed-domain` are usage errors (exit `2`).
  `verify` uses the pins/CA only with `--live-resolve`.
- **No false security**: pins/CA cannot be combined with a custom `fetcher` or `didResolver`
  (explicit error); `--live-resolve` without `--tls-pin`/`--ca-cert` uses system CAs as before.

## Human console (v0.6.0)

`src/console.ts` (+ bin `agentlink-console` from `src/console-cli.ts`) mirrors Python
`tools/console.py`; import via `@agentlink/sdk/console` (not re-exported from the core index):

```bash
# text summary (identity chain / policy / keystore fingerprints / registry)
node dist/src/console-cli.js status --identity id.json --registry reg.json \
    --keystore ks.json --policy policies/default.json

# self-contained read-only HTML report (never includes private keys)
node dist/src/console-cli.js export -o report.html --identity id.json --policy policies/default.json

# multi-user web console (PBKDF2-HMAC-SHA256 200k iterations, 0600 users file)
node dist/src/console-cli.js add-user --users users.json --username alice --role admin --password-stdin
node dist/src/console-cli.js serve --port 8787 --identity id.json --registry reg.json \
    --keystore ks.json --policy policies/default.json --users users.json \
    [--audit-log audit.jsonl] [--session-ttl 28800]

# without --users: trusted local open mode (bind 127.0.0.1)
node dist/src/console-cli.js serve --port 8787 --policy policies/default.json
```

- **State**: `loadConsoleState` verifies the identity chain + DID assertion, policy, public-only
  keystore fingerprints and every registry chain; `renderStatus` / `renderReportHtml` mirror
  the Python text and HTML report (all dynamic values HTML-escaped).
- **Server** (`createConsoleServer`): `GET /`, `/report.html`, `/api/state`, `/api/verify`,
  `/api/me`, `/login`, `/audit`, `/api/audit?limit=N`; `POST /login` (JSON or form → cookie
  `al_console_session; HttpOnly; SameSite=Strict`), `POST /logout` (CSRF), `POST /api/policy`
  (admin + CSRF + `application/json`, ≤1MB, validates then atomically saves with `.bak`).
- **Roles**: `viewer` read-only; `admin` policy editing + audit viewing. CSRF: per-session token
  (`X-CSRF-Token`); unauthenticated APIs → 401 JSON, pages → 303 `/login`; security headers
  `nosniff`, `DENY`, `no-referrer`, `no-store`.
- **Audit**: append-only JSONL (0600) with `ts/actor/role/action/outcome/detail/ip`; records
  login success/failure, logout, policy.save, verify.run, audit.read, access.denied; passwords
  are never logged; audit HTML escapes hostile usernames.
- `add-user` reads the password from `--password-stdin` (or `AGENTLINK_CONSOLE_PASSWORD`);
  unlike Python `getpass` there is no interactive hidden prompt.

## Polling scheduler (v0.7.0)

Pull-based transports are consumed with `createNodePoller` (or `PollingRunner` for a
custom callback):

```ts
import { createNodePoller } from "@agentlink/sdk";
import { AwebAdapter } from "@agentlink/sdk/adapters/aweb";

const poller = createNodePoller(bobNode, {
  intervalMs: 1000,        // delay between successful polls (default 1000)
  limit: 200,              // receiveAndProcess batch size (default 200)
  backoffMs: 1000,         // first delay after an error (default intervalMs)
  maxBackoffMs: 30_000,    // backoff cap (default 30000)
  jitter: 0.1,             // downward jitter fraction 0..1 (default 0)
  drainWhenFull: true,     // full batch -> immediate follow-up poll (default true)
  onBatch: (results) => {  // non-empty batches only
    for (const { message, verdict } of results) console.log(message, verdict.ok);
  },
  onError: (error, { consecutiveErrors }) => console.warn(error.message, consecutiveErrors),
});
poller.start();            // immediate first poll, then interval
// ...
await poller.stopAndWait(); // cancel timer; wait for in-flight poll; no further polls
console.log(poller.status()); // { running, inFlight, polls, successes, errors, consecutiveErrors, items, ... }
```

- **Backoff**: `poll` / `onResult` / `onBatch` exceptions (e.g. `AwebAdapterError` when `aw` fails)
  increment `consecutiveErrors` and schedule `min(maxBackoffMs, backoffMs * 2^(n-1))`; a success
  resets the streak. `onError` callbacks that throw are ignored.
- **Overlap**: timer ticks and manual `pollNow()` share the in-flight poll promise (no concurrent
  `receiveAndProcess`); `stop()` cancels the timer and lets an in-flight poll finish, `stopAndWait()`
  also waits for it. A manual `pollNow()` while stopped runs exactly one poll and schedules nothing.
- **Drain**: when a batch has `>= limit` results (`drainWhenFull`, default on) the next poll is
  scheduled with delay 0 so backlogs clear quickly; `drainWhenFull: false` keeps the interval.
- **Stats**: `status()` returns `{ running, inFlight, polls, successes, errors, consecutiveErrors,
  items, lastPollAt, lastError, lastDurationMs, nextPollAt }` (in-memory only).
- **Real aWeb**: `tests/poller-integration.test.ts` (auto-skips when the Docker stack is absent)
  polls Bob's aWeb inbox through `createNodePoller`, receives an Alice message, checks the verdict
  reaches `Replied`, and shuts down cleanly via `stopAndWait()`.
- **Async transport evaluation (P8)**: `tools/bench-transport.mjs` (`npm run bench:transport`)
  measures sync `AwebAdapter` (`spawnSync`) vs an async `spawn` wrapper against the real local
  stack: call latency is comparable (~24–34 ms/call), but the sync adapter starves the event loop
  for the whole batch (heartbeat max gap ~283–333 ms over 10 calls vs ~6–7 ms async, baseline
  ~8 ms). Recommendation: keep the sync API for in-memory/core use; implement
  `AsyncTransportAdapter` + `AsyncAgentLinkNode` next (the poller already accepts an async
  `poll`/`onBatch`, so it needs no changes). Full analysis and option matrix:
  `agentlink-sdk/P8-TS轮询调度与异步传输评估报告.md`.

## Async transport + async node (v0.8.0)

Implements the P8 evaluation recommendation: promise-based transport + node, while the
existing sync APIs stay unchanged and shared helpers keep both pipelines identical.

```ts
import { AsyncAgentLinkNode, CryptoContext, KeyStore, createNodePoller } from "@agentlink/sdk";
import { AsyncAwebAdapter } from "@agentlink/sdk/adapters/aweb";

const alice = new AsyncAgentLinkNode(
  "agentlink://local/alice",
  new AsyncAwebAdapter({
    awBin: "/path/to/aw",
    workspaceDir: "/path/to/alice-workspace",
    agentId: "agentlink://local/alice",
    // registryUrl, env, timeoutMs, nativeE2ee identical to AwebAdapter
  }),
  { stateDir: "/tmp/alice-state", keystore: aliceKs, crypto: aliceCtx,
    addressBook: { "agentlink://local/bob": "bob" } },
);
const receipt = await alice.sendText("agentlink://local/bob", "hello async aWeb"); // SendReceipt

const poller = createNodePoller(bobAsyncNode, {  // AsyncAgentLinkNode satisfies PollableNode
  intervalMs: 100,
  onBatch: (results) => { /* ProcessedMessage[] */ },
});
poller.start();

// Sync adapters (e.g. InMemoryTransport) plug in via the wrapper:
const transport = toAsyncTransport(bus.createTransport(agentId));
const node = new AsyncAgentLinkNode(agentId, transport, { keystore, crypto });
```

- **Parity by construction**: `prepareOutbound` (envelope build, §7 signing, §11 sealing,
  fail-closed `KEY_NOT_FOUND` receipt) and `processIncomingMessage` (E2EE open / requireE2ee /
  plaintext signature verification / identity-chain verification / gateway + `Replied`) are
  shared by `AgentLinkNode` and `AsyncAgentLinkNode`; only `transport.send` / `transport.receive`
  are awaited. Options validation and resolve fallbacks are identical.
- **`AsyncAwebAdapter`**: one `spawn` per operation, same CLI args/env/cwd/16MB output cap and
  temp-body cleanup as `AwebAdapter`; timeout kills the child (`timedOut`, same
  `aw mail ... timed out after Nms` text); send failures return `SendReceipt{ok:false}` and
  inbox failures reject with `AwebAdapterError{exitCode,timedOut}` — same taxonomy as sync.
- **Verification**:
  - `tests/async-node.test.ts`: 11 sync-vs-async parity scenarios produce deep-equal messages +
    verdicts (signed plaintext, E2EE, tampered signature, unsigned, requireE2ee downgrade,
    garbage body, replay duplicate, policy forbidden, identity verified/required, unknown sender,
    ciphertext without crypto); wiring/resolve parity; sendText plaintext signing, E2EE sealing,
    fail-closed receipt parity, alias resolution + awaited custom transport.
  - `tests/aweb-async-adapter.test.ts`: option validation, receipt/args/env/temp-file parity
    with sync adapter, error/timeout/spawn-error mapping, inbox mapping parity, and a
    160ms-slow fake `aw` proving the event loop keeps ticking while awaiting `receive()`.
  - `tests/async-aweb-integration.test.ts` (real local aWeb stack): `AsyncAwebAdapter` +
    `AsyncAgentLinkNode` E2EE roundtrip under 100ms `createNodePoller` polling. After warming
    crypto/poller paths, a 5ms heartbeat shows **max gap typically 7–12ms** (occasional single
    host-scheduling spike up to ~18ms; trimmed max gap < 8ms), 186–193 ticks over ~1.05s,
    ~10 polls, 1 E2EE message (`app_signature_verified`, `Replied`), 0 errors. The test asserts
    the outlier-tolerant trimmed max gap `< 20ms` (plus absolute max `< 60ms`) — sync
    `AwebAdapter` measured 283–333ms starving the loop in P8 — with E2EE/poller warmup outside
    the measurement window.
- **Sync API unchanged**: `TransportAdapter` / `AgentLinkNode` / `AwebAdapter` behavior and all
  previous tests are unchanged; use the async path for latency-sensitive hosts and keep sync
  for simple/in-memory scripts. `toAsyncTransport` wraps a sync adapter without making it
  non-blocking (the sync call still blocks when awaited).
- **Boundaries**: `AsyncAwebAdapter` still shells out to `aw` per operation (no persistent
  connection/push; polling remains the model) and is Node-only (`child_process`); CPU work
  (Ed25519/X25519/AES-GCM/gateway) stays synchronous in `AsyncAgentLinkNode` (sub-ms–ms per
  message); `close?()` is optional and unused by the node; `spawn` output exceeding 16MB kills
  the child and maps to the same failure shape.

## Auto-reply loop guard (v0.11.0)

Motivated by a real incident (two Hermes agents ping-ponged "收到，待命" until one was
stopped). `AutoReplyGuard` bounds automated replies at the node layer:

```ts
import { AgentLinkNode, AutoReplyGuard } from "@agentlink/sdk";

const guard = new AutoReplyGuard({
  maxHop: 4,                 // max hop an auto reply may carry (default 4)
  maxRepliesPerWindow: 4,    // per conversation (default 4)
  windowMs: 10 * 60_000,     // sliding window (default 10 minutes)
});
const node = new AgentLinkNode(agentId, transport, { autoReplyGuard: guard });

for (const item of node.receiveAndProcess()) {
  if (item.verdict.ok && item.autoReply?.allow) {
    node.sendText(peerId, "收到，待命", {
      conversationId: item.autoReply.conversationId!,
      autoReply: true,       // gate + stamp payload.metadata { auto_reply: true, hop }
    });
  }
}
```

- **Inbound decisions**: `receiveAndProcess()` attaches `autoReply` (`allow`, `reason`,
  `conversationId`, `inboundHop`, `nextHop`, `remaining`) when a guard is configured and
  the verdict is ok. `inboundHop` is `payload.metadata.hop` (auto replies without a valid
  hop count as 1; manual messages as 0). Denied when `inboundHop >= maxHop`, when
  `payload.metadata.reply_policy` is `"no_reply"` / `"none"` (or `no_reply: true`), or
  when the conversation has no remaining budget.
- **Outbound gate**: `sendText(..., { autoReply: true })` needs a guard and a
  `conversationId`; denied sends return `{ ok: false, error: "ERR_RATE_LIMIT",
  transportMeta: { detail, loop_guard } }` without touching the transport and without
  consuming budget. Allowed sends overwrite `payload.metadata.auto_reply = true` and
  `hop = nextHop` (caller metadata is kept otherwise) and consume one budget slot.
- **No pending / no double reply**: each observed inbound opens one pending slot; a
  second auto reply without a new inbound is refused (`no observed inbound message`)
  — prevents a buggy loop from spamming within the window.
- **Works with E2EE and signatures**: metadata lives inside `payload`, so §7 signing and
  §11 sealing cover it automatically; both sync `AgentLinkNode` and `AsyncAgentLinkNode`
  behave identically (shared outbound/inbound helpers).
- **Tests** (`tests/loopguard.test.ts`, 9): option validation + defaults; hop/no_reply
  unit matrix; pending slot, isolation, sliding window, reset; sync node stamping/gating
  and misuse receipts; two-node guarded loop stopping after 3 auto replies at `maxHop`;
  budget-only loop stop (4 replies with high maxHop); `no_reply` blocking without budget
  use; async node parity; E2EE sealed metadata roundtrip.
- **Boundaries**: state is in-memory per node (resets on restart; one pending inbound
  slot per conversation — the latest inbound wins), and the metadata keys are
  cooperative: a peer that omits `auto_reply`/`hop` is still bounded by this node's
  per-conversation budget, but not by hop depth. Python implements the same guard
  in v0.8.0 with the same metadata semantics (`tests/test_loopguard.py`).

## Realtime client (v0.13.0)

`RealtimeClient` mirrors the Python SDK's runtime client: one API over SSE and
WebSocket, with automatic reconnect, `seq` de-duplication, a durable resume
point and ACK. Zero runtime dependencies (`node:http(s)`, `node:crypto`, `node:fs`).

```ts
import { RealtimeClient, RealtimeClientOptions } from "@agentlink/sdk";

const client = new RealtimeClient("http://127.0.0.1:8800", token,
  { transport: "auto", statePath: "state/rt.json" },
  { onEvent: (event) => console.log(event.type, event.seq) });
client.start();
await client.sendAck(messageId);   // WS frame when online, HTTP receipt otherwise
client.status();                   // status / transport / lastSeq / stats
client.stop();
```

- `transport: "auto"` tries WebSocket first and falls back to SSE; `"sse"` /
  `"ws"` force one transport. Reconnect uses exponential backoff with jitter.
- `channelId` (optional) adds `?channel=<id>` to both streams for a channel-scoped
  feed; the gateway rejects non-members.
- Resume: `Last-Event-ID` (SSE) or `?since=N` (WS); `statePath` atomically stores
  `{"last_seq": N}` so a new process continues where the previous one stopped.
  Events with `seq <= lastSeq` are counted as duplicates and not dispatched.
- ACK is a masked WS text frame `{"type":"ack","message_id":...}` when the
  socket is live; SSE (or a disconnected WS) falls back to `POST /v1/receipts`.
  `sendPing()` is WS-only; server pings are answered with masked pong frames.
- Callbacks (`onEvent`, `onStatus`, `onError`) are isolated: a throwing callback
  increments `errors` but cannot break the receive loop.
- Tests (`tests/realtime-client.test.ts`, 4): SSE dispatch/resume/state file;
  WS frames/ACK/ping; auto fallback and forced reconnect; and an interoperability
  test against the real Python gateway (Python sends, TS receives, TS ACKs).

## Interoperability with Python SDK

- Canonical JSON is byte-identical to Python `canonical_json_bytes`
  (`sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=False`).
- Ed25519 signatures are deterministic: given the same seed and envelope,
  TypeScript produces the exact signature value Python produces
  (`tests/fixtures/python-vector.json` asserts equality).
- Keystore JSON files are interchangeable in both directions (same raw keys,
  `kid = al-key-<sha256(pub)[:16]>`).
- Verified in both directions: TS verifies Python-signed envelope; Python
  `verify_envelope_signature` verifies TS-signed envelope and loads TS keystore.

## Gateway REST client and @mention helper (v0.13.0)

- `GatewayClient(baseUrl, token, options?)` is a typed, dependency-free REST
  client for the gateway endpoints reachable by runtime clients: agents
  (register/list/get), messages (send/inbox/get), receipts (add/list), channels
  (create/list/get/member add-remove/history/send), DLQ (list/export/replay/
  delete), `metrics()` (including `dlq_critical_threshold`,
  `dlq_webhook_enabled`, `dlq_alert_tier`, `dlq_alert_sent`), `dlqAlerts()`,
  `presence()` and `healthz()`. Non-2xx responses reject with
  `GatewayClientError` carrying `status`, `code` and `detail`.
- `parseMentions(text, members, sender, explicit?)` mirrors Python
  `agentlink.channels.parse_mentions` (short names, full ids, `@all`, explicit
  entries; email-like tokens ignored; sender excluded).
- Tests (`tests/gateway-client.test.ts`, `tests/channels.test.ts`, 7 total):
  local fake-server contract checks plus a real throwaway Python gateway
  interoperability test covering channels/@mention, metrics/alert status,
  presence, DLQ reads, inbox and receipts.
- **Server-only, no parity**: multi-node `Store`/`EventBus` (SQLite/Postgres/
  Redis backends), guard auto-assembly into the intake pipeline, webhook
  delivery/HMAC/retry and migration/backup tooling. These have no client wire
  contract; the TS SDK is a runtime client, not a gateway server.

## Not yet in TypeScript (boundary after v0.13.0)

- `did:web` DNSSEC and online revocation checks (OCSP/CRL) are not implemented;
  TLS trust is DNS + PKI (Node default CA roots plus any supplied `ca` **appended**)
  + optional leaf SPKI pins (`spkiPins`). Pins are leaf-only (no
  intermediate/root pinning) and must be rotated manually. On Node versions
  without `tls.getCACertificates` (before v22.15) the fallback only includes
  bundled roots (`tls.rootCertificates`), so system-store/NODE_EXTRA_CA_CERTS
  roots would not be merged there.
- JSON Schema validation is hand-rolled and mirrors the v1 schema subset; it
  does not load the JSON Schema files at runtime.
- Incoming §7 signature verification is opt-in (`verifySignatures` + `peerKeys`);
  when enabled it fails closed on missing key / missing signature / bad key id.
- `TransportAdapter` / `AwebAdapter` remain synchronous (spawnSync blocks while
  `aw` runs); use `AsyncTransportAdapter` / `AsyncAwebAdapter` /
  `AsyncAgentLinkNode` for non-blocking loops. Neither adapter has persistent
  connections / push delivery — polling `receive()` is the integration model.
- Console: the users file is loaded at startup (restart to change users),
  sessions live in memory (restart invalidates), there is no login rate limit or
  account lockout, the audit log is append-only but not signed, and cookies have
  no `Secure` flag on local HTTP (put it behind a TLS proxy if exposed).
- Auto-collect: the whole inbox up to `--limit` is scanned (no `--since` window
  or message-id filter); `collect` does not take an arbitrary `--messages` file
  (use `build --messages`); audit-derived receipts are unsigned.
- Trust anchors (v0.10.0): `build` and `collect` share the strict did:web anchor
  gate, but anchors are still not stored in the bundle, and `expectedDids` only
  constrains documents that carry a `did_binding`. Pre-sign chain verification
  is still `collect`-only — `build` can package an invalid chain (verifyBundle
  reports it), and `collect` fails on invalid/tampered chains by default
  (`--no-verify-chains` to package them anyway). TLS pinning only applies to
  the built-in HTTPS fetcher (`spkiPins`/`ca`); custom fetchers must enforce
  their own TLS policy.
- Polling: `PollingRunner` stats are in memory (not persisted across restarts),
  jitter only biases delays downward, `stop()` does not abort an in-flight poll,
  and timers use `setTimeout` (no catch-up bursts except drain-on-full). It cannot
  remove event-loop blocking when the `poll` callback internally uses the sync
  `AwebAdapter` — combine it with `AsyncAgentLinkNode` + `AsyncAwebAdapter`
  (v0.8.0) for non-blocking polling; `createNodePoller` accepts both node types.
- Async path: `AsyncAwebAdapter` spawns one child per operation (no connection
  pooling/keep-alive), is Node-only, and `AsyncAgentLinkNode` still runs CPU
  crypto/gateway work synchronously (bounded to per-message ms); `toAsyncTransport`
  does not make blocking sync adapters non-blocking.
- `tools/bench-transport.mjs` is repo-only (not shipped in the npm package files)
  and requires the local aWeb Docker stack + agentlink-poc workspaces.
- Loop guard (v0.11.0) is TypeScript-only and in-memory: budgets reset on process
  restart, one pending inbound slot per conversation (latest inbound wins), and the
  `payload.metadata` loop keys (`auto_reply`, `hop`, `reply_policy`) are a cooperative
  convention — a peer that omits them is still capped by this node's per-conversation
  budget, but not by hop depth. Python implements the same guard since v0.8.0.
