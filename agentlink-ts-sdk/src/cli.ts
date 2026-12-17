#!/usr/bin/env node
/**
 * AgentLink TypeScript verification bundle CLI (SPEC §12.6).
 *
 * Usage:
 *   agentlink-verify build --chain chain.json [--chain ...] --keystore ks.json \
 *       [-o bundle.json] [--messages messages.json] [--expected-did AGENT=DID]... \
 *       [--require-did-binding] [--require-did-host-match] \
 *       [--allowed-domain DOMAIN]... [--no-snapshot] [--allow-unanchored-did-web] \
 *       [--tls-pin PIN]... [--ca-cert PEM]...
 *   agentlink-verify verify bundle.json [--json] [--expected-did AGENT=DID]... \
 *       [--require-did-binding] [--require-did-host-match] \
 *       [--live-resolve] [--allowed-domain DOMAIN]... [--tls-pin PIN]... [--ca-cert PEM]...
 *   agentlink-verify collect --keystore ks.json [--identity file]... \
 *       [--registry file]... [--chain file]... [--aw-bin path --workspace dir --agent-id id] \
 *       [--registry-url url] [--peers peers.json] [--receipts path]... \
 *       [--state-dir dir]... [--limit N] [-o bundle.json] [build options]
 *   agentlink-verify pin --cert cert.pem
 *
 * Exit codes: 0 = passed, 1 = verification/build/collect failed, 2 = usage/input error.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve as resolvePath } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import {
  BundleVerification, CryptoContext, DidWebResolver, KeyStore, PeerKeyRing,
  SnapshotDidResolver, autoCollectVerificationBundle, buildVerificationBundle,
  normalizeAllowedDomains, normalizeSpkiPins, tlsSpkiPin, verifyBundle,
} from "./index.js";
import type { BundleSummary } from "./bundle.js";
import { AwebAdapter } from "./adapters/aweb.js";

const USAGE = `Usage:
  agentlink-verify build --chain <file> [--chain <file>] --keystore <file>
                         [-o <bundle.json>] [--messages <file>]
                         [--expected-did <AGENT_ID=DID>]...
                         [--require-did-binding] [--require-did-host-match]
                         [--allowed-domain <domain>]... [--no-snapshot]
                         [--allow-unanchored-did-web]
                         [--tls-pin <pin>]... [--ca-cert <pem-file>]...
  agentlink-verify verify <bundle.json> [--json]
                         [--expected-did <AGENT_ID=DID>]...
                         [--require-did-binding] [--require-did-host-match]
                         [--live-resolve] [--allowed-domain <domain>]...
                         [--tls-pin <pin>]... [--ca-cert <pem-file>]...
  agentlink-verify collect --keystore <file>
                         [--identity <file>]... [--registry <file>]... [--chain <file>]...
                         [--aw-bin <path> --workspace <dir> --agent-id <id>
                          [--registry-url <url>]]
                         [--peers <peers.json>] [--receipts <path>]...
                         [--state-dir <dir>]... [--limit <n>]
                         [-o <bundle.json>]
                         [--expected-did <AGENT_ID=DID>]...
                         [--require-did-binding] [--require-did-host-match]
                         [--allowed-domain <domain>]... [--no-snapshot]
                         [--allow-unanchored-did-web] [--no-verify-chains]
                         [--tls-pin <pin>]... [--ca-cert <pem-file>]...
  agentlink-verify pin --cert <pem-file>

"collect" auto-gathers evidence — identity chains (--identity/--registry/--chain),
messages from a transport inbox (--aw-bin/--workspace/--agent-id, optionally
decrypting E2EE with --peers), receipts (--receipts files/dirs) and unsigned
receipts synthesized from gateway audit logs (--state-dir) — then signs a
verification bundle.

did:web trust anchors: every did:web assertion in build/collect chains must be
covered by an exact --expected-did pin, a host under --allowed-domain, or the
agent_id domain with --require-did-host-match (fail closed before fetching DID
documents; override with --allow-unanchored-did-web). Collected identity chains
are verified against the collected DID snapshots before signing (disable with
--no-verify-chains).

TLS pinning: --tls-pin accepts an SPKI SHA-256 pin ("sha256/<base64>" or 64 hex
chars) and --ca-cert appends PEM CA certificates to Node's default CA roots
(system/bundled/NODE_EXTRA_CA_CERTS; it does not replace them). Both use the
built-in HTTPS fetcher
(chain + hostname verification stay enabled; pins apply to every connection).
Use "pin --cert cert.pem" to compute the pin of a server certificate.

Exit codes: 0 = passed, 1 = verification/build/collect failed,
2 = usage or input error.
`;

export interface CliStreams {
  out: (text: string) => void;
  err: (text: string) => void;
}

const DEFAULT_STREAMS: CliStreams = {
  out: (text) => process.stdout.write(text),
  err: (text) => process.stderr.write(text),
};

class UsageError extends Error {}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseExpectedDids(items: string[] | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const raw of items ?? []) {
    const idx = raw.indexOf("=");
    if (idx < 0) {
      throw new UsageError(`invalid --expected-did ${JSON.stringify(raw)}; expected AGENT_ID=DID`);
    }
    const agent = raw.slice(0, idx).trim();
    const did = raw.slice(idx + 1).trim();
    if (!agent || !did) {
      throw new UsageError(`invalid --expected-did ${JSON.stringify(raw)}; expected AGENT_ID=DID`);
    }
    out[agent] = did;
  }
  return out;
}

function parseTlsOptions(values: Record<string, unknown>): {
  spkiPins?: string[];
  ca?: string;
} {
  let spkiPins: string[] | undefined;
  if (values["tls-pin"] !== undefined) {
    spkiPins = normalizeSpkiPins(values["tls-pin"] as string[]);
  }
  let ca: string | undefined;
  const caPaths = (values["ca-cert"] as string[] | undefined) ?? [];
  if (caPaths.length > 0) {
    const parts: string[] = [];
    for (const path of caPaths) {
      let text: string;
      try {
        text = readFileSync(path, "utf8");
      } catch (ex) {
        throw new Error(`cannot read --ca-cert ${path}: ${(ex as Error).message}`);
      }
      if (!text.includes("-----BEGIN CERTIFICATE-----")) {
        throw new Error(`--ca-cert ${path} does not contain a PEM certificate`);
      }
      parts.push(text);
    }
    ca = parts.join("\n");
  }
  return { spkiPins, ca };
}

function collectDidWebTargets(input: unknown, expectedDids: Record<string, string>): string[] {
  const found = new Set<string>();
  if (isObject(input)) {
    const docs = input.did_documents;
    if (Array.isArray(docs)) {
      for (const entry of docs) {
        if (isObject(entry) && typeof entry.did === "string" && entry.did.startsWith("did:web:")) {
          found.add(entry.did.split("#")[0]);
        }
      }
    }
    const identities = input.identities;
    if (Array.isArray(identities)) {
      for (const chain of identities) {
        if (!isObject(chain) || !Array.isArray(chain.docs)) {
          continue;
        }
        for (const doc of chain.docs) {
          if (!isObject(doc)) {
            continue;
          }
          const db = doc.did_binding;
          if (isObject(db) && typeof db.did === "string" && db.did.startsWith("did:web:")) {
            found.add(db.did.split("#")[0]);
          }
        }
      }
    }
  }
  for (const did of Object.values(expectedDids)) {
    if (typeof did === "string" && did.startsWith("did:web:")) {
      found.add(did.split("#")[0]);
    }
  }
  return [...found].sort();
}

function failureResult(name: string, detail: string): BundleVerification {
  const summary: BundleSummary = {
    exporter: undefined, exporter_epoch: undefined, exporter_key_id: undefined,
    agents: {}, did_documents: 0, messages: 0, receipts: 0, signed_receipts: 0,
  };
  return new BundleVerification(false, [{ name, ok: false, detail }], summary,
    [`${name}: ${detail}`]);
}

async function runBuild(args: string[], streams: CliStreams): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: false,
      options: {
        chain: { type: "string", multiple: true },
        keystore: { type: "string" },
        messages: { type: "string" },
        output: { type: "string", short: "o" },
        "expected-did": { type: "string", multiple: true },
        "require-did-binding": { type: "boolean" },
        "require-did-host-match": { type: "boolean" },
        "allowed-domain": { type: "string", multiple: true },
        "no-snapshot": { type: "boolean" },
        "allow-unanchored-did-web": { type: "boolean" },
        "tls-pin": { type: "string", multiple: true },
        "ca-cert": { type: "string", multiple: true },
        help: { type: "boolean", short: "h" },
      },
    });
  } catch (ex) {
    streams.err(`error: ${(ex as Error).message}\n\n${USAGE}`);
    return 2;
  }
  if (parsed.values.help) {
    streams.out(USAGE);
    return 0;
  }
  if (parsed.positionals.length > 0) {
    streams.err(`error: unexpected positional argument(s): ${parsed.positionals.join(" ")}\n\n${USAGE}`);
    return 2;
  }
  const chainPaths = (parsed.values.chain as string[] | undefined) ?? [];
  const keystorePath = parsed.values.keystore as string | undefined;
  if (chainPaths.length === 0) {
    streams.err(`error: --chain is required\n\n${USAGE}`);
    return 2;
  }
  if (!keystorePath) {
    streams.err(`error: --keystore is required\n\n${USAGE}`);
    return 2;
  }
  let expectedDids: Record<string, string>;
  try {
    expectedDids = parseExpectedDids(parsed.values["expected-did"] as string[] | undefined);
  } catch (ex) {
    streams.err(`error: ${(ex as Error).message}\n`);
    return 2;
  }
  let allowedDomains: string[] = [];
  let tlsOptions: { spkiPins?: string[]; ca?: string };
  try {
    if (parsed.values["allowed-domain"] !== undefined) {
      allowedDomains = normalizeAllowedDomains(parsed.values["allowed-domain"] as string[]);
    }
    tlsOptions = parseTlsOptions(parsed.values as Record<string, unknown>);
  } catch (ex) {
    streams.err(`error: ${(ex as Error).message}\n`);
    return 2;
  }
  const output = (parsed.values.output as string | undefined) ?? "-";
  try {
    const chainData = chainPaths.map((path) =>
      JSON.parse(readFileSync(path, "utf8")) as unknown);
    const chainInput = chainData.length === 1 ? chainData[0] : chainData;
    const keystore = KeyStore.fromFile(keystorePath);
    let messages: unknown;
    const messagesPath = parsed.values.messages as string | undefined;
    if (messagesPath) {
      const data = JSON.parse(readFileSync(messagesPath, "utf8")) as unknown;
      messages = isObject(data) ? (data.messages ?? []) : data;
    }
    const bundle = await buildVerificationBundle(chainInput as never, {
      keystore,
      messages: messages as never,
      snapshotDidWeb: !parsed.values["no-snapshot"],
      allowedDomains: allowedDomains.length > 0 ? allowedDomains : undefined,
      spkiPins: tlsOptions.spkiPins,
      ca: tlsOptions.ca,
      requireDidWebTrust: !parsed.values["allow-unanchored-did-web"],
      requireDidBinding: Boolean(parsed.values["require-did-binding"]),
      expectedDids,
      requireDidHostMatch: Boolean(parsed.values["require-did-host-match"]),
    });
    const text = JSON.stringify(bundle, null, 2) + "\n";
    if (output === "-") {
      streams.out(text);
    } else {
      const target = resolvePath(output);
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, text, "utf8");
      streams.err(`bundle written: ${output} (size=${Buffer.byteLength(text)} bytes)\n`);
    }
    return 0;
  } catch (ex) {
    streams.err(`build failed: ${(ex as Error).message}\n`);
    return 1;
  }
}

async function runVerify(args: string[], streams: CliStreams): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: {
        json: { type: "boolean" },
        "expected-did": { type: "string", multiple: true },
        "require-did-binding": { type: "boolean" },
        "require-did-host-match": { type: "boolean" },
        "live-resolve": { type: "boolean" },
        "allowed-domain": { type: "string", multiple: true },
        "tls-pin": { type: "string", multiple: true },
        "ca-cert": { type: "string", multiple: true },
        help: { type: "boolean", short: "h" },
      },
    });
  } catch (ex) {
    streams.err(`error: ${(ex as Error).message}\n\n${USAGE}`);
    return 2;
  }
  if (parsed.values.help) {
    streams.out(USAGE);
    return 0;
  }
  if (parsed.positionals.length !== 1) {
    streams.err(`error: verify requires exactly one bundle path\n\n${USAGE}`);
    return 2;
  }
  let expectedDids: Record<string, string>;
  try {
    expectedDids = parseExpectedDids(parsed.values["expected-did"] as string[] | undefined);
  } catch (ex) {
    streams.err(`error: ${(ex as Error).message}\n`);
    return 2;
  }
  const bundlePath = parsed.positionals[0];
  let bundle: unknown;
  try {
    bundle = JSON.parse(readFileSync(bundlePath, "utf8")) as unknown;
  } catch (ex) {
    streams.err(`cannot read bundle: ${(ex as Error).message}\n`);
    return 2;
  }
  let allowedDomains: string[] = [];
  let tlsOptions: { spkiPins?: string[]; ca?: string };
  try {
    if (parsed.values["allowed-domain"] !== undefined) {
      allowedDomains = normalizeAllowedDomains(parsed.values["allowed-domain"] as string[]);
    }
    tlsOptions = parseTlsOptions(parsed.values as Record<string, unknown>);
  } catch (ex) {
    streams.err(`error: ${(ex as Error).message}\n`);
    return 2;
  }
  const liveMode = Boolean(parsed.values["live-resolve"]) || allowedDomains.length > 0;
  let result: BundleVerification;
  let resolver: SnapshotDidResolver | undefined;
  if (liveMode) {
    const targets = collectDidWebTargets(bundle, expectedDids);
    if (targets.length > 0) {
      try {
        const live = new DidWebResolver({
          allowedDomains: allowedDomains.length > 0 ? allowedDomains : undefined,
          spkiPins: tlsOptions.spkiPins,
          ca: tlsOptions.ca,
        });
        resolver = await live.toSnapshotResolver(targets);
      } catch (ex) {
        result = failureResult("did_resolve", (ex as Error).message);
        if (parsed.values.json) {
          streams.out(JSON.stringify(result.toJSON(), null, 2) + "\n");
        } else {
          streams.out(result.toText() + "\n");
        }
        return 1;
      }
    }
  }
  result = verifyBundle(bundle, {
    resolver,
    expectedDids,
    requireDidBinding: parsed.values["require-did-binding"] ? true : undefined,
    requireDidHostMatch: parsed.values["require-did-host-match"] ? true : undefined,
  });
  if (parsed.values.json) {
    streams.out(JSON.stringify(result.toJSON(), null, 2) + "\n");
  } else {
    streams.out(result.toText() + "\n");
  }
  return result.ok ? 0 : 1;
}

async function runCollect(args: string[], streams: CliStreams): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: false,
      options: {
        keystore: { type: "string" },
        identity: { type: "string", multiple: true },
        registry: { type: "string", multiple: true },
        chain: { type: "string", multiple: true },
        "aw-bin": { type: "string" },
        workspace: { type: "string" },
        "agent-id": { type: "string" },
        "registry-url": { type: "string" },
        peers: { type: "string" },
        receipts: { type: "string", multiple: true },
        "state-dir": { type: "string", multiple: true },
        limit: { type: "string" },
        "expected-did": { type: "string", multiple: true },
        "require-did-binding": { type: "boolean" },
        "require-did-host-match": { type: "boolean" },
        "allowed-domain": { type: "string", multiple: true },
        "no-snapshot": { type: "boolean" },
        "allow-unanchored-did-web": { type: "boolean" },
        "no-verify-chains": { type: "boolean" },
        "tls-pin": { type: "string", multiple: true },
        "ca-cert": { type: "string", multiple: true },
        output: { type: "string", short: "o" },
        help: { type: "boolean", short: "h" },
      },
    });
  } catch (ex) {
    streams.err(`error: ${(ex as Error).message}\n\n${USAGE}`);
    return 2;
  }
  if (parsed.values.help) {
    streams.out(USAGE);
    return 0;
  }
  if (parsed.positionals.length > 0) {
    streams.err(`error: unexpected positional argument(s): ${parsed.positionals.join(" ")}\n\n${USAGE}`);
    return 2;
  }
  const keystorePath = parsed.values.keystore as string | undefined;
  if (!keystorePath) {
    streams.err(`error: --keystore is required\n\n${USAGE}`);
    return 2;
  }
  const identityPaths = (parsed.values.identity as string[] | undefined) ?? [];
  const registryPaths = (parsed.values.registry as string[] | undefined) ?? [];
  const chainPaths = (parsed.values.chain as string[] | undefined) ?? [];
  if (identityPaths.length === 0 && registryPaths.length === 0 && chainPaths.length === 0) {
    streams.err(`error: at least one of --identity, --registry or --chain is required\n\n${USAGE}`);
    return 2;
  }
  const awBin = parsed.values["aw-bin"] as string | undefined;
  const workspace = parsed.values.workspace as string | undefined;
  const agentId = parsed.values["agent-id"] as string | undefined;
  const awebGiven = [awBin, workspace, agentId].filter((v) => v !== undefined).length;
  if (awebGiven !== 0 && awebGiven !== 3) {
    streams.err("error: aWeb collection requires --aw-bin, --workspace and --agent-id together\n");
    return 2;
  }
  let limit = 200;
  if (parsed.values.limit !== undefined) {
    const parsedLimit = Number(parsed.values.limit);
    if (!Number.isInteger(parsedLimit) || parsedLimit <= 0) {
      streams.err("error: --limit must be a positive integer\n");
      return 2;
    }
    limit = parsedLimit;
  }
  let expectedDids: Record<string, string>;
  try {
    expectedDids = parseExpectedDids(parsed.values["expected-did"] as string[] | undefined);
  } catch (ex) {
    streams.err(`error: ${(ex as Error).message}\n`);
    return 2;
  }
  const receiptsPaths = (parsed.values.receipts as string[] | undefined) ?? [];
  const stateDirs = (parsed.values["state-dir"] as string[] | undefined) ?? [];
  let allowedDomains: string[] = [];
  let tlsOptions: { spkiPins?: string[]; ca?: string };
  try {
    if (parsed.values["allowed-domain"] !== undefined) {
      allowedDomains = normalizeAllowedDomains(
        parsed.values["allowed-domain"] as string[]);
    }
    tlsOptions = parseTlsOptions(parsed.values as Record<string, unknown>);
  } catch (ex) {
    streams.err(`error: ${(ex as Error).message}\n`);
    return 2;
  }
  const output = (parsed.values.output as string | undefined) ?? "-";
  try {
    const keystore = KeyStore.fromFile(keystorePath);
    const peersPath = parsed.values.peers as string | undefined;
    let crypto: CryptoContext | undefined;
    if (peersPath) {
      if (!existsSync(peersPath)) {
        throw new Error(`peers file not found: ${peersPath}`);
      }
      crypto = new CryptoContext(keystore, PeerKeyRing.load(peersPath));
    }
    const transport = awBin && workspace && agentId
      ? new AwebAdapter({
        awBin,
        workspaceDir: workspace,
        agentId,
        registryUrl: (parsed.values["registry-url"] as string | undefined),
      })
      : undefined;
    const { bundle, stats } = await autoCollectVerificationBundle({
      keystore,
      identityPaths,
      registryPaths,
      chainPaths,
      transport,
      transportLimit: limit,
      crypto,
      receiptsPaths,
      stateDirs,
      snapshotDidWeb: !parsed.values["no-snapshot"],
      allowedDomains: allowedDomains.length > 0 ? allowedDomains : undefined,
      spkiPins: tlsOptions.spkiPins,
      ca: tlsOptions.ca,
      requireDidWebTrust: !parsed.values["allow-unanchored-did-web"],
      requireDidBinding: Boolean(parsed.values["require-did-binding"]),
      expectedDids,
      requireDidHostMatch: Boolean(parsed.values["require-did-host-match"]),
      verifyChains: !parsed.values["no-verify-chains"],
    });
    for (const warning of stats.warnings.slice(0, 20)) {
      streams.err(`warning: ${warning}\n`);
    }
    if (stats.warnings.length > 20) {
      streams.err(`warning: ... ${stats.warnings.length - 20} more warning(s)\n`);
    }
    streams.err(
      `collected: chains=${stats.chains} `
      + `messages=${stats.messagesIncluded}/${stats.transportSeen} `
      + `receipts=${stats.receiptsAttached} (signed=${stats.signedReceipts}, `
      + `audit=${stats.auditReceipts}) skipped={non-agentlink=${stats.skippedNonAgentLink}, `
      + `encrypted=${stats.skippedEncrypted}, undecryptable=${stats.skippedUndecryptable}, `
      + `unsigned=${stats.skippedUnsigned}, malformed=${stats.skippedMalformed}, `
      + `duplicate=${stats.skippedDuplicate}, no-chain=${stats.skippedNoChain}, `
      + `receipts=${stats.receiptsSkipped}}\n`);
    if (stats.didWebAssertions > 0) {
      streams.err(`did:web trust anchors: anchored=${stats.didWebAnchored}/`
        + `${stats.didWebAssertions}\n`);
    }
    const text = JSON.stringify(bundle, null, 2) + "\n";
    if (output === "-") {
      streams.out(text);
    } else {
      const target = resolvePath(output);
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, text, "utf8");
      streams.err(`bundle written: ${output} (size=${Buffer.byteLength(text)} bytes)\n`);
    }
    return 0;
  } catch (ex) {
    streams.err(`collect failed: ${(ex as Error).message}\n`);
    return 1;
  }
}

async function runPin(args: string[], streams: CliStreams): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: false,
      options: {
        cert: { type: "string" },
        help: { type: "boolean", short: "h" },
      },
    });
  } catch (ex) {
    streams.err(`error: ${(ex as Error).message}\n\n${USAGE}`);
    return 2;
  }
  if (parsed.values.help) {
    streams.out(USAGE);
    return 0;
  }
  if (parsed.positionals.length > 0) {
    streams.err(`error: unexpected positional argument(s): ${parsed.positionals.join(" ")}\n\n${USAGE}`);
    return 2;
  }
  const certPath = parsed.values.cert as string | undefined;
  if (!certPath) {
    streams.err(`error: --cert is required\n\n${USAGE}`);
    return 2;
  }
  try {
    const cert = readFileSync(certPath);
    streams.out(tlsSpkiPin(cert) + "\n");
    return 0;
  } catch (ex) {
    streams.err(`error: ${(ex as Error).message}\n`);
    return 2;
  }
}

/** Entry point usable from tests or the executable wrapper. */
export async function runCli(argv: string[],
                             streams: CliStreams = DEFAULT_STREAMS): Promise<number> {
  const [command, ...rest] = argv;
  if (command === "--help" || command === "-h" || command === "help") {
    streams.out(USAGE);
    return 0;
  }
  if (!command) {
    streams.err(USAGE);
    return 2;
  }
  if (command === "build") {
    return runBuild(rest, streams);
  }
  if (command === "collect") {
    return runCollect(rest, streams);
  }
  if (command === "pin") {
    return runPin(rest, streams);
  }
  if (command === "verify") {
    try {
      return await runVerify(rest, streams);
    } catch (ex) {
      streams.err(`verify failed: ${(ex as Error).message}\n`);
      return 1;
    }
  }
  streams.err(`error: unknown command ${JSON.stringify(command)}\n\n${USAGE}`);
  return 2;
}

const isDirectRun = (() => {
  const entry = process.argv[1];
  if (!entry) {
    return false;
  }
  try {
    return import.meta.url === pathToFileURL(entry).href;
  } catch {
    return false;
  }
})();

if (isDirectRun) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  }).catch((ex) => {
    process.stderr.write(`fatal: ${(ex as Error)?.stack ?? String(ex)}\n`);
    process.exitCode = 1;
  });
}
