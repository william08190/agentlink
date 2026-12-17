/**
 * aWeb transport adapters backed by the `aw` CLI.
 *
 * - `AwebAdapter` implements the synchronous `TransportAdapter` (`spawnSync`).
 * - `AsyncAwebAdapter` implements `AsyncTransportAdapter` (`spawn`, non-blocking).
 *
 * Both share option validation, argument construction, output parsing and error
 * mapping, so wire behavior and failures are identical; only the subprocess
 * wait differs. The AgentLink envelope (plaintext or al-e2ee-v1 CryptoEnvelope)
 * is carried as the aWeb mail body; aWeb provides transport-level signature and
 * identity verification (surfaced as `transportVerified`).
 *
 * This is the only module in the TypeScript SDK that knows about `aw` or
 * child processes. Import it explicitly via `@agentlink/sdk/adapters/aweb` so
 * the protocol core stays transport-agnostic.
 */
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type {
  AsyncTransportAdapter, ReceivedMessage, SendOptions, SendReceipt,
  TransportAdapter,
} from "../transport.js";

export const DEFAULT_AWEB_REGISTRY_URL = "http://localhost:8010";
export const DEFAULT_AWEB_TIMEOUT_MS = 60_000;
const DEFAULT_SUBJECT = "AgentLink";
const MAX_ERROR_CHARS = 500;
const MAX_AW_OUTPUT_BYTES = 16 * 1024 * 1024;

export interface AwebAdapterOptions {
  /** Path to the `aw` executable (e.g. agentlink-poc/tools/node_modules/.bin/aw). */
  awBin: string;
  /** aWeb workspace directory (contains `.aw/`). */
  workspaceDir: string;
  /** AgentLink agent id this transport acts for. */
  agentId: string;
  /** AWID registry URL passed as AWID_REGISTRY_URL (default http://localhost:8010). */
  registryUrl?: string;
  /** Extra environment variables layered on top of process.env (override registryUrl). */
  env?: Record<string, string | undefined>;
  /** Subprocess timeout in milliseconds (default 60000). */
  timeoutMs?: number;
  /** Send with aWeb native `--e2ee` (defence in depth; fails closed). */
  nativeE2ee?: boolean;
}

export type AsyncAwebAdapterOptions = AwebAdapterOptions;

/** Raised when `aw mail inbox` fails or returns malformed output. */
export class AwebAdapterError extends Error {
  readonly exitCode: number | null;
  readonly timedOut: boolean;

  constructor(message: string,
              options: { exitCode?: number | null; timedOut?: boolean } = {}) {
    super(message);
    this.name = "AwebAdapterError";
    this.exitCode = options.exitCode ?? null;
    this.timedOut = options.timedOut ?? false;
  }
}

interface AwRun {
  status: number | null;
  stdout: string;
  stderr: string;
  error?: Error;
  timedOut: boolean;
}

interface AwebConfig {
  awBin: string;
  workspaceDir: string;
  agentId: string;
  registryUrl: string;
  timeoutMs: number;
  nativeE2ee: boolean;
  env: Record<string, string | undefined>;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

function outputDetail(stdout: string, stderr: string): string {
  return (stderr || stdout).trim().slice(0, MAX_ERROR_CHARS);
}

function resolveAwebConfig(options: AwebAdapterOptions): AwebConfig {
  const opts = options ?? ({} as Partial<AwebAdapterOptions>);
  if (typeof opts.awBin !== "string" || opts.awBin.length === 0) {
    throw new Error("awBin is required");
  }
  if (!existsSync(opts.awBin)) {
    throw new Error(`aw executable not found: ${opts.awBin}`);
  }
  if (typeof opts.workspaceDir !== "string" || opts.workspaceDir.length === 0) {
    throw new Error("workspaceDir is required");
  }
  if (!isDirectory(opts.workspaceDir)) {
    throw new Error(`workspace dir not found: ${opts.workspaceDir}`);
  }
  if (typeof opts.agentId !== "string" || opts.agentId.trim().length === 0) {
    throw new Error("agentId is required");
  }
  const timeoutMs = opts.timeoutMs ?? DEFAULT_AWEB_TIMEOUT_MS;
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error("timeoutMs must be a positive number");
  }
  const registryUrl = opts.registryUrl ?? DEFAULT_AWEB_REGISTRY_URL;
  if (typeof registryUrl !== "string" || registryUrl.length === 0) {
    throw new Error("registryUrl must be a non-empty string");
  }
  // Mirror Python: process env, then AWID_REGISTRY_URL, then explicit env overrides.
  const env: Record<string, string | undefined> = { ...process.env };
  env.AWID_REGISTRY_URL = registryUrl;
  if (opts.env) {
    Object.assign(env, opts.env);
  }
  return {
    awBin: opts.awBin,
    workspaceDir: opts.workspaceDir,
    agentId: opts.agentId,
    registryUrl,
    timeoutMs,
    nativeE2ee: opts.nativeE2ee ?? false,
    env,
  };
}

function failureMessage(run: AwRun, what: string, timeoutMs: number): string {
  if (run.timedOut) {
    return `${what} timed out after ${timeoutMs}ms`;
  }
  if (run.error) {
    return `${what} failed: ${run.error.message}`;
  }
  const detail = outputDetail(run.stdout, run.stderr);
  return detail ? `${what}: ${detail}` : `${what} exited with status ${run.status}`;
}

function failReceipt(error: string): SendReceipt {
  return {
    ok: false,
    transportMessageId: null,
    status: null,
    error,
    transportMeta: {},
  };
}

function sendArgs(to: string, subject: string, bodyPath: string,
                 nativeE2ee: boolean): string[] {
  const args = [
    "mail", "send", "--to", to, "--subject", subject,
    "--body-file", bodyPath, "--json",
  ];
  if (nativeE2ee) {
    // aWeb fails closed when keys are missing; no plaintext fallback.
    args.push("--e2ee");
  }
  return args;
}

function inboxArgs(limit: number, onlyUnread: boolean): string[] {
  const safeLimit = Number.isFinite(limit) ? Math.max(1, Math.trunc(limit)) : 50;
  const args = ["mail", "inbox", "--json", "--limit", String(safeLimit)];
  if (!onlyUnread) {
    args.push("--show-all");
  }
  return args;
}

function receiptFromSendRun(run: AwRun, options: SendOptions,
                            timeoutMs: number): SendReceipt {
  if (run.timedOut || run.error || run.status !== 0) {
    return failReceipt(failureMessage(run, "aw mail send", timeoutMs));
  }
  let data: unknown;
  try {
    data = JSON.parse(run.stdout);
  } catch (ex) {
    return failReceipt(`bad aw json output: ${(ex as Error).message}`);
  }
  if (!isObject(data)) {
    return failReceipt("bad aw json output: expected an object");
  }
  const transportMeta: Record<string, unknown> = {
    conversation_id: data.conversation_id ?? null,
    recipient_did: data.recipient_did ?? null,
    delivered_at: data.delivered_at ?? null,
  };
  if (typeof options.agentlinkMessageId === "string") {
    transportMeta.agentlink_message_id = options.agentlinkMessageId;
  }
  for (const [key, value] of Object.entries(options)) {
    if (key.startsWith("agentlink_") && value !== undefined) {
      transportMeta[key] = value;
    }
  }
  return {
    ok: true,
    transportMessageId: typeof data.message_id === "string" ? data.message_id : null,
    status: typeof data.status === "string" ? data.status : null,
    error: null,
    transportMeta,
  };
}

function messagesFromInboxRun(run: AwRun, timeoutMs: number): ReceivedMessage[] {
  if (run.timedOut || run.error || run.status !== 0) {
    throw new AwebAdapterError(failureMessage(run, "aw mail inbox", timeoutMs), {
      exitCode: run.status,
      timedOut: run.timedOut,
    });
  }
  let data: unknown;
  try {
    data = JSON.parse(run.stdout);
  } catch (ex) {
    throw new AwebAdapterError(`bad aw inbox json output: ${(ex as Error).message}`);
  }
  if (!isObject(data)) {
    throw new AwebAdapterError("bad aw inbox json output: expected an object");
  }
  const messages = Array.isArray(data.messages) ? data.messages : [];
  const out: ReceivedMessage[] = [];
  for (const entry of messages) {
    if (!isObject(entry)) {
      continue;
    }
    out.push({
      body: typeof entry.body === "string" ? entry.body : "",
      transport: "aweb",
      transportVerified:
        String(entry.verification_status ?? "").toLowerCase() === "verified",
      transportMeta: {
        message_id: entry.message_id ?? null,
        conversation_id: entry.conversation_id ?? null,
        from_alias: entry.from_alias ?? null,
        from_did: entry.from_did ?? null,
        subject: entry.subject ?? null,
        created_at: entry.created_at ?? null,
      },
    });
  }
  return out;
}

function capabilitiesFor(nativeE2ee: boolean): Record<string, unknown> {
  return {
    transport: "aweb",
    durable_delivery: true,
    transport_signature: true,
    identity_verification: true,
    e2ee: true,
    native_e2ee_enabled: nativeE2ee,
    chat: true,
    max_body_note: "aWeb mail body carries either the plaintext AgentLink "
      + "envelope JSON or the al-e2ee-v1 CryptoEnvelope",
  };
}

/** Validate the common adapter options. */
export class AwebAdapter implements TransportAdapter {
  readonly awBin: string;
  readonly workspaceDir: string;
  readonly registryUrl: string;
  readonly timeoutMs: number;
  readonly nativeE2ee: boolean;
  private readonly agentId: string;
  private readonly config: AwebConfig;

  constructor(options: AwebAdapterOptions) {
    const config = resolveAwebConfig(options);
    this.config = config;
    this.awBin = config.awBin;
    this.workspaceDir = config.workspaceDir;
    this.agentId = config.agentId;
    this.registryUrl = config.registryUrl;
    this.timeoutMs = config.timeoutMs;
    this.nativeE2ee = config.nativeE2ee;
  }

  private run(args: string[]): AwRun {
    const result = spawnSync(this.config.awBin, args, {
      cwd: this.config.workspaceDir,
      env: this.config.env,
      encoding: "utf8",
      timeout: this.config.timeoutMs,
      maxBuffer: MAX_AW_OUTPUT_BYTES,
      windowsHide: true,
    });
    const error = result.error as NodeJS.ErrnoException | undefined;
    return {
      status: result.status,
      stdout: result.stdout ?? "",
      stderr: result.stderr ?? "",
      error: result.error,
      timedOut: error?.code === "ETIMEDOUT",
    };
  }

  send(to: string, body: string, options: SendOptions = {}): SendReceipt {
    if (typeof to !== "string" || to.length === 0) {
      return failReceipt("recipient address is required");
    }
    if (typeof body !== "string") {
      return failReceipt("message body must be a string");
    }
    const subject = typeof options.subject === "string" ? options.subject : DEFAULT_SUBJECT;
    const dir = mkdtempSync(join(tmpdir(), "agentlink-aweb-"));
    const bodyPath = join(dir, "body.json");
    let run: AwRun;
    try {
      writeFileSync(bodyPath, body, { encoding: "utf8", mode: 0o600 });
      run = this.run(sendArgs(to, subject, bodyPath, this.config.nativeE2ee));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    return receiptFromSendRun(run, options, this.config.timeoutMs);
  }

  receive(limit: number = 50, onlyUnread: boolean = true): ReceivedMessage[] {
    const run = this.run(inboxArgs(limit, onlyUnread));
    return messagesFromInboxRun(run, this.config.timeoutMs);
  }

  identity(): string {
    return this.agentId;
  }

  capabilities(): Record<string, unknown> {
    return capabilitiesFor(this.config.nativeE2ee);
  }
}

async function runAwAsync(config: AwebConfig, args: string[]): Promise<AwRun> {
  return await new Promise<AwRun>((resolve) => {
    let child;
    try {
      child = spawn(config.awBin, args, {
        cwd: config.workspaceDir,
        env: config.env,
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
      });
    } catch (ex) {
      resolve({
        status: null, stdout: "", stderr: "",
        error: ex instanceof Error ? ex : new Error(String(ex)),
        timedOut: false,
      });
      return;
    }
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;
    let timedOut = false;
    let failure: Error | undefined;
    const finish = (run: AwRun): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      resolve(run);
    };
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, config.timeoutMs);
    const collect = (chunk: Buffer): boolean => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_AW_OUTPUT_BYTES) {
        if (!failure) {
          failure = new Error(
            `aw output exceeded maxBuffer of ${MAX_AW_OUTPUT_BYTES} bytes`);
        }
        child.kill("SIGKILL");
        return false;
      }
      return true;
    };
    child.stdout.on("data", (chunk: Buffer) => {
      if (collect(chunk)) {
        stdout.push(chunk);
      }
    });
    child.stderr.on("data", (chunk: Buffer) => {
      if (collect(chunk)) {
        stderr.push(chunk);
      }
    });
    child.on("error", (ex: Error) => {
      finish({
        status: null,
        stdout: Buffer.concat(stdout).toString("utf8"),
        stderr: Buffer.concat(stderr).toString("utf8"),
        error: ex,
        timedOut: false,
      });
    });
    child.on("close", (code: number | null) => {
      finish({
        status: code,
        stdout: Buffer.concat(stdout).toString("utf8"),
        stderr: Buffer.concat(stderr).toString("utf8"),
        error: failure,
        timedOut,
      });
    });
  });
}

/**
 * Promise-based aWeb adapter (`spawn`, non-blocking event loop). Same options,
 * commands, parsing and error mapping as `AwebAdapter`.
 */
export class AsyncAwebAdapter implements AsyncTransportAdapter {
  readonly awBin: string;
  readonly workspaceDir: string;
  readonly registryUrl: string;
  readonly timeoutMs: number;
  readonly nativeE2ee: boolean;
  private readonly agentId: string;
  private readonly config: AwebConfig;

  constructor(options: AwebAdapterOptions) {
    const config = resolveAwebConfig(options);
    this.config = config;
    this.awBin = config.awBin;
    this.workspaceDir = config.workspaceDir;
    this.agentId = config.agentId;
    this.registryUrl = config.registryUrl;
    this.timeoutMs = config.timeoutMs;
    this.nativeE2ee = config.nativeE2ee;
  }

  async send(to: string, body: string,
             options: SendOptions = {}): Promise<SendReceipt> {
    if (typeof to !== "string" || to.length === 0) {
      return failReceipt("recipient address is required");
    }
    if (typeof body !== "string") {
      return failReceipt("message body must be a string");
    }
    const subject = typeof options.subject === "string" ? options.subject : DEFAULT_SUBJECT;
    const dir = mkdtempSync(join(tmpdir(), "agentlink-aweb-"));
    const bodyPath = join(dir, "body.json");
    let run: AwRun;
    try {
      writeFileSync(bodyPath, body, { encoding: "utf8", mode: 0o600 });
      run = await runAwAsync(this.config,
        sendArgs(to, subject, bodyPath, this.config.nativeE2ee));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    return receiptFromSendRun(run, options, this.config.timeoutMs);
  }

  async receive(limit: number = 50,
                onlyUnread: boolean = true): Promise<ReceivedMessage[]> {
    const run = await runAwAsync(this.config, inboxArgs(limit, onlyUnread));
    return messagesFromInboxRun(run, this.config.timeoutMs);
  }

  identity(): string {
    return this.agentId;
  }

  capabilities(): Record<string, unknown> {
    return capabilitiesFor(this.config.nativeE2ee);
  }
}
