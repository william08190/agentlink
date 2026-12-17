#!/usr/bin/env node
/**
 * Empirical benchmark for the P8 async-transport evaluation.
 *
 * Compares the current synchronous AwebAdapter (spawnSync via `aw`) against an
 * async spawn wrapper around the same `aw` commands, while a 5ms heartbeat
 * interval measures event-loop blocking (max gap between ticks).
 *
 * Usage:
 *   node tools/bench-transport.mjs [--iterations 5] [--json]
 *
 * Requires the local aWeb Docker stack and agentlink-poc workspaces. Sends a
 * few harmless human mails ("P8 bench ... — ignore") to Bob's workspace.
 */
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { AwebAdapter } from "../dist/src/adapters/aweb.js";

const POC = fileURLToPath(new URL("../../agentlink-poc/", import.meta.url));
const AW_BIN = process.env.AGENTLINK_AW_BIN || join(POC, "tools", "node_modules", ".bin", "aw");
const ALICE_WS = process.env.AGENTLINK_ALICE_WS || join(POC, "workspaces", "alice");
const BOB_WS = process.env.AGENTLINK_BOB_WS || join(POC, "workspaces", "bob");
const REGISTRY_URL = process.env.AWID_REGISTRY_URL || "http://localhost:8010";
const HEALTH_URL = "http://localhost:8000/health";
const HEARTBEAT_MS = 5;
const INBOX_LIMIT = 50;

function parseArgs(argv) {
  const opts = { iterations: 5, json: false, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--iterations") {
      opts.iterations = Number(argv[i + 1]);
      i += 1;
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  if (!Number.isInteger(opts.iterations) || opts.iterations < 1) {
    throw new Error("--iterations must be a positive integer");
  }
  return opts;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const round1 = (value) => Math.round(value * 10) / 10;

function startHeartbeat(intervalMs = HEARTBEAT_MS) {
  const started = performance.now();
  let lastTick = started;
  let maxGap = 0;
  let ticks = 0;
  const timer = setInterval(() => {
    const now = performance.now();
    const gap = now - lastTick;
    if (gap > maxGap) {
      maxGap = gap;
    }
    lastTick = now;
    ticks += 1;
  }, intervalMs);
  return {
    stop() {
      clearInterval(timer);
      const end = performance.now();
      // count the trailing gap too: with a fully blocked loop the interval
      // callback may never fire during the whole phase (ticks === 0)
      const trailing = end - lastTick;
      if (trailing > maxGap) {
        maxGap = trailing;
      }
      return {
        maxGapMs: round1(maxGap),
        ticks,
        elapsedMs: round1(end - started),
      };
    },
  };
}

async function measurePhase(label, fn, iterations, { warmup = true } = {}) {
  if (warmup) {
    await fn(-1, true);
  }
  await sleep(30); // let pending timers settle
  const heartbeat = startHeartbeat();
  const durations = [];
  for (let i = 0; i < iterations; i += 1) {
    const t0 = performance.now();
    await fn(i, false);
    durations.push(performance.now() - t0);
  }
  const beat = heartbeat.stop();
  const sorted = [...durations].sort((a, b) => a - b);
  const avg = durations.reduce((sum, value) => sum + value, 0) / durations.length;
  return {
    label,
    iterations,
    avgMs: round1(avg),
    medianMs: round1(sorted[Math.floor(sorted.length / 2)] ?? 0),
    minMs: round1(sorted[0] ?? 0),
    maxMs: round1(sorted[sorted.length - 1] ?? 0),
    eventLoopMaxGapMs: beat.maxGapMs,
    heartbeatTicks: beat.ticks,
    heartbeatElapsedMs: beat.elapsedMs,
  };
}

function asyncAw(args, cwd, { timeoutMs = 60_000, maxBytes = 16 * 1024 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(AW_BIN, args, {
      cwd,
      env: { ...process.env, AWID_REGISTRY_URL: REGISTRY_URL },
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    const out = [];
    const err = [];
    let total = 0;
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill("SIGKILL");
        reject(new Error(`aw ${args.slice(0, 2).join(" ")} timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);
    child.stdout.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        child.kill("SIGKILL");
        return;
      }
      out.push(chunk);
    });
    child.stderr.on("data", (chunk) => err.push(chunk));
    child.on("error", (ex) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(ex);
      }
    });
    child.on("close", (code) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      resolve({
        status: code,
        stdout: Buffer.concat(out).toString("utf8"),
        stderr: Buffer.concat(err).toString("utf8"),
      });
    });
  });
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    process.stdout.write("Usage: node tools/bench-transport.mjs [--iterations N] [--json]\n");
    return;
  }
  try {
    const health = await fetch(HEALTH_URL, { signal: AbortSignal.timeout(2500) });
    if (!health.ok) {
      throw new Error(`aWeb health returned HTTP ${health.status}`);
    }
  } catch (ex) {
    throw new Error(`local aWeb stack not reachable at ${HEALTH_URL}: ${ex.message}`);
  }

  const tag = randomBytes(3).toString("hex");
  const adapter = new AwebAdapter({
    awBin: AW_BIN,
    workspaceDir: ALICE_WS,
    agentId: "agentlink://local/alice",
    registryUrl: REGISTRY_URL,
  });
  const inboxArgs = ["mail", "inbox", "--json", "--limit", String(INBOX_LIMIT), "--show-all"];
  const env = { ...process.env, AWID_REGISTRY_URL: REGISTRY_URL };
  const body = `P8 benchmark ${tag} — ignore`;

  // baseline heartbeat with no work
  await sleep(30);
  const baselineBeat = startHeartbeat();
  await sleep(1200);
  const baseline = baselineBeat.stop();

  const receiveSync = await measurePhase("receive (sync spawnSync)", () => {
    const messages = adapter.receive(INBOX_LIMIT, false);
    if (!Array.isArray(messages)) {
      throw new Error("unexpected receive result");
    }
  }, opts.iterations);

  const receiveAsync = await measurePhase("receive (async spawn)", async () => {
    const result = await asyncAw(inboxArgs, ALICE_WS);
    if (result.status !== 0) {
      throw new Error(`aw mail inbox failed: ${result.stderr.slice(0, 200)}`);
    }
    const parsed = JSON.parse(result.stdout);
    if (!Array.isArray(parsed.messages)) {
      throw new Error("unexpected inbox json");
    }
  }, opts.iterations);

  const sendSync = await measurePhase("send (sync spawnSync)", (index, warmup) => {
    const receipt = adapter.send("bob", body, {
      subject: `P8 bench ${tag} ${warmup ? "warmup" : index}`,
    });
    if (!receipt.ok) {
      throw new Error(`sync send failed: ${receipt.error}`);
    }
  }, opts.iterations, { warmup: false });

  const sendAsync = await measurePhase("send (async spawn)", async (index) => {
    const dir = mkdtempSync(join(tmpdir(), "agentlink-bench-"));
    const bodyPath = join(dir, "body.txt");
    try {
      writeFileSync(bodyPath, body, { encoding: "utf8", mode: 0o600 });
      const result = await asyncAw([
        "mail", "send", "--to", "bob", "--subject", `P8 bench ${tag} async-${index}`,
        "--body-file", bodyPath, "--json",
      ], ALICE_WS);
      if (result.status !== 0) {
        throw new Error(`async send failed: ${result.stderr.slice(0, 200)}`);
      }
      const parsed = JSON.parse(result.stdout);
      if (!parsed.message_id) {
        throw new Error("unexpected send json");
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, opts.iterations, { warmup: false });

  const report = {
    node: process.version,
    platform: `${process.platform} ${process.arch}`,
    awBin: AW_BIN,
    workspace: ALICE_WS,
    registryUrl: REGISTRY_URL,
    iterations: opts.iterations,
    heartbeatIntervalMs: HEARTBEAT_MS,
    baseline: {
      eventLoopMaxGapMs: baseline.maxGapMs,
      heartbeatTicks: baseline.ticks,
      elapsedMs: baseline.elapsedMs,
    },
    phases: { receiveSync, receiveAsync, sendSync, sendAsync },
    notes: [
      "eventLoopMaxGapMs is the largest gap between 5ms heartbeat ticks during the phase",
      "sync phases run in the main thread (AwebAdapter -> spawnSync); async phases await child_process.spawn",
      "send benchmarks deliver harmless plain-text mails to the local Bob workspace",
    ],
  };

  if (opts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    return;
  }
  const lines = [
    `Node ${report.node} · ${report.platform} · heartbeat=${HEARTBEAT_MS}ms · iterations=${opts.iterations}`,
    `baseline heartbeat max gap: ${baseline.maxGapMs}ms (${baseline.ticks} ticks over ${baseline.elapsedMs}ms)`,
    "",
    "phase                        avg ms   median   min     max     event-loop max gap ms",
    ...Object.values(report.phases).map((p) => (
      `${p.label.padEnd(28)} ${String(p.avgMs).padStart(6)}   `
      + `${String(p.medianMs).padStart(6)}   ${String(p.minMs).padStart(6)}   `
      + `${String(p.maxMs).padStart(6)}   ${String(p.eventLoopMaxGapMs).padStart(6)}`
    )),
    "",
    "JSON summary:",
    JSON.stringify(report, null, 2),
  ];
  process.stdout.write(lines.join("\n") + "\n");
}

main().catch((ex) => {
  process.stderr.write(`bench failed: ${ex.message}\n`);
  process.exitCode = 1;
});
