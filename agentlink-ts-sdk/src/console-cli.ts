#!/usr/bin/env node
/**
 * AgentLink TypeScript human console CLI (mirrors tools/console.py):
 * status / export HTML report / local multi-user web console / add-user.
 * Never prints or exports private key material.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve as resolvePath } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import {
  CONSOLE_ROLES, addUser, createConsoleServer, loadConsoleState,
  renderReportHtml, renderStatus,
} from "./console.js";
import type { ConsoleRole } from "./console.js";

const USAGE = `Usage:
  agentlink-console status  [--policy P] [--identity I] [--registry R] [--keystore K]
  agentlink-console export  -o report.html [same options]
  agentlink-console serve   [--host 127.0.0.1] [--port 8787] [same options]
                            [--users users.json] [--audit-log audit.jsonl]
                            [--session-ttl 28800]
  agentlink-console add-user --users users.json --username NAME \\
                            --role admin|viewer --password-stdin

serve without --users runs in trusted local open mode (bind 127.0.0.1);
with --users every route requires a login session (viewer = read-only,
admin = policy editing + audit viewing), POSTs require the session CSRF token,
and security-relevant actions are appended to the audit JSONL log.
`;

export interface ConsoleCliStreams {
  out: (text: string) => void;
  err: (text: string) => void;
}

const DEFAULT_STREAMS: ConsoleCliStreams = {
  out: (text) => process.stdout.write(text),
  err: (text) => process.stderr.write(text),
};

class UsageError extends Error {}

function commonOptions() {
  return {
    policy: { type: "string" },
    identity: { type: "string" },
    registry: { type: "string" },
    keystore: { type: "string" },
    help: { type: "boolean", short: "h" },
  } as const;
}

function statePaths(values: Record<string, unknown>) {
  return {
    policyPath: values.policy as string | undefined,
    identityPath: values.identity as string | undefined,
    registryPath: values.registry as string | undefined,
    keystorePath: values.keystore as string | undefined,
  };
}

function parseOrThrow(args: string[], options: Record<string, any>,
                      allowPositionals = false) {
  try {
    return parseArgs({ args, options, allowPositionals });
  } catch (ex) {
    throw new UsageError((ex as Error).message);
  }
}

export async function runConsoleCli(
  argv: string[],
  streams: ConsoleCliStreams = DEFAULT_STREAMS,
): Promise<number> {
  const [command, ...rest] = argv;
  if (command === "--help" || command === "-h" || command === "help") {
    streams.out(USAGE);
    return 0;
  }
  if (!command) {
    streams.err(USAGE);
    return 2;
  }
  try {
    if (command === "status") {
      const parsed = parseOrThrow(rest, commonOptions());
      if (parsed.values.help) {
        streams.out(USAGE);
        return 0;
      }
      if (parsed.positionals.length > 0) {
        throw new UsageError("status takes no positional arguments");
      }
      const state = loadConsoleState(statePaths(parsed.values));
      streams.out(renderStatus(state) + "\n");
      return 0;
    }
    if (command === "export") {
      const parsed = parseOrThrow(rest, {
        ...commonOptions(),
        output: { type: "string", short: "o" },
      });
      if (parsed.values.help) {
        streams.out(USAGE);
        return 0;
      }
      if (parsed.positionals.length > 0) {
        throw new UsageError("export takes no positional arguments");
      }
      const output = parsed.values.output as string | undefined;
      if (!output) {
        throw new UsageError("export requires -o/--output <report.html>");
      }
      const state = loadConsoleState(statePaths(parsed.values));
      const target = resolvePath(output);
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, renderReportHtml(state), "utf8");
      streams.out(`report written: ${output}\n`);
      return 0;
    }
    if (command === "serve") {
      const parsed = parseOrThrow(rest, {
        ...commonOptions(),
        host: { type: "string" },
        port: { type: "string" },
        users: { type: "string" },
        "audit-log": { type: "string" },
        "session-ttl": { type: "string" },
      });
      if (parsed.values.help) {
        streams.out(USAGE);
        return 0;
      }
      if (parsed.positionals.length > 0) {
        throw new UsageError("serve takes no positional arguments");
      }
      const host = (parsed.values.host as string | undefined) ?? "127.0.0.1";
      const portRaw = parsed.values.port as string | undefined;
      let port = 8787;
      if (portRaw !== undefined) {
        port = Number(portRaw);
        if (!Number.isInteger(port) || port < 0 || port > 65535) {
          throw new UsageError("--port must be an integer between 0 and 65535");
        }
      }
      let sessionTtl = 28_800;
      if (parsed.values["session-ttl"] !== undefined) {
        sessionTtl = Number(parsed.values["session-ttl"]);
        if (!Number.isFinite(sessionTtl) || sessionTtl <= 0) {
          throw new UsageError("--session-ttl must be a positive number");
        }
      }
      const usersPath = parsed.values.users as string | undefined;
      let auditLog = parsed.values["audit-log"] as string | undefined;
      if (!auditLog && usersPath) {
        auditLog = resolvePath(dirname(resolvePath(usersPath)), "console-audit.jsonl");
      }
      let server;
      try {
        server = createConsoleServer({
          ...statePaths(parsed.values),
          usersPath,
          auditLog: auditLog ?? null,
          sessionTtl,
        });
      } catch (ex) {
        streams.err(`console serve failed: ${(ex as Error).message}\n`);
        return 2;
      }
      const listening = await new Promise<boolean>((resolve) => {
        server.once("error", (ex: Error) => {
          streams.err(`console serve failed: ${ex.message}\n`);
          resolve(false);
        });
        server.listen(port, host, () => {
          const address = server.address();
          const actualPort = address && typeof address === "object" ? address.port : port;
          streams.out(`AgentLink console: http://${host}:${actualPort}/`
            + (usersPath ? " (login required)" : "") + "\n");
          resolve(true);
        });
      });
      if (!listening) {
        return 2;
      }
      await new Promise<void>((resolve) => {
        const shutdown = (): void => {
          server.closeAllConnections();
          server.close(() => resolve());
        };
        process.once("SIGINT", shutdown);
        process.once("SIGTERM", shutdown);
      });
      return 0;
    }
    if (command === "add-user") {
      const parsed = parseOrThrow(rest, {
        users: { type: "string" },
        username: { type: "string" },
        role: { type: "string" },
        "password-stdin": { type: "boolean" },
        help: { type: "boolean", short: "h" },
      });
      if (parsed.values.help) {
        streams.out(USAGE);
        return 0;
      }
      if (parsed.positionals.length > 0) {
        throw new UsageError("add-user takes no positional arguments");
      }
      const usersPath = parsed.values.users as string | undefined;
      const username = parsed.values.username as string | undefined;
      if (!usersPath || !username) {
        throw new UsageError("add-user requires --users and --username");
      }
      const role = ((parsed.values.role as string | undefined) ?? "viewer") as ConsoleRole;
      if (!CONSOLE_ROLES.includes(role)) {
        throw new UsageError(`--role must be one of ${CONSOLE_ROLES.join(",")}`);
      }
      let password = process.env.AGENTLINK_CONSOLE_PASSWORD ?? "";
      if (parsed.values["password-stdin"]) {
        try {
          const raw = readFileSync(0, "utf8");
          password = raw.split(/\r?\n/)[0] ?? "";
        } catch (ex) {
          throw new Error(`cannot read password from stdin: ${(ex as Error).message}`);
        }
      } else if (!password) {
        throw new UsageError("provide --password-stdin (or set AGENTLINK_CONSOLE_PASSWORD)");
      }
      addUser(usersPath, username, password, role);
      streams.out(`user added: ${username} (${role}) -> ${usersPath}\n`);
      return 0;
    }
    streams.err(`error: unknown command ${JSON.stringify(command)}\n\n${USAGE}`);
    return 2;
  } catch (ex) {
    if (ex instanceof UsageError) {
      streams.err(`error: ${ex.message}\n\n${USAGE}`);
      return 2;
    }
    if (command === "add-user") {
      streams.err(`add-user failed: ${(ex as Error).message}\n`);
      return 2;
    }
    streams.err(`console ${command} failed: ${(ex as Error).message}\n`);
    return 2;
  }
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
  runConsoleCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  }).catch((ex) => {
    process.stderr.write(`fatal: ${(ex as Error)?.stack ?? String(ex)}\n`);
    process.exitCode = 1;
  });
}
