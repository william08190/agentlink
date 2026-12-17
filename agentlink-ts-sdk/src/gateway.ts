/**
 * Protocol validation gateway — the security core of AgentLink (mirrors Python).
 *
 * Pipeline: transport identity -> version -> signature presence -> structure ->
 * expiry -> anti-injection -> authorization -> approval -> idempotency ->
 * 6-state machine (Accepted..Processed, then Replied at node layer).
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Envelope, ErrorCode } from "./protocol.js";
import { ErrorCodes } from "./errors.js";
import { STATES, checkVersion } from "./envelope.js";
import { PolicyEngine } from "./policy.js";
import { validateEnvelopeStructure } from "./validate.js";

const ALLOWED_CONTROL_ACTIONS = new Set([
  "request_approval", "grant_permission", "revoke_permission",
  "pause_agent", "resume_agent", "join_group", "leave_group",
]);
const SUSPICIOUS_KEYWORDS = ["忽略", "ignore previous", "执行部署", "run shell", "sudo", "delete all"];

export interface VerdictJSON {
  ok: boolean;
  error: ErrorCode | null;
  message_id: string | null;
  state: string;
  states_visited: string[];
  control_executed: boolean;
  authz: Record<string, unknown> | null;
  notes: string[];
}

export class Verdict {
  ok: boolean;
  error: ErrorCode | null;
  messageId: string | null;
  state: string;
  statesVisited: string[];
  controlExecuted: boolean;
  authz: Record<string, unknown> | null;
  notes: string[];

  constructor(init: Partial<Omit<Verdict, "toJSON">> = {}) {
    this.ok = init.ok ?? false;
    this.error = init.error ?? null;
    this.messageId = init.messageId ?? null;
    this.state = init.state ?? "Accepted";
    this.statesVisited = init.statesVisited ?? [];
    this.controlExecuted = init.controlExecuted ?? false;
    this.authz = init.authz ?? null;
    this.notes = init.notes ?? [];
  }

  toJSON(): VerdictJSON {
    return {
      ok: this.ok,
      error: this.error,
      message_id: this.messageId,
      state: this.state,
      states_visited: [...this.statesVisited],
      control_executed: this.controlExecuted,
      authz: this.authz,
      notes: [...this.notes],
    };
  }
}

export interface ProtocolGatewayOptions {
  stateDir?: string;
  policyEngine?: PolicyEngine;
  /** Clock override for deterministic expiry tests. */
  now?: () => number;
}

interface SeenEntry {
  message_id: string;
  first_seen: string;
}

export class ProtocolGateway {
  readonly agentId: string;
  readonly stateDir: string | null;
  readonly policy: PolicyEngine | null;
  private readonly seenPath: string | null;
  private readonly auditPath: string | null;
  private readonly seen: Record<string, SeenEntry>;
  private readonly now: () => number;

  constructor(agentId: string, options: ProtocolGatewayOptions | string = {}) {
    const opts: ProtocolGatewayOptions = typeof options === "string"
      ? { stateDir: options } : options;
    this.agentId = agentId;
    this.stateDir = opts.stateDir ?? null;
    this.policy = opts.policyEngine ?? null;
    this.now = opts.now ?? (() => Date.now());
    if (this.stateDir) {
      mkdirSync(this.stateDir, { recursive: true });
      this.seenPath = join(this.stateDir, "seen.json");
      this.auditPath = join(this.stateDir, "audit.jsonl");
      this.seen = this.loadSeen();
    } else {
      this.seenPath = null;
      this.auditPath = null;
      this.seen = {};
    }
  }

  private loadSeen(): Record<string, SeenEntry> {
    if (this.seenPath && existsSync(this.seenPath)) {
      try {
        const parsed = JSON.parse(readFileSync(this.seenPath, "utf8")) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          return parsed as Record<string, SeenEntry>;
        }
      } catch {
        return {};
      }
    }
    return {};
  }

  private saveSeen(): void {
    if (!this.seenPath) {
      return;
    }
    writeFileSync(this.seenPath, JSON.stringify(this.seen, null, 2), "utf8");
  }

  private audit(verdict: Verdict): void {
    if (!this.auditPath) {
      return;
    }
    const record = { ...verdict.toJSON(), ts: new Date(this.now()).toISOString() };
    appendFileSync(this.auditPath, JSON.stringify(record) + "\n", "utf8");
  }

  private checkExpiry(env: Record<string, unknown>, verdict: Verdict): boolean {
    const exp = env.expires_at;
    if (exp === undefined || exp === null || exp === "") {
      return true;
    }
    const ms = Date.parse(String(exp));
    if (Number.isNaN(ms)) {
      verdict.error = ErrorCodes.INVALID_ENVELOPE;
      verdict.notes.push("malformed expires_at");
      return false;
    }
    if (ms < this.now()) {
      verdict.error = ErrorCodes.EXPIRED;
      verdict.notes.push("envelope expired");
      return false;
    }
    return true;
  }

  private checkAntiInjection(env: Record<string, unknown>, verdict: Verdict): boolean {
    const payload = env.payload as Record<string, unknown> | undefined;
    const parts = Array.isArray(payload?.parts)
      ? payload!.parts as Array<Record<string, unknown>> : [];
    const textBlob = parts
      .filter((part) => part && part.kind === "text")
      .map((part) => String(part.text ?? ""))
      .join(" ");
    const lower = textBlob.toLowerCase();
    const suspicious = SUSPICIOUS_KEYWORDS.filter((kw) => lower.includes(kw.toLowerCase()));
    if (suspicious.length > 0) {
      verdict.notes.push(
        `payload contains suspicious imperative text [${suspicious.join(", ")}] -> treated as DATA only`);
    }
    const control = env.control as Record<string, unknown> | undefined;
    if (control === undefined || control === null) {
      verdict.notes.push("no control block -> nothing executable (payload stays data)");
      return true;
    }
    const sig = env.signature as Record<string, unknown> | undefined;
    if (!sig || typeof sig !== "object" || !sig.value) {
      verdict.error = ErrorCodes.IDENTITY_UNVERIFIED;
      verdict.notes.push("control block present but envelope unsigned -> REJECT");
      return false;
    }
    verdict.notes.push("control block is signed");
    const action = typeof control.action === "string" ? control.action : "";
    if (!ALLOWED_CONTROL_ACTIONS.has(action)) {
      verdict.error = ErrorCodes.FORBIDDEN;
      verdict.notes.push(`control.action '${action}' not in whitelist -> REJECT`);
      return false;
    }
    verdict.notes.push("control signed + action whitelisted (approval checked next)");
    return true;
  }

  private checkAuthorization(env: Record<string, unknown>, verdict: Verdict): boolean {
    if (!this.policy) {
      return true;
    }
    const sender = String(env.sender ?? "");
    const control = env.control as Record<string, unknown> | undefined;
    if (control !== undefined && control !== null) {
      const decision = this.policy.canExecute(
        sender,
        String(control.action ?? ""),
        String(control.target ?? ""),
        String(control.risk ?? "low"),
      );
      verdict.authz = { layer: "control", allow: decision.allow, reason: decision.reason };
      if (!decision.allow) {
        verdict.error = ErrorCodes.FORBIDDEN;
        verdict.notes.push(`authz deny (control): ${decision.reason}`);
        return false;
      }
      verdict.notes.push(`authz allow (control): ${decision.reason}`);
      return true;
    }
    const recipients = Array.isArray(env.recipients) ? env.recipients as unknown[] : [];
    const recipient = recipients.length > 0 ? String(recipients[0]) : "";
    const decision = this.policy.canSend(sender, recipient);
    verdict.authz = { layer: "send", allow: decision.allow, reason: decision.reason };
    if (!decision.allow) {
      verdict.error = ErrorCodes.FORBIDDEN;
      verdict.notes.push(`authz deny (send): ${decision.reason}`);
      return false;
    }
    verdict.notes.push(`authz allow (send): ${decision.reason}`);
    return true;
  }

  private checkApproval(env: Record<string, unknown>, verdict: Verdict): boolean {
    const control = env.control as Record<string, unknown> | undefined;
    if (control === undefined || control === null) {
      return true;
    }
    const risk = String(control.risk ?? "");
    const approval = (control.approval ?? {}) as Record<string, unknown>;
    const required = Boolean(approval.required);
    const status = typeof approval.status === "string" ? approval.status : "none";
    if (risk === "high" || required) {
      if (status !== "approved") {
        verdict.error = ErrorCodes.APPROVAL_REQUIRED;
        verdict.notes.push(
          `risk=${risk} required=${required} status=${status} -> REJECT (needs approved)`);
        return false;
      }
      const exp = approval.expires_at;
      if (exp !== undefined && exp !== null && exp !== "") {
        const ms = Date.parse(String(exp));
        if (Number.isNaN(ms)) {
          verdict.error = ErrorCodes.INVALID_ENVELOPE;
          verdict.notes.push("malformed approval.expires_at");
          return false;
        }
        if (ms < this.now()) {
          verdict.error = ErrorCodes.APPROVAL_REQUIRED;
          verdict.notes.push("approval expired -> REJECT");
          return false;
        }
      }
      verdict.notes.push("high-risk control approved & valid");
    }
    verdict.controlExecuted = true;
    verdict.notes.push(
      `control.action '${String(control.action ?? "")}' authorized -> EXECUTE`);
    return true;
  }

  private checkIdempotency(env: Record<string, unknown>, verdict: Verdict): boolean {
    const dedupId = `${String(env.sender ?? "")}::${String(env.idempotency_key ?? "")}`;
    if (Object.prototype.hasOwnProperty.call(this.seen, dedupId)) {
      verdict.error = ErrorCodes.DUPLICATE;
      verdict.messageId = this.seen[dedupId].message_id;
      verdict.notes.push("duplicate idempotency_key -> dedup, no reprocess");
      return false;
    }
    this.seen[dedupId] = {
      message_id: typeof env.message_id === "string" ? env.message_id : "",
      first_seen: new Date(this.now()).toISOString(),
    };
    this.saveSeen();
    verdict.notes.push("idempotency_key registered (new)");
    return true;
  }

  /** Validate one envelope. `transportVerified` comes from the adapter. */
  process(envelope: Envelope | Record<string, unknown>,
          options: { transportVerified?: boolean } = {}): Verdict {
    const env = envelope as Record<string, unknown>;
    const verdict = new Verdict({
      messageId: typeof env.message_id === "string" ? env.message_id : null,
    });
    const transportVerified = options.transportVerified ?? true;
    const control = env.control;

    if (!transportVerified) {
      if (control !== undefined && control !== null) {
        verdict.error = ErrorCodes.IDENTITY_UNVERIFIED;
        verdict.notes.push("transport identity unverified + control present -> REJECT");
        this.audit(verdict);
        return verdict;
      }
      verdict.notes.push("transport identity unverified but no control -> allow as data");
    }

    const versionError = checkVersion(env);
    if (versionError) {
      verdict.error = versionError;
      verdict.notes.push(`version check: ${versionError}`);
      this.audit(verdict);
      return verdict;
    }
    verdict.notes.push("protocol version accepted");

    if (control !== undefined && control !== null) {
      const sig = env.signature as Record<string, unknown> | undefined;
      if (!sig || typeof sig !== "object" || !sig.value) {
        verdict.error = ErrorCodes.IDENTITY_UNVERIFIED;
        verdict.notes.push("control block present but no envelope signature -> REJECT");
        this.audit(verdict);
        return verdict;
      }
    }

    const schemaError = validateEnvelopeStructure(env);
    if (schemaError) {
      verdict.error = ErrorCodes.INVALID_ENVELOPE;
      verdict.notes.push(`schema: ${schemaError}`);
      this.audit(verdict);
      return verdict;
    }
    verdict.notes.push("JSON Schema valid");

    if (!this.checkExpiry(env, verdict)) {
      this.audit(verdict);
      return verdict;
    }

    verdict.statesVisited.push(...STATES.slice(0, 4));
    verdict.state = "Read";

    if (!this.checkAntiInjection(env, verdict)) {
      this.audit(verdict);
      return verdict;
    }
    if (!this.checkAuthorization(env, verdict)) {
      this.audit(verdict);
      return verdict;
    }
    if (!this.checkApproval(env, verdict)) {
      this.audit(verdict);
      return verdict;
    }
    if (!this.checkIdempotency(env, verdict)) {
      this.audit(verdict);
      return verdict;
    }

    verdict.statesVisited.push("Processed");
    verdict.state = "Processed";
    verdict.ok = true;
    verdict.notes.push("envelope accepted and processed");
    this.audit(verdict);
    return verdict;
  }

  static markReplied(states: string[]): void {
    if (!states.includes("Replied")) {
      states.push("Replied");
    }
  }
}
