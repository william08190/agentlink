/**
 * Team authorization: roles, policy store and policy engine (SPEC v1 §10).
 * Mirrors Python agentlink/policy.py: default-deny, send + control decisions.
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import type {
  Decision, PolicyDocument, RiskLevel, Role, SendRule, ActionRule,
} from "./protocol.js";

export const ROLE_RANK: Record<Role, number> = {
  guest: 1, member: 2, admin: 3, owner: 4,
};
export const RISK_RANK: Record<RiskLevel, number> = { low: 1, medium: 2, high: 3 };
export const ALL_ROLES = new Set<string>(Object.keys(ROLE_RANK));

/** agentlink://local/alice -> alice; bare names stay as-is. */
export function shortName(agentId: string): string {
  let value = String(agentId);
  const scheme = value.indexOf("://");
  if (scheme >= 0) {
    value = value.slice(scheme + 3);
  }
  const slash = value.lastIndexOf("/");
  return slash >= 0 ? value.slice(slash + 1) : value;
}

export function defaultPolicy(): PolicyDocument {
  return {
    version: 1,
    roles: {},
    send: {
      default: "member",
      rules: [
        {
          from: "guest", to: "*", allow: false,
          reason: "guest cannot initiate messages",
        },
      ],
    },
    actions: {
      default: "deny",
      rules: [
        { role: "member", action: "request_approval", risk_max: "low", allow: true },
        { role: "admin", action: "*", risk_max: "medium", allow: true },
        { role: "admin", action: "*", approve: true, risk_max: "medium" },
        { role: "owner", action: "*", risk_max: "high", allow: true },
        { role: "owner", action: "*", approve: true, risk_max: "high" },
      ],
    },
  };
}

export function validatePolicy(data: unknown): void {
  if (data === null || typeof data !== "object" || Array.isArray(data) ||
      (data as PolicyDocument).version !== 1) {
    throw new Error("policy must be a v1 object");
  }
  const doc = data as Record<string, unknown>;
  for (const section of ["roles", "send", "actions"]) {
    if (!(section in doc)) {
      throw new Error(`policy missing section: ${section}`);
    }
  }
  const roles = doc.roles as Record<string, unknown>;
  if (roles === null || typeof roles !== "object" || Array.isArray(roles)) {
    throw new Error("policy roles must be an object");
  }
  for (const [name, role] of Object.entries(roles)) {
    if (typeof role !== "string" || !ALL_ROLES.has(role)) {
      throw new Error(`invalid role for ${name}: ${String(role)}`);
    }
  }
  const send = doc.send as Record<string, unknown>;
  if (send === null || typeof send !== "object" || Array.isArray(send) ||
      typeof send.default !== "string" || !ALL_ROLES.has(send.default)) {
    throw new Error("send.default must be a valid role");
  }
  if (send.rules !== undefined && !Array.isArray(send.rules)) {
    throw new Error("send.rules must be a list");
  }
  const actions = doc.actions as Record<string, unknown>;
  if (actions === null || typeof actions !== "object" || Array.isArray(actions) ||
      (actions.default !== "allow" && actions.default !== "deny")) {
    throw new Error("actions.default must be 'allow' or 'deny'");
  }
  if (actions.rules !== undefined && !Array.isArray(actions.rules)) {
    throw new Error("actions.rules must be a list");
  }
}

/** Loads policy JSON from a file with hot reload; falls back to built-in default. */
export class PolicyStore {
  readonly path: string | null;
  private dataValue: PolicyDocument;
  private mtimeMs: number | null = null;

  constructor(path?: string | null) {
    this.path = path ?? null;
    if (!this.path) {
      this.dataValue = defaultPolicy();
      return;
    }
    if (!existsSync(this.path)) {
      throw new Error(`policy file not found: ${this.path}`);
    }
    const parsed = JSON.parse(readFileSync(this.path, "utf8")) as unknown;
    validatePolicy(parsed);
    this.dataValue = parsed as PolicyDocument;
    this.mtimeMs = statSync(this.path).mtimeMs;
  }

  reload(): void {
    if (!this.path) {
      this.dataValue = defaultPolicy();
      return;
    }
    if (!existsSync(this.path)) {
      throw new Error(`policy file not found: ${this.path}`);
    }
    const parsed = JSON.parse(readFileSync(this.path, "utf8")) as unknown;
    validatePolicy(parsed);
    this.dataValue = parsed as PolicyDocument;
    this.mtimeMs = statSync(this.path).mtimeMs;
  }

  maybeReload(): void {
    if (!this.path) {
      return;
    }
    try {
      const mtime = statSync(this.path).mtimeMs;
      if (this.mtimeMs === null || mtime !== this.mtimeMs) {
        const parsed = JSON.parse(readFileSync(this.path, "utf8")) as unknown;
        validatePolicy(parsed);
        this.dataValue = parsed as PolicyDocument;
        this.mtimeMs = mtime;
      }
    } catch {
      // parity with Python: unreadable file keeps the last good policy
    }
  }

  data(): PolicyDocument {
    return structuredClone(this.dataValue);
  }
}

export class PolicyEngine {
  readonly store: PolicyStore;

  constructor(store?: PolicyStore) {
    this.store = store ?? new PolicyStore();
  }

  roleOf(agentId: string): Role {
    const data = this.store.data();
    const roles = data.roles ?? {};
    const short = shortName(agentId);
    if (Object.prototype.hasOwnProperty.call(roles, agentId)) {
      return roles[agentId];
    }
    if (Object.prototype.hasOwnProperty.call(roles, short)) {
      return roles[short];
    }
    return data.send.default;
  }

  private rankAtLeast(role: string, minRole: string): boolean {
    return (ROLE_RANK[role as Role] ?? 0) >= (ROLE_RANK[minRole as Role] ?? 99);
  }

  private matchParty(spec: string | undefined, name: string, role: string): boolean {
    if (spec === undefined || spec === "*") {
      return true;
    }
    if (ALL_ROLES.has(spec)) {
      return spec === role;
    }
    return spec === name;
  }

  canSend(sender: string, recipient: string): Decision {
    this.store.maybeReload();
    const data = this.store.data();
    const senderRole = this.roleOf(sender);
    const senderShort = shortName(sender);
    const recipientShort = shortName(recipient);
    const rules = (data.send?.rules ?? []) as SendRule[];
    for (const rule of rules) {
      if (this.matchParty(rule.from, senderShort, senderRole) &&
          this.matchParty(rule.to, recipientShort, this.roleOf(recipient))) {
        return {
          allow: Boolean(rule.allow),
          reason: rule.reason ??
            `send rule: from=${String(rule.from)} to=${String(rule.to)}`,
        };
      }
    }
    const required = data.send?.default ?? "member";
    return {
      allow: this.rankAtLeast(senderRole, required),
      reason: `default send requires role>=${required} (sender=${senderRole})`,
    };
  }

  canExecute(sender: string, action: string, _target: string,
              risk: string = "low"): Decision {
    this.store.maybeReload();
    const data = this.store.data();
    const role = this.roleOf(sender);
    const riskLvl = RISK_RANK[String(risk).toLowerCase() as RiskLevel] ?? 0;
    const rules = (data.actions?.rules ?? []) as ActionRule[];
    for (const rule of rules) {
      const roleSpec = rule.role as string | undefined;
      if (roleSpec === undefined || !ALL_ROLES.has(roleSpec) || roleSpec !== role) {
        continue;
      }
      const actionSpec = rule.action ?? "*";
      if (actionSpec !== "*" && actionSpec !== action) {
        continue;
      }
      const riskMax = (rule.risk_max ?? "high") as RiskLevel;
      if (riskLvl > (RISK_RANK[riskMax] ?? 0)) {
        continue;
      }
      const reason = rule.reason ??
        `action rule: role=${role}, action=${actionSpec}, risk_max=${riskMax}`;
      return { allow: Boolean(rule.allow), reason };
    }
    const defaultAction = data.actions?.default ?? "deny";
    return {
      allow: defaultAction === "allow",
      reason: `default action policy=${defaultAction} (role=${role})`,
    };
  }

  canApprove(sender: string, risk: string = "high"): Decision {
    this.store.maybeReload();
    const data = this.store.data();
    const role = this.roleOf(sender);
    const riskLvl = RISK_RANK[String(risk).toLowerCase() as RiskLevel] ?? 0;
    const rules = (data.actions?.rules ?? []) as ActionRule[];
    for (const rule of rules) {
      if (rule.role !== role || !rule.approve) {
        continue;
      }
      const riskMax = rule.risk_max ?? "high";
      if (riskLvl <= (RISK_RANK[riskMax as RiskLevel] ?? 0)) {
        return { allow: true, reason: `role=${role} may approve risk<=${riskMax}` };
      }
    }
    return { allow: false, reason: `role=${role} has no approval authority for risk=${risk}` };
  }
}

