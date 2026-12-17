/**
 * AgentLink human console for the TypeScript SDK (mirrors tools/console.py):
 * state assembly (identity chain, policy, keystore fingerprints, registry),
 * text status, self-contained HTML report, and a local web console with
 * multi-user sessions (viewer/admin), CSRF protection, policy editor and
 * append-only audit log. Never prints or exports private key material.
 */
import {
  createHash, pbkdf2Sync, randomBytes, timingSafeEqual,
} from "node:crypto";
import {
  appendFileSync, chmodSync, closeSync, copyFileSync, existsSync, mkdirSync,
  openSync, readFileSync, renameSync, unlinkSync, writeFileSync,
} from "node:fs";
import {
  createServer, type IncomingMessage, type Server, type ServerResponse,
} from "node:http";
import { basename, dirname } from "node:path";
import { IdentityStore, verifyChain } from "./identity.js";
import { verifyDidBinding } from "./did.js";
import { defaultPolicy, PolicyStore, validatePolicy } from "./policy.js";

// --------------------------------------------------------------------------
// State assembly
// --------------------------------------------------------------------------

export function nowIso(): string {
  return new Date().toISOString();
}

function b64DecodeLoose(value: string): Buffer {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const pad = (4 - (normalized.length % 4)) % 4;
  return Buffer.from(normalized + "=".repeat(pad), "base64");
}

function fingerprint(publicB64: unknown): string {
  try {
    const digest = createHash("sha256")
      .update(b64DecodeLoose(String(publicB64 ?? "")))
      .digest("hex").toUpperCase();
    const groups: string[] = [];
    for (let i = 0; i < 24; i += 4) {
      groups.push(digest.slice(i, i + 4));
    }
    return "SHA256:" + groups.join(":");
  } catch {
    return "invalid";
  }
}

/** Structural policy validation shared by the editor and the CLI. */
export function validateConsolePolicy(data: unknown): [boolean, string] {
  try {
    validatePolicy(data);
  } catch (ex) {
    return [false, (ex as Error).message];
  }
  const doc = data as Record<string, any>;
  const actions = (doc.actions ?? {}) as Record<string, any>;
  if (actions.default !== "allow" && actions.default !== "deny") {
    return [false, "actions.default must be 'allow' or 'deny'"];
  }
  for (const section of ["send", "actions"]) {
    const rules = ((doc[section] ?? {}) as Record<string, any>).rules;
    if (rules !== undefined && !Array.isArray(rules)) {
      return [false, `${section}.rules must be a list`];
    }
  }
  return [true, ""];
}

/** Validate then atomically replace the policy file, keeping a .bak backup. */
export function savePolicy(path: string, data: unknown): [boolean, string] {
  const [ok, err] = validateConsolePolicy(data);
  if (!ok) {
    return [false, err];
  }
  const tmp = path + ".tmp";
  try {
    if (existsSync(path)) {
      copyFileSync(path, path + ".bak");
    }
    writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", "utf8");
    renameSync(tmp, path);
  } catch (ex) {
    try {
      if (existsSync(tmp)) {
        unlinkSync(tmp);
      }
    } catch {
      // best effort cleanup
    }
    return [false, (ex as Error).message];
  }
  return [true, ""];
}

export interface ConsoleStateOptions {
  policyPath?: string;
  identityPath?: string;
  registryPath?: string;
  keystorePath?: string;
}

export function loadConsoleState(options: ConsoleStateOptions = {}): Record<string, any> {
  const { policyPath, identityPath, registryPath, keystorePath } = options;
  const state: Record<string, any> = {
    generated_at: nowIso(),
    identity: null,
    policy: null,
    keystore: null,
    registry: null,
    warnings: [],
  };

  // --- identity chain ---
  if (identityPath && existsSync(identityPath)) {
    try {
      const store = IdentityStore.load(identityPath);
      const doc = store.current as unknown as Record<string, any>;
      const ver = store.verify();
      const keys = (doc.keys ?? {}) as Record<string, any>;
      const signing = (keys.signing ?? {}) as Record<string, any>;
      const enc = (keys.encryption ?? {}) as Record<string, any>;
      const db = doc.did_binding;
      let didState: Record<string, any>;
      if (db && typeof db === "object" && !Array.isArray(db)) {
        const [dbOk, dbWhy] = verifyDidBinding(db, {
          agentId: store.agentId,
          epoch: Number(doc.epoch ?? -1),
          signingKeyB64: String(signing.public_key ?? ""),
        });
        didState = { present: true, did: db.did, valid: dbOk, reason: dbWhy };
      } else {
        didState = { present: false };
      }
      const docs = store.docs as unknown as Array<Record<string, any>>;
      const proofs = store.proofs as unknown as Array<Record<string, any>>;
      state.identity = {
        agent_id: store.agentId,
        epoch: store.epoch,
        chain_length: docs.length,
        verification: {
          ok: ver.ok, status: ver.status, code: ver.code,
          message: ver.message, epoch: ver.epoch,
        },
        bindings: doc.bindings ?? [],
        keys: {
          signing: {
            kid: signing.kid ?? null,
            algorithm: signing.algorithm ?? null,
            fingerprint: fingerprint(signing.public_key ?? ""),
          },
          encryption: {
            kid: enc.kid ?? null,
            algorithm: enc.algorithm ?? null,
            fingerprint: fingerprint(enc.public_key ?? ""),
          },
        },
        did_binding: didState,
        history: docs.map((d) => ({
          epoch: d.epoch,
          updated_at: d.updated_at,
          hosts: (Array.isArray(d.bindings) ? d.bindings : [])
            .map((b: Record<string, any>) => b?.host_id)
            .filter(Boolean),
          signing_fp: fingerprint(((((d.keys ?? {}) as Record<string, any>).signing
            ?? {}) as Record<string, any>).public_key ?? ""),
        })),
        migrations: proofs.map((p) => ({
          from_epoch: p.from_epoch,
          to_epoch: p.to_epoch,
          reason: p.reason,
          effective_at: p.effective_at,
        })),
      };
    } catch (ex) {
      state.warnings.push(`identity: ${(ex as Error).message}`);
    }
  }

  // --- policy ---
  if (policyPath && existsSync(policyPath)) {
    try {
      const store = new PolicyStore(policyPath);
      const data = store.data();
      const [ok, err] = validateConsolePolicy(data);
      state.policy = { path: policyPath, valid: ok, error: err, data };
    } catch (ex) {
      state.policy = {
        path: policyPath, valid: false, error: (ex as Error).message, data: null,
      };
    }
  } else {
    state.policy = {
      path: policyPath ?? null, valid: true, error: "",
      data: defaultPolicy(), is_default: true,
    };
  }

  // --- keystore (public fingerprints only) ---
  if (keystorePath && existsSync(keystorePath)) {
    try {
      const raw = JSON.parse(readFileSync(keystorePath, "utf8")) as Record<string, any>;
      state.keystore = {
        agent_id: raw.agent_id ?? null,
        kid: raw.kid ?? null,
        ed25519_fingerprint: fingerprint(raw.ed25519_public ?? ""),
        x25519_fingerprint: fingerprint(raw.x25519_public ?? ""),
        private_key_present: Boolean(raw.x25519_private && raw.ed25519_private),
      };
    } catch (ex) {
      state.warnings.push(`keystore: ${(ex as Error).message}`);
    }
  }

  // --- registry ---
  if (registryPath && existsSync(registryPath)) {
    try {
      const reg = JSON.parse(readFileSync(registryPath, "utf8")) as Record<string, any>;
      const agents: Record<string, any> = {};
      const chains = (reg.chains && typeof reg.chains === "object" && !Array.isArray(reg.chains))
        ? reg.chains as Record<string, any> : {};
      for (const [aid, chain] of Object.entries(chains)) {
        const docs = Array.isArray(chain?.docs) ? chain.docs : [];
        const proofs = Array.isArray(chain?.proofs) ? chain.proofs : [];
        const v = verifyChain(docs, proofs);
        const cur = docs.length > 0 ? docs[docs.length - 1] : {};
        agents[aid] = {
          status: v.status,
          ok: v.ok,
          epoch: v.epoch,
          message: v.message,
          hosts: (Array.isArray(cur.bindings) ? cur.bindings : [])
            .map((b: Record<string, any>) => b?.host_id)
            .filter(Boolean),
        };
      }
      state.registry = { agents, count: Object.keys(agents).length };
    } catch (ex) {
      state.warnings.push(`registry: ${(ex as Error).message}`);
    }
  }
  return state;
}

// --------------------------------------------------------------------------
// Text status
// --------------------------------------------------------------------------

function text(value: unknown): string {
  return value === undefined || value === null ? "None" : String(value);
}

export function renderStatus(state: Record<string, any>): string {
  const lines: string[] = ["== AgentLink Console =="];
  const ident = state.identity;
  if (ident) {
    const v = ident.verification;
    lines.push(`Identity: ${ident.agent_id}`);
    lines.push(`  epoch=${ident.epoch} docs=${ident.chain_length} `
      + `verification=${v.status} (${v.message || "ok"})`);
    lines.push(`  signing    kid=${ident.keys.signing.kid} `
      + `${ident.keys.signing.fingerprint}`);
    lines.push(`  encryption kid=${ident.keys.encryption.kid} `
      + `${ident.keys.encryption.fingerprint}`);
    for (const b of ident.bindings as Array<Record<string, any>>) {
      lines.push(`  binding transport=${text(b.transport)} `
        + `address=${text(b.address)} host=${text(b.host_id)} did=${text(b.did)}`);
    }
    const db = ident.did_binding;
    if (db.present) {
      lines.push(`  did_binding did=${text(db.did)} valid=${db.valid} `
        + `${db.reason || ""}`.trimEnd());
    } else {
      lines.push("  did_binding: absent");
    }
    for (const m of ident.migrations as Array<Record<string, any>>) {
      lines.push(`  migration ${m.from_epoch}->${m.to_epoch} `
        + `reason=${m.reason} at=${m.effective_at}`);
    }
  } else {
    lines.push("Identity: (no identity store provided)");
  }

  const pol = state.policy;
  if (pol) {
    lines.push(`Policy: ${text(pol.path)} valid=${pol.valid}`
      + (pol.error ? ` error=${pol.error}` : ""));
    const data = pol.data || {};
    if (data && Object.keys(data).length > 0) {
      const roles = Object.entries(data.roles || {})
        .map(([k, v]) => `${k}=${v}`).join(", ");
      lines.push(`  roles: ${roles || "(none)"}`);
      const snd = data.send || {};
      const act = data.actions || {};
      lines.push(`  send.default=${snd.default} rules=${(snd.rules || []).length}`);
      lines.push(`  actions.default=${act.default} rules=${(act.rules || []).length}`);
    }
  }

  const ks = state.keystore;
  if (ks) {
    lines.push(`Keystore: ${ks.agent_id} kid=${ks.kid}`);
    lines.push(`  ed25519 ${ks.ed25519_fingerprint}`);
    lines.push(`  x25519  ${ks.x25519_fingerprint} `
      + `(private key held locally: ${ks.private_key_present})`);
  }

  const reg = state.registry;
  if (reg) {
    lines.push(`Registry: ${reg.count} agent chain(s)`);
    for (const [aid, a] of Object.entries(reg.agents as Record<string, any>)) {
      lines.push(`  ${aid} status=${a.status} epoch=${a.epoch} hosts=${a.hosts}`);
    }
  }

  for (const w of state.warnings as string[]) {
    lines.push(`WARN: ${w}`);
  }
  return lines.join("\n");
}

// --------------------------------------------------------------------------
// HTML rendering
// --------------------------------------------------------------------------

const CSS = `:root{color-scheme:light dark;--bg:#f6f8fb;--card:#fff;--text:#151b26;--muted:#5b6676;
--bd:#e2e7ef;--ok:#0a6b2f;--okbg:#e4f4e9;--bad:#a4261d;--badbg:#fbe9e7;--warn:#7a4d00;
--warnbg:#fff3d1;--accent:#234fc4}
@media (prefers-color-scheme:dark){:root{--bg:#0f141b;--card:#171d27;--text:#e6ebf3;
--muted:#98a3b5;--bd:#2a3341;--ok:#6fe3a1;--okbg:#11301f;--bad:#ff9e96;--badbg:#3a1a17;
--warn:#ffd27a;--warnbg:#382b10;--accent:#8fb2ff}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:980px;margin:0 auto;padding:28px 18px 60px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:0 0 12px}
.sub{color:var(--muted);font-size:13px;margin:0 0 22px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:18px 20px;margin:0 0 16px}
.row{display:flex;justify-content:space-between;gap:14px;flex-wrap:wrap;padding:5px 0;
border-bottom:1px dashed var(--bd)}
.row:last-child{border-bottom:0}
.k{color:var(--muted);font-size:13px}.v{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;word-break:break-all}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600}
.ok{background:var(--okbg);color:var(--ok)}.bad{background:var(--badbg);color:var(--bad)}
.warn{background:var(--warnbg);color:var(--warn)}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--bd);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}
.chain{display:flex;gap:8px;flex-wrap:wrap;margin-top:6px}
.chip{border:1px solid var(--bd);border-radius:8px;padding:6px 9px;font-size:12px}
.note{color:var(--muted);font-size:12.5px;margin-top:8px}
textarea{width:100%;min-height:300px;font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;
background:var(--bg);color:var(--text);border:1px solid var(--bd);border-radius:8px;padding:10px}
button{border:1px solid var(--bd);background:var(--card);color:var(--text);border-radius:8px;
padding:7px 14px;font-size:13px;cursor:pointer;margin-right:8px}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
.msg{font-size:13px;margin-top:8px}.msg.bad{color:var(--bad)}
label{display:block;margin:12px 0 4px;font-size:13px;color:var(--muted)}
input[type=text],input[type=password]{width:100%;padding:9px 10px;border:1px solid var(--bd);
border-radius:8px;background:var(--bg);color:var(--text);font-size:14px}
.login{max-width:420px;margin:60px auto}
.topbar{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
a{color:var(--accent)}`;

export function escapeHtml(value: unknown): string {
  const raw = value === undefined || value === null ? "" : String(value);
  return raw.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#x27;");
}
const e = escapeHtml;

function badge(ok: boolean, label: string): string {
  return `<span class="badge ${ok ? "ok" : "bad"}">${e(label)}</span>`;
}

function identityCard(ident: Record<string, any> | null): string {
  if (!ident) {
    return '<div class="card"><h2>Identity</h2><p class="note">No identity store provided.</p></div>';
  }
  const v = ident.verification;
  const rows: Array<[string, string]> = [
    ["Agent ID", `<span class="v">${e(ident.agent_id)}</span>`],
    ["Epoch", `<span class="v">${e(ident.epoch)}</span> `
      + `<span class="note">(${e(ident.chain_length)} doc(s) in chain)</span>`],
    ["Verification", badge(Boolean(v.ok), v.status)
      + (v.message ? ` <span class="note">${e(v.message)}</span>` : "")],
    ["Signing key", `<span class="v">${e(ident.keys.signing.kid)}</span><br>`
      + `<span class="v">${e(ident.keys.signing.fingerprint)}</span>`],
    ["Encryption key", `<span class="v">${e(ident.keys.encryption.kid)}</span><br>`
      + `<span class="v">${e(ident.keys.encryption.fingerprint)}</span>`],
  ];
  for (const b of ident.bindings as Array<Record<string, any>>) {
    rows.push(["Binding", `<span class="v">${e(b.transport)} · ${e(b.address)}`
      + (b.host_id ? ` · host=${e(b.host_id)}` : "")
      + (b.did ? ` · ${e(b.did)}` : "") + "</span>"]);
  }
  const db = ident.did_binding;
  if (db.present) {
    rows.push(["DID assertion", badge(Boolean(db.valid), db.valid ? "valid" : "invalid")
      + ` <span class="v">${e(db.did)}</span>`]);
  } else {
    rows.push(["DID assertion", '<span class="note">absent</span>']);
  }
  const body = rows.map(([k, value]) =>
    `<div class="row"><div class="k">${e(k)}</div><div>${value}</div></div>`).join("");
  const hist = (ident.history as Array<Record<string, any>>).map((h) =>
    `<div class="chip">epoch ${e(h.epoch)}`
    + (h.hosts && h.hosts.length > 0 ? ` · host ${e(h.hosts.join(", "))}` : "")
    + `<br><span class="note">${e(h.signing_fp)}</span></div>`).join("");
  const mig = (ident.migrations as Array<Record<string, any>>).map((m) =>
    `<tr><td>${e(m.from_epoch)} → ${e(m.to_epoch)}</td><td>${e(m.reason)}</td>`
    + `<td>${e(m.effective_at)}</td></tr>`).join("");
  const migHtml = mig
    ? `<table><thead><tr><th>Epoch</th><th>Reason</th><th>Effective at</th></tr></thead>`
      + `<tbody>${mig}</tbody></table>`
    : '<p class="note">No migrations yet.</p>';
  return `<div class="card"><h2>Identity chain</h2>${body}`
    + `<div class="chain">${hist}</div>`
    + `<h2 style="margin-top:16px">Migrations</h2>${migHtml}</div>`;
}

function policyCard(pol: Record<string, any> | null): string {
  if (!pol) {
    return '<div class="card"><h2>Policy</h2><p class="note">No policy loaded.</p></div>';
  }
  const head = `<h2>Policy ${badge(Boolean(pol.valid), pol.valid ? "valid" : "invalid")}</h2>`
    + `<p class="note">${e(pol.path || "(built-in default)")}`
    + (pol.is_default ? " · default policy (no file configured)" : "") + "</p>";
  if (!pol.valid) {
    return `<div class="card">${head}<p class="note">${e(pol.error)}</p></div>`;
  }
  const data = pol.data as Record<string, any>;
  const roles = Object.entries(data.roles || {}).map(([name, role]) =>
    `<tr><td><code>${e(name)}</code></td><td>${badge(role === "owner", String(role))}</td></tr>`).join("")
    || '<tr><td colspan="2" class="note">(no explicit roles assigned)</td></tr>';
  const sendRules = ((data.send || {}).rules || []).map((r: Record<string, any>) =>
    `<tr><td>${e(r.from ?? "*")}</td><td>${e(r.to ?? "*")}</td>`
    + `<td>${badge(Boolean(r.allow), r.allow ? "allow" : "deny")}</td>`
    + `<td>${e(r.reason ?? "")}</td></tr>`).join("")
    || '<tr><td colspan="4" class="note">(none)</td></tr>';
  const actionRules = ((data.actions || {}).rules || []).map((r: Record<string, any>) =>
    `<tr><td>${e(r.role ?? "*")}</td><td>${e(r.action ?? "*")}</td>`
    + `<td>${e(r.risk_max ?? "*")}</td>`
    + `<td>${r.allow ? badge(true, "allow") : ""}${r.approve ? " " + badge(true, "approve") : ""}</td>`
    + `<td>${e(r.reason ?? "")}</td></tr>`).join("")
    || '<tr><td colspan="5" class="note">(none)</td></tr>';
  return `<div class="card">${head}`
    + `<h2 style="margin-top:4px">Roles</h2><table><thead><tr><th>Member</th><th>Role</th></tr></thead>`
    + `<tbody>${roles}</tbody></table>`
    + `<h2 style="margin-top:16px">Send rules `
    + `<span class="note">default: ${e((data.send || {}).default)}</span></h2>`
    + `<table><thead><tr><th>From</th><th>To</th><th>Decision</th><th>Reason</th></tr></thead>`
    + `<tbody>${sendRules}</tbody></table>`
    + `<h2 style="margin-top:16px">Action (control) rules `
    + `<span class="note">default: ${e((data.actions || {}).default)}</span></h2>`
    + `<table><thead><tr><th>Role</th><th>Action</th><th>Max risk</th><th>Rights</th>`
    + `<th>Reason</th></tr></thead><tbody>${actionRules}</tbody></table></div>`;
}

function extrasHtml(state: Record<string, any>): string {
  const out: string[] = [];
  const ks = state.keystore;
  if (ks) {
    out.push('<div class="card"><h2>Keystore <span class="note">(public fingerprints only)</span></h2>'
      + `<div class="row"><div class="k">Agent ID</div><div class="v">${e(ks.agent_id)}</div></div>`
      + `<div class="row"><div class="k">Key ID</div><div class="v">${e(ks.kid)}</div></div>`
      + `<div class="row"><div class="k">Ed25519</div><div class="v">${e(ks.ed25519_fingerprint)}</div></div>`
      + `<div class="row"><div class="k">X25519</div><div class="v">${e(ks.x25519_fingerprint)}</div></div>`
      + `<div class="row"><div class="k">Private key</div><div>`
      + `${ks.private_key_present ? "held locally" : "not present"}</div></div></div>`);
  }
  const reg = state.registry;
  if (reg) {
    const rows = Object.entries(reg.agents as Record<string, any>).map(([aid, a]) =>
      `<tr><td><code>${e(aid)}</code></td><td>${badge(Boolean(a.ok), a.status)}</td>`
      + `<td>${e(a.epoch)}</td><td>${e((a.hosts || []).join(", "))}</td></tr>`).join("")
      || '<tr><td colspan="4" class="note">(empty registry)</td></tr>';
    out.push('<div class="card"><h2>Published identity registry</h2>'
      + '<table><thead><tr><th>Agent</th><th>Chain</th><th>Epoch</th><th>Hosts</th></tr></thead>'
      + `<tbody>${rows}</tbody></table></div>`);
  }
  const warnings = state.warnings as string[] | undefined;
  if (warnings && warnings.length > 0) {
    out.push('<div class="card"><h2>Warnings</h2>'
      + warnings.map((w) => `<p class="note">• ${e(w)}</p>`).join("") + "</div>");
  }
  return out.join("");
}

/** Self-contained read-only HTML report (no external assets, no private keys). */
export function renderReportHtml(state: Record<string, any>): string {
  const body = identityCard(state.identity) + policyCard(state.policy) + extrasHtml(state);
  return '<!doctype html><html lang="en"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width,initial-scale=1">'
    + '<title>AgentLink Console</title>'
    + `<style>${CSS}</style></head><body><div class="wrap">`
    + "<h1>AgentLink Console</h1>"
    + `<p class="sub">Generated ${e(state.generated_at)} · read-only report · `
    + `private keys are never included</p>`
    + `${body}</div></body></html>`;
}

/** Interactive page served by `agentlink-console serve`. */
export function renderConsoleHtml(
  state: Record<string, any>,
  options: { user?: Record<string, any> | null; csrfToken?: string | null } = {},
): string {
  const user = options.user ?? null;
  const csrfToken = options.csrfToken ?? "";
  const report = renderReportHtml(state);
  const pretty = JSON.stringify((state.policy || {}).data || {}, null, 2);
  const isAdmin = user === null || user.role === "admin";
  let topbar = "";
  if (user !== null) {
    const links = user.role === "admin" ? ' · <a href="/audit">Audit log</a>' : "";
    topbar = '<div class="card topbar"><div>Signed in as '
      + `<b>${e(user.username)}</b> ${badge(user.role === "admin", String(user.role))}${links}</div>`
      + '<button type="button" onclick="logout()">Sign out</button></div>';
  }
  let controls: string;
  if (isAdmin) {
    controls = '<p class="note">Edit the JSON and save. The server validates it first; '
      + "an invalid policy is rejected and the file is untouched. A .bak copy is kept.</p>"
      + `<textarea id="policy-json" spellcheck="false">${e(pretty)}</textarea>`
      + '<div style="margin-top:10px">'
      + '<button class="primary" onclick="savePolicy()">Validate &amp; save</button>'
      + '<button onclick="reverify()">Re-verify identity</button></div>';
  } else {
    controls = '<p class="note">Read-only: policy editing requires the admin role.</p>'
      + `<textarea id="policy-json" spellcheck="false" disabled>${e(pretty)}</textarea>`
      + '<div style="margin-top:10px">'
      + '<button onclick="reverify()">Re-verify identity</button></div>';
  }
  const editor = `<div class="wrap">${topbar}<div class="card"><h2>Policy editor</h2>`
    + `${controls}`
    + '<div id="policy-result" class="msg"></div>'
    + '<div id="verify-result" class="msg"></div></div></div>'
    + "<script>"
    + 'function csrf(){const m=document.querySelector("meta[name=csrf-token]");return m?m.content:"";}'
    + "async function savePolicy(){"
    + 'const out=document.getElementById("policy-result");let data;'
    + 'try{data=JSON.parse(document.getElementById("policy-json").value);}'
    + 'catch(e){out.textContent="JSON parse error: "+e.message;out.className="msg bad";return;}'
    + 'const r=await fetch("/api/policy",{method:"POST",'
    + 'headers:{"Content-Type":"application/json","X-CSRF-Token":csrf()},body:JSON.stringify(data)});'
    + "const j=await r.json();"
    + 'out.textContent=j.ok?"Saved and validated.":("Rejected: "+j.error);'
    + 'out.className="msg "+(j.ok?"ok":"bad");'
    + "if(j.ok)setTimeout(()=>location.reload(),500);}"
    + "async function reverify(){const out=document.getElementById(\"verify-result\");"
    + 'const r=await fetch("/api/verify");const j=await r.json();'
    + 'out.textContent="Identity chain: "+(j.identity?j.identity.status:"n/a")+'
    + '" · Registry chains: "+(j.registry?j.registry.summary:"n/a");'
    + 'out.className="msg "+(j.identity&&j.identity.ok?"ok":"bad");}'
    + 'async function logout(){await fetch("/api/logout",{method:"POST",'
    + 'headers:{"X-CSRF-Token":csrf()}});location.href="/login";}'
    + "</script>";
  const withMeta = report.replace(
    "<title>AgentLink Console</title>",
    `<title>AgentLink Console</title><meta name="csrf-token" content="${e(csrfToken)}">`,
  );
  return withMeta.replace("</div></body></html>", `</div>${editor}</body></html>`);
}

// --------------------------------------------------------------------------
// Multi-user authentication, sessions and audit
// --------------------------------------------------------------------------

export const CONSOLE_ROLES = ["admin", "viewer"] as const;
export type ConsoleRole = typeof CONSOLE_ROLES[number];
const USERNAME_RE = /^[A-Za-z0-9_.-]{1,64}$/;
export const PBKDF2_ITERATIONS = 200_000;
export const SESSION_COOKIE = "al_console_session";
const MAX_LOGIN_BODY = 16_384;
const MAX_POLICY_BODY = 1_000_000;
let dummyHashCache: string | null = null;

export function hashPassword(password: string, options: {
  iterations?: number; salt?: Buffer;
} = {}): string {
  if (typeof password !== "string" || password.length === 0) {
    throw new Error("password must be a non-empty string");
  }
  const iterations = options.iterations ?? PBKDF2_ITERATIONS;
  if (!Number.isInteger(iterations) || iterations < 10_000 || iterations > 2_000_000) {
    throw new Error("iterations out of range");
  }
  const salt = options.salt ?? randomBytes(16);
  if (salt.length < 8) {
    throw new Error("salt must be at least 8 bytes");
  }
  const dk = pbkdf2Sync(password, salt, iterations, 32, "sha256");
  return "pbkdf2_sha256$" + iterations + "$" + salt.toString("base64")
    + "$" + dk.toString("base64");
}

function strictBase64(value: string): Buffer | null {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    return null;
  }
  return Buffer.from(value, "base64");
}

export function verifyPassword(password: string, encoded: string): boolean {
  if (typeof password !== "string" || typeof encoded !== "string") {
    return false;
  }
  try {
    const parts = encoded.split("$");
    if (parts.length !== 4 || parts[0] !== "pbkdf2_sha256") {
      return false;
    }
    const iterations = Number(parts[1]);
    if (!Number.isInteger(iterations) || iterations < 10_000 || iterations > 2_000_000) {
      return false;
    }
    const salt = strictBase64(parts[2]);
    const expected = strictBase64(parts[3]);
    if (!salt || !expected || salt.length < 8 || expected.length !== 32) {
      return false;
    }
    const actual = pbkdf2Sync(password, salt, iterations, 32, "sha256");
    return timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function dummyHash(): string {
  if (dummyHashCache === null) {
    dummyHashCache = hashPassword("agentlink-dummy-password", {
      salt: Buffer.alloc(16),
    });
  }
  return dummyHashCache;
}

export interface ConsoleUser {
  role: ConsoleRole;
  password_hash: string;
}

export function loadUsers(path: string): Record<string, ConsoleUser> {
  let data: any;
  try {
    data = JSON.parse(readFileSync(path, "utf8"));
  } catch (ex) {
    throw new Error(`cannot read users file: ${(ex as Error).message}`);
  }
  if (data === null || typeof data !== "object" || Array.isArray(data) || data.version !== 1) {
    throw new Error("users file must be an object with version=1");
  }
  const raw = data.users;
  if (raw === null || typeof raw !== "object" || Array.isArray(raw) ||
      Object.keys(raw).length === 0) {
    throw new Error("users file must contain a non-empty 'users' object");
  }
  const users: Record<string, ConsoleUser> = {};
  for (const [name, entry] of Object.entries(raw as Record<string, any>)) {
    if (typeof name !== "string" || !USERNAME_RE.test(name)) {
      throw new Error(`invalid username: ${JSON.stringify(name)}`);
    }
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
      throw new Error(`user ${name}: entry must be an object`);
    }
    if (!CONSOLE_ROLES.includes(entry.role)) {
      throw new Error(`user ${name}: role must be one of ${CONSOLE_ROLES.join(",")}`);
    }
    const ph = entry.password_hash;
    if (typeof ph !== "string" || !ph.startsWith("pbkdf2_sha256$") ||
        ph.split("$").length !== 4) {
      throw new Error(`user ${name}: invalid password_hash`);
    }
    users[name] = { role: entry.role, password_hash: ph };
  }
  return users;
}

export function addUser(usersPath: string, username: string, password: string,
                        role: ConsoleRole = "viewer",
                        options: { iterations?: number } = {}): void {
  if (typeof username !== "string" || !USERNAME_RE.test(username)) {
    throw new Error("username must match [A-Za-z0-9_.-]{1,64}");
  }
  if (!CONSOLE_ROLES.includes(role)) {
    throw new Error(`role must be one of ${CONSOLE_ROLES.join(",")}`);
  }
  if (typeof password !== "string" || password.length < 8) {
    throw new Error("password must be at least 8 characters");
  }
  const users: Record<string, ConsoleUser> = existsSync(usersPath)
    ? loadUsers(usersPath) : {};
  users[username] = {
    role,
    password_hash: hashPassword(password, { iterations: options.iterations }),
  };
  mkdirSync(dirname(usersPath), { recursive: true });
  const tmp = usersPath + ".tmp";
  try {
    writeFileSync(tmp, JSON.stringify({ version: 1, users }, null, 2) + "\n",
      { encoding: "utf8", mode: 0o600 });
    chmodSync(tmp, 0o600);
    renameSync(tmp, usersPath);
    chmodSync(usersPath, 0o600);
  } catch (ex) {
    try {
      if (existsSync(tmp)) {
        unlinkSync(tmp);
      }
    } catch {
      // best effort cleanup
    }
    throw ex;
  }
}

export interface ConsoleSession {
  username: string;
  role: string;
  csrf: string;
  expires: number;
  open?: boolean;
}

export class SessionManager {
  readonly ttl: number;
  private readonly users: Record<string, ConsoleUser>;
  private readonly clock: () => number;
  private readonly sessions = new Map<string, ConsoleSession>();

  constructor(users: Record<string, ConsoleUser>,
              options: { ttl?: number; clock?: () => number } = {}) {
    const ttl = options.ttl ?? 28_800;
    if (!(ttl > 0)) {
      throw new Error("session ttl must be positive");
    }
    this.users = users;
    this.ttl = ttl;
    this.clock = options.clock ?? Date.now;
  }

  private purge(): void {
    const now = this.clock();
    for (const [token, session] of [...this.sessions.entries()]) {
      if (session.expires <= now) {
        this.sessions.delete(token);
      }
    }
  }

  login(username: string, password: string): string | null {
    const user = typeof username === "string" &&
      Object.prototype.hasOwnProperty.call(this.users, username)
      ? this.users[username] : undefined;
    if (!user) {
      // constant-cost dummy verification reduces username enumeration timing
      verifyPassword(typeof password === "string" ? password : "", dummyHash());
      return null;
    }
    if (typeof password !== "string" || password.length > 1024) {
      return null;
    }
    if (!verifyPassword(password, user.password_hash)) {
      return null;
    }
    const token = randomBytes(32).toString("base64url");
    const csrf = randomBytes(32).toString("base64url");
    this.purge();
    this.sessions.set(token, {
      username, role: user.role, csrf, expires: this.clock() + this.ttl,
    });
    return token;
  }

  get(token: string | null | undefined): ConsoleSession | null {
    if (!token) {
      return null;
    }
    this.purge();
    const session = this.sessions.get(token);
    return session ? { ...session } : null;
  }

  logout(token: string | null | undefined): void {
    if (token) {
      this.sessions.delete(token);
    }
  }
}

export class AuditLog {
  readonly path: string | null;

  constructor(path: string | null = null) {
    this.path = path ?? null;
    if (this.path) {
      mkdirSync(dirname(this.path), { recursive: true });
      try {
        const fd = openSync(this.path, "a", 0o600);
        closeSync(fd);
        chmodSync(this.path, 0o600);
      } catch {
        // best-effort permission tightening
      }
    }
  }

  record(actor: string, role: string, action: string, outcome = "success",
         detail = "", extra: Record<string, unknown> = {}): Record<string, unknown> | null {
    if (!this.path) {
      return null;
    }
    const entry: Record<string, unknown> = {
      ts: nowIso(),
      actor: actor || "anonymous",
      role: role || "-",
      action,
      outcome,
      detail,
    };
    for (const [key, value] of Object.entries(extra)) {
      if (value !== undefined && value !== null) {
        entry[key] = value;
      }
    }
    appendFileSync(this.path, JSON.stringify(entry) + "\n",
      { encoding: "utf8", mode: 0o600 });
    return entry;
  }

  read(limit = 100): Array<Record<string, unknown>> {
    let safeLimit = Number.isFinite(limit) ? Math.trunc(limit) : 100;
    safeLimit = Math.max(1, Math.min(safeLimit, 500));
    if (!this.path || !existsSync(this.path)) {
      return [];
    }
    let text: string;
    try {
      text = readFileSync(this.path, "utf8");
    } catch {
      return [];
    }
    const entries: Array<Record<string, unknown>> = [];
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
          entries.push(parsed as Record<string, unknown>);
        }
      } catch {
        // ignore malformed lines
      }
    }
    return entries.slice(-safeLimit).reverse();
  }
}

export function safeLogText(value: unknown, limit = 64): string {
  let out = "";
  for (const ch of String(value ?? "")) {
    const code = ch.codePointAt(0) ?? 0;
    if (code >= 0x20 && code !== 0x7f && code !== 0x0d && code !== 0x0a && code !== 0x09) {
      out += ch;
    }
    if (out.length >= limit) {
      break;
    }
  }
  return out.slice(0, limit);
}

export function renderLoginHtml(error = ""): string {
  const err = error ? `<p class="msg bad" role="alert">${e(error)}</p>` : "";
  return '<!doctype html><html lang="en"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width,initial-scale=1">'
    + `<title>AgentLink Console — Sign in</title><style>${CSS}</style></head>`
    + '<body><div class="wrap"><div class="card login">'
    + "<h1>AgentLink Console</h1><p class=\"sub\">Sign in to continue</p>"
    + '<form method="post" action="/login">'
    + '<label for="username">Username</label>'
    + '<input id="username" name="username" type="text" autocomplete="username" '
    + 'required autofocus maxlength="64">'
    + '<label for="password">Password</label>'
    + '<input id="password" name="password" type="password" '
    + 'autocomplete="current-password" required>'
    + '<div style="margin-top:14px"><button class="primary" type="submit">Sign in</button></div>'
    + `${err}</form></div></div></body></html>`;
}

export function renderAuditHtml(
  entries: Array<Record<string, unknown>>,
  options: { user?: Record<string, any> | null } = {},
): string {
  const rows = entries.map((entry) =>
    `<tr><td>${e(entry.ts)}</td><td>${e(entry.actor)}</td>`
    + `<td>${e(entry.role)}</td><td>${e(entry.action)}</td>`
    + `<td>${badge(entry.outcome === "success", String(entry.outcome))}</td>`
    + `<td>${e(entry.detail)}</td></tr>`).join("")
    || '<tr><td colspan="6" class="note">(no audit events yet)</td></tr>';
  const user = options.user ?? null;
  const who = user
    ? ` · signed in as ${e(user.username)} (${e(user.role)})` : "";
  return '<!doctype html><html lang="en"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width,initial-scale=1">'
    + `<title>AgentLink Audit</title><style>${CSS}</style></head>`
    + '<body><div class="wrap"><h1>Audit log</h1>'
    + `<p class="sub">${entries.length} most recent event(s)${who} · `
    + '<a href="/">← console</a></p>'
    + '<div class="card"><table><thead><tr><th>Time</th><th>Actor</th><th>Role</th>'
    + "<th>Action</th><th>Outcome</th><th>Detail</th></tr></thead>"
    + `<tbody>${rows}</tbody></table></div></div></body></html>`;
}

// --------------------------------------------------------------------------
// Local HTTP server
// --------------------------------------------------------------------------

export interface ConsoleServerOptions extends ConsoleStateOptions {
  usersPath?: string;
  auditLog?: string | null;
  sessionTtl?: number;
}

type HeaderMap = Record<string, string | string[]>;

function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ab.length === 0 || ab.length !== bb.length) {
    return false;
  }
  return timingSafeEqual(ab, bb);
}

function headerValue(req: IncomingMessage, name: string): string {
  const value = req.headers[name];
  return Array.isArray(value) ? (value[0] ?? "") : (value ?? "");
}

function cookieToken(req: IncomingMessage): string | null {
  const raw = headerValue(req, "cookie");
  if (!raw) {
    return null;
  }
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx < 0) {
      continue;
    }
    if (part.slice(0, idx).trim() === SESSION_COOKIE) {
      const value = part.slice(idx + 1).trim();
      try {
        return decodeURIComponent(value);
      } catch {
        return value;
      }
    }
  }
  return null;
}

type BodyRead = { ok: true; text: string } | { ok: false; status: number };

function readBody(req: IncomingMessage, maxBytes: number): Promise<BodyRead> {
  const declared = Number(headerValue(req, "content-length") || 0);
  if (Number.isFinite(declared) && declared > maxBytes) {
    req.resume();
    return Promise.resolve({ ok: false, status: 413 });
  }
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const finish = (result: BodyRead): void => {
      if (!settled) {
        settled = true;
        resolve(result);
      }
    };
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        req.resume();
        finish({ ok: false, status: 413 });
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      finish({ ok: true, text: Buffer.concat(chunks).toString("utf8") });
    });
    req.on("error", () => finish({ ok: false, status: 400 }));
  });
}

export function createConsoleServer(options: ConsoleServerOptions = {}): Server {
  const paths: ConsoleStateOptions = {
    policyPath: options.policyPath,
    identityPath: options.identityPath,
    registryPath: options.registryPath,
    keystorePath: options.keystorePath,
  };
  const users = options.usersPath ? loadUsers(options.usersPath) : null;
  const authEnabled = users !== null;
  const sessions = users
    ? new SessionManager(users, { ttl: options.sessionTtl ?? 28_800 }) : null;
  const audit = new AuditLog(options.auditLog ?? null);

  const baseHeaders = (extra: HeaderMap = {}): HeaderMap => ({
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    ...extra,
  });

  const send = (res: ServerResponse, status: number, body: string,
                contentType: string, extra: HeaderMap = {}): void => {
    const data = Buffer.from(body, "utf8");
    res.writeHead(status, baseHeaders({
      "Content-Type": contentType,
      "Content-Length": String(data.length),
      ...extra,
    }));
    res.end(data);
  };
  const sendJson = (res: ServerResponse, status: number, payload: unknown,
                    extra: HeaderMap = {}): void => {
    send(res, status, JSON.stringify(payload), "application/json; charset=utf-8", extra);
  };
  const sendHtml = (res: ServerResponse, status: number, html: string,
                    extra: HeaderMap = {}): void => {
    send(res, status, html, "text/html; charset=utf-8", extra);
  };
  const redirect = (res: ServerResponse, location: string, setCookie?: string): void => {
    const headers: HeaderMap = { Location: location, "Content-Length": "0" };
    if (setCookie) {
      headers["Set-Cookie"] = setCookie;
    }
    res.writeHead(303, baseHeaders(headers));
    res.end();
  };

  function currentSession(req: IncomingMessage): ConsoleSession | null {
    if (!authEnabled) {
      return { username: "local", role: "admin", csrf: "", expires: Infinity, open: true };
    }
    return sessions ? sessions.get(cookieToken(req)) : null;
  }

  function csrfOk(session: ConsoleSession, req: IncomingMessage): boolean {
    if (session.open) {
      return true;
    }
    const provided = headerValue(req, "x-csrf-token");
    return safeEqual(provided, session.csrf || "");
  }

  function record(actor: string, role: string, action: string,
                  outcome = "success", detail = ""): void {
    const ip = reqAddress(reqRef);
    audit.record(actor, role, action, outcome, detail, { ip });
  }
  // per-request holder so `record` can pick the client IP without threading it
  let reqRef: IncomingMessage | null = null;
  function reqAddress(req: IncomingMessage | null): string | undefined {
    const address = req?.socket?.remoteAddress;
    return address ?? undefined;
  }

  async function handleLogin(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (!authEnabled) {
      sendJson(res, 404, { ok: false, error: "authentication is not enabled" });
      return;
    }
    const ctype = headerValue(req, "content-type").split(";")[0].trim().toLowerCase();
    const isJson = ctype === "application/json";
    const body = await readBody(req, MAX_LOGIN_BODY);
    if (!body.ok) {
      if (isJson) {
        sendJson(res, body.status, { ok: false, error: "invalid body size" });
      } else {
        sendHtml(res, body.status, renderLoginHtml("Malformed form submission."));
      }
      return;
    }
    if (body.text.length === 0) {
      if (isJson) {
        sendJson(res, 400, { ok: false, error: "invalid body size" });
      } else {
        sendHtml(res, 400, renderLoginHtml("Malformed form submission."));
      }
      return;
    }
    let username = "";
    let password = "";
    if (isJson) {
      let data: any;
      try {
        data = JSON.parse(body.text);
        if (data === null || typeof data !== "object" || Array.isArray(data)) {
          throw new Error("object expected");
        }
      } catch {
        sendJson(res, 400, { ok: false, error: "invalid JSON" });
        return;
      }
      username = typeof data.username === "string" ? data.username : "";
      password = typeof data.password === "string" ? data.password : "";
    } else {
      const form = new URLSearchParams(body.text);
      username = form.get("username") ?? "";
      password = form.get("password") ?? "";
    }
    const trimmed = username.trim().slice(0, 64);
    const token = sessions ? sessions.login(trimmed, password) : null;
    if (!token) {
      record(trimmed || "anonymous", "-", "login", "failure",
        `invalid credentials for ${JSON.stringify(safeLogText(trimmed))}`);
      if (isJson) {
        sendJson(res, 401, { ok: false, error: "invalid credentials" });
      } else {
        sendHtml(res, 401, renderLoginHtml("Invalid username or password."));
      }
      return;
    }
    const session = sessions ? sessions.get(token) : null;
    const role = session?.role ?? "-";
    const csrf = session?.csrf ?? "";
    record(trimmed, role, "login", "success");
    const cookie = `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Strict; `
      + `Path=/; Max-Age=${Math.floor(sessions ? sessions.ttl : 0)}`;
    if (isJson) {
      sendJson(res, 200, { ok: true, username: trimmed, role, csrf_token: csrf },
        { "Set-Cookie": cookie });
    } else {
      redirect(res, "/", cookie);
    }
  }

  async function handleGet(req: IncomingMessage, res: ServerResponse,
                          path: string, url: URL): Promise<void> {
    if (path === "/login") {
      if (!authEnabled) {
        redirect(res, "/");
        return;
      }
      if (currentSession(req) !== null) {
        redirect(res, "/");
        return;
      }
      sendHtml(res, 200, renderLoginHtml());
      return;
    }
    const session = currentSession(req);
    if (session === null) {
      if (path.startsWith("/api/")) {
        record("anonymous", "-", "access.denied", "denied",
          safeLogText(`GET ${path}: authentication required`, 120));
        sendJson(res, 401, { ok: false, error: "authentication required" });
      } else {
        redirect(res, "/login");
      }
      return;
    }
    if (path === "/api/me") {
      sendJson(res, 200, {
        ok: true,
        username: session.username,
        role: session.role,
        csrf_token: session.csrf ?? "",
        auth_required: authEnabled,
      });
      return;
    }
    if (path === "/api/audit" || path === "/audit") {
      if (session.role !== "admin") {
        record(session.username, session.role, "access.denied", "denied",
          `GET ${path}: admin role required`);
        if (path === "/api/audit") {
          sendJson(res, 403, { ok: false, error: "admin role required" });
        } else {
          sendHtml(res, 403, "<!doctype html><html><body><h1>403 Forbidden</h1>"
            + "<p>Admin role required.</p></body></html>");
        }
        return;
      }
      if (path === "/api/audit") {
        const rawLimit = url.searchParams.get("limit");
        let limit = rawLimit === null ? 100 : Number.parseInt(rawLimit, 10);
        if (!Number.isFinite(limit)) {
          limit = 100;
        }
        limit = Math.max(1, Math.min(limit, 500));
        const entries = audit.read(limit);
        record(session.username, session.role, "audit.read", "success", `limit=${limit}`);
        sendJson(res, 200, { ok: true, entries, count: entries.length });
      } else {
        const entries = audit.read(200);
        record(session.username, session.role, "audit.read", "success", "html page");
        sendHtml(res, 200, renderAuditHtml(entries, {
          user: authEnabled ? session : null,
        }));
      }
      return;
    }

    const state = loadConsoleState(paths);
    if (path === "/") {
      sendHtml(res, 200, renderConsoleHtml(state, {
        user: authEnabled ? session : null,
        csrfToken: session.csrf ?? "",
      }));
    } else if (path === "/report.html") {
      sendHtml(res, 200, renderReportHtml(state));
    } else if (path === "/api/state") {
      sendJson(res, 200, state);
    } else if (path === "/api/verify") {
      const ident = state.identity;
      const reg = state.registry;
      const payload = {
        identity: ident ? ident.verification : null,
        registry: reg ? {
          summary: Object.values(reg.agents as Record<string, any>)
            .map((a) => `${a.status}(${a.epoch})`).join(", "),
        } : null,
      };
      record(session.username, session.role, "verify.run", "success",
        "identity=" + (ident ? ident.verification.status : "none"));
      sendJson(res, 200, payload);
    } else {
      sendJson(res, 404, { error: "not found" });
    }
  }

  async function handlePost(req: IncomingMessage, res: ServerResponse,
                           path: string): Promise<void> {
    if (path === "/login") {
      await handleLogin(req, res);
      return;
    }
    const session = currentSession(req);
    if (session === null) {
      record("anonymous", "-", "access.denied", "denied",
        safeLogText(`POST ${path}: authentication required`, 120));
      sendJson(res, 401, { ok: false, error: "authentication required" });
      return;
    }
    if (path === "/logout") {
      if (!authEnabled) {
        sendJson(res, 404, { ok: false, error: "not found" });
        return;
      }
      if (!csrfOk(session, req)) {
        record(session.username, session.role, "logout", "denied",
          "invalid or missing CSRF token");
        sendJson(res, 403, { ok: false, error: "invalid or missing CSRF token" });
        return;
      }
      if (sessions) {
        sessions.logout(cookieToken(req));
      }
      record(session.username, session.role, "logout", "success");
      const clear = `${SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`;
      sendJson(res, 200, { ok: true }, { "Set-Cookie": clear });
      return;
    }
    if (path !== "/api/policy") {
      sendJson(res, 404, { ok: false, error: "not found" });
      return;
    }
    if (session.role !== "admin") {
      record(session.username, session.role, "policy.save", "denied",
        "admin role required");
      sendJson(res, 403, { ok: false, error: "admin role required" });
      return;
    }
    if (!csrfOk(session, req)) {
      record(session.username, session.role, "policy.save", "denied",
        "invalid or missing CSRF token");
      sendJson(res, 403, { ok: false, error: "invalid or missing CSRF token" });
      return;
    }
    const ctype = headerValue(req, "content-type").split(";")[0].trim();
    if (ctype !== "application/json") {
      sendJson(res, 415, { ok: false, error: "Content-Type must be application/json" });
      return;
    }
    const body = await readBody(req, MAX_POLICY_BODY);
    if (!body.ok) {
      sendJson(res, body.status, { ok: false, error: "invalid body size" });
      return;
    }
    if (body.text.length === 0) {
      sendJson(res, 400, { ok: false, error: "invalid body size" });
      return;
    }
    let data: unknown;
    try {
      data = JSON.parse(body.text);
    } catch {
      record(session.username, session.role, "policy.save", "failure", "invalid JSON");
      sendJson(res, 400, { ok: false, error: "invalid JSON" });
      return;
    }
    if (!paths.policyPath) {
      sendJson(res, 400, { ok: false, error: "no policy file configured" });
      return;
    }
    const [ok, err] = savePolicy(paths.policyPath, data);
    if (ok) {
      record(session.username, session.role, "policy.save", "success",
        `path=${basename(paths.policyPath)}`);
      sendJson(res, 200, { ok: true, saved: paths.policyPath });
    } else {
      record(session.username, session.role, "policy.save", "failure",
        `validation rejected: ${err}`);
      sendJson(res, 400, { ok: false, error: err });
    }
  }

  return createServer((req, res) => {
    reqRef = req;
    const run = async (): Promise<void> => {
      const method = (req.method ?? "GET").toUpperCase();
      let url: URL;
      try {
        url = new URL(req.url ?? "/", "http://localhost");
      } catch {
        sendJson(res, 400, { ok: false, error: "bad request" });
        return;
      }
      if (method === "GET") {
        await handleGet(req, res, url.pathname, url);
      } else if (method === "POST") {
        await handlePost(req, res, url.pathname);
      } else {
        sendJson(res, 405, { ok: false, error: "method not allowed" });
      }
    };
    run().catch(() => {
      if (!res.headersSent) {
        try {
          sendJson(res, 500, { ok: false, error: "internal server error" });
        } catch {
          res.end();
        }
      } else {
        res.end();
      }
    });
  });
}
