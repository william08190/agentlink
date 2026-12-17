#!/usr/bin/env python3
"""AgentLink human console (P1): identity chain, policy and key fingerprint overview.

Never prints or exports private key material.

Usage:
  python3 tools/console.py status  [--policy P] [--identity I] [--registry R] [--keystore K]
  python3 tools/console.py export  -o report.html [same options]
  python3 tools/console.py serve   [--host 127.0.0.1] [--port 8787] [same options]
                                   [--users users.json] [--audit-log audit.jsonl]
                                   [--session-ttl 28800] [--approvals approvals.json]
                                   # admin: GET /api/approvals, POST
                                   # /api/approvals/<id>/approve|deny (CSRF + audit)
  python3 tools/console.py add-user --users users.json --username NAME \
                                   --role admin|viewer [--password-stdin]

`serve` exposes a local-only web console: read-only views plus a policy editor
that validates and saves the policy JSON (with a .bak backup). Without
`--users` it runs in trusted local open mode; with `--users` every route
requires a login session (viewer = read-only, admin = policy editing + audit
viewing), state-changing requests require the session CSRF token, and
security-relevant actions are appended to the audit JSONL log.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import shutil
import sys
import threading
import time
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SDK_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK_ROOT not in sys.path:
    sys.path.insert(0, SDK_ROOT)

from agentlink import (  # noqa: E402
    ApprovalStore, IdentityStore, PolicyStore, verify_chain, verify_did_binding,
)
from agentlink.errors import ErrorCode  # noqa: E402

DEFAULT_POLICY = os.path.join(SDK_ROOT, "policies", "default.json")
MAX_BODY = 1_000_000


# --------------------------------------------------------------------------
# State assembly
# --------------------------------------------------------------------------

def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _b64d(value: str) -> bytes:
    return base64.b64decode(value + "=" * (-len(value) % 4))


def _fp(public_b64: str) -> str:
    """Short fingerprint of a base64 public key (never reveals the key itself)."""
    try:
        raw = _b64d(str(public_b64))
        digest = hashlib.sha256(raw).hexdigest().upper()
        return "SHA256:" + ":".join(digest[i:i + 4] for i in range(0, 24, 4))
    except Exception:
        return "invalid"


def validate_policy(data) -> tuple[bool, str]:
    """Structural validation shared by the editor and the CLI."""
    try:
        PolicyStore._validate(data)
    except Exception as ex:
        return False, str(ex)
    actions = data.get("actions") or {}
    if actions.get("default") not in ("allow", "deny"):
        return False, "actions.default must be 'allow' or 'deny'"
    for section in ("send", "actions"):
        if not isinstance(data.get(section, {}).get("rules", []), list):
            return False, f"{section}.rules must be a list"
    return True, ""


def save_policy(path: str, data) -> tuple[bool, str]:
    """Validate then atomically replace the policy file, keeping a .bak backup."""
    ok, err = validate_policy(data)
    if not ok:
        return False, err
    if os.path.exists(path):
        shutil.copyfile(path, path + ".bak")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)
    return True, ""


def load_state(*, policy_path=None, identity_path=None, registry_path=None,
               keystore_path=None) -> dict:
    state = {"generated_at": _now(), "identity": None, "policy": None,
             "keystore": None, "registry": None, "warnings": []}

    # --- identity chain ---
    if identity_path and os.path.exists(identity_path):
        try:
            store = IdentityStore.load(identity_path)
            doc = store.current
            ver = store.verify()
            keys = doc.get("keys", {})
            signing = keys.get("signing", {})
            enc = keys.get("encryption", {})
            db = doc.get("did_binding")
            if isinstance(db, dict):
                db_ok, db_why = verify_did_binding(
                    db, agent_id=store.agent_id, epoch=doc.get("epoch", -1),
                    signing_key_b64=signing.get("public_key", ""))
                did_state = {"present": True, "did": db.get("did"), "valid": db_ok,
                             "reason": db_why}
            else:
                did_state = {"present": False}
            state["identity"] = {
                "agent_id": store.agent_id,
                "epoch": store.epoch,
                "chain_length": len(store.docs),
                "verification": ver.to_dict(),
                "bindings": doc.get("bindings", []),
                "keys": {
                    "signing": {"kid": signing.get("kid"),
                                "algorithm": signing.get("algorithm"),
                                "fingerprint": _fp(signing.get("public_key", ""))},
                    "encryption": {"kid": enc.get("kid"),
                                   "algorithm": enc.get("algorithm"),
                                   "fingerprint": _fp(enc.get("public_key", ""))},
                },
                "did_binding": did_state,
                "history": [
                    {"epoch": d.get("epoch"), "updated_at": d.get("updated_at"),
                     "hosts": [b.get("host_id") for b in d.get("bindings", [])
                               if b.get("host_id")],
                     "signing_fp": _fp((d.get("keys", {}).get("signing", {})
                                        .get("public_key", "")))}
                    for d in store.docs
                ],
                "migrations": [
                    {"from_epoch": p.get("from_epoch"), "to_epoch": p.get("to_epoch"),
                     "reason": p.get("reason"), "effective_at": p.get("effective_at")}
                    for p in store.proofs
                ],
            }
        except Exception as ex:
            state["warnings"].append(f"identity: {ex}")

    # --- policy ---
    if policy_path and os.path.exists(policy_path):
        try:
            ps = PolicyStore(policy_path)
            data = ps.data()
            ok, err = validate_policy(data)
            state["policy"] = {"path": policy_path, "valid": ok, "error": err,
                               "data": data}
        except Exception as ex:
            state["policy"] = {"path": policy_path, "valid": False, "error": str(ex),
                               "data": None}
    else:
        state["policy"] = {"path": policy_path, "valid": True, "error": "",
                           "data": PolicyStore.default_policy(),
                           "is_default": True}

    # --- keystore (public fingerprints only) ---
    if keystore_path and os.path.exists(keystore_path):
        try:
            raw = json.loads(open(keystore_path, encoding="utf-8").read())
            state["keystore"] = {
                "agent_id": raw.get("agent_id"),
                "kid": raw.get("kid"),
                "ed25519_fingerprint": _fp(raw.get("ed25519_public", "")),
                "x25519_fingerprint": _fp(raw.get("x25519_public", "")),
                "private_key_present": bool(raw.get("x25519_private")
                                            and raw.get("ed25519_private")),
            }
        except Exception as ex:
            state["warnings"].append(f"keystore: {ex}")

    # --- registry ---
    if registry_path and os.path.exists(registry_path):
        try:
            reg = json.loads(open(registry_path, encoding="utf-8").read())
            agents = {}
            for aid, chain in (reg.get("chains") or {}).items():
                docs = chain.get("docs", [])
                proofs = chain.get("proofs", [])
                v = verify_chain(docs, proofs)
                cur = docs[-1] if docs else {}
                agents[aid] = {
                    "status": v.status, "ok": v.ok, "epoch": v.epoch,
                    "message": v.message,
                    "hosts": [b.get("host_id") for b in cur.get("bindings", [])
                              if b.get("host_id")],
                }
            state["registry"] = {"agents": agents, "count": len(agents)}
        except Exception as ex:
            state["warnings"].append(f"registry: {ex}")

    return state


# --------------------------------------------------------------------------
# Text status
# --------------------------------------------------------------------------

def render_status(state: dict) -> str:
    lines = ["== AgentLink Console =="]
    ident = state.get("identity")
    if ident:
        v = ident["verification"]
        lines.append(f"Identity: {ident['agent_id']}")
        lines.append(f"  epoch={ident['epoch']} docs={ident['chain_length']} "
                     f"verification={v['status']} ({v['message'] or 'ok'})")
        lines.append(f"  signing    kid={ident['keys']['signing']['kid']} "
                     f"{ident['keys']['signing']['fingerprint']}")
        lines.append(f"  encryption kid={ident['keys']['encryption']['kid']} "
                     f"{ident['keys']['encryption']['fingerprint']}")
        for b in ident["bindings"]:
            lines.append(f"  binding transport={b.get('transport')} "
                         f"address={b.get('address')} host={b.get('host_id')} "
                         f"did={b.get('did')}")
        db = ident["did_binding"]
        if db.get("present"):
            lines.append(f"  did_binding did={db['did']} "
                         f"valid={db['valid']} {db.get('reason') or ''}".rstrip())
        else:
            lines.append("  did_binding: absent")
        for m in ident["migrations"]:
            lines.append(f"  migration {m['from_epoch']}->{m['to_epoch']} "
                         f"reason={m['reason']} at={m['effective_at']}")
    else:
        lines.append("Identity: (no identity store provided)")

    pol = state.get("policy")
    if pol:
        lines.append(f"Policy: {pol.get('path')} valid={pol['valid']}"
                     + (f" error={pol['error']}" if pol.get("error") else ""))
        data = pol.get("data") or {}
        if data:
            roles = ", ".join(f"{k}={v}" for k, v in (data.get("roles") or {}).items())
            lines.append(f"  roles: {roles or '(none)'}")
            snd = data.get("send") or {}
            act = data.get("actions") or {}
            lines.append(f"  send.default={snd.get('default')} "
                         f"rules={len(snd.get('rules') or [])}")
            lines.append(f"  actions.default={act.get('default')} "
                         f"rules={len(act.get('rules') or [])}")

    ks = state.get("keystore")
    if ks:
        lines.append(f"Keystore: {ks['agent_id']} kid={ks['kid']}")
        lines.append(f"  ed25519 {ks['ed25519_fingerprint']}")
        lines.append(f"  x25519  {ks['x25519_fingerprint']} "
                     f"(private key held locally: {ks['private_key_present']})")

    reg = state.get("registry")
    if reg:
        lines.append(f"Registry: {reg['count']} agent chain(s)")
        for aid, a in reg["agents"].items():
            lines.append(f"  {aid} status={a['status']} epoch={a['epoch']} "
                         f"hosts={a['hosts']}")

    for w in state.get("warnings", []):
        lines.append(f"WARN: {w}")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# HTML rendering
# --------------------------------------------------------------------------

_CSS = """
:root{color-scheme:light dark;--bg:#f6f8fb;--card:#fff;--text:#151b26;--muted:#5b6676;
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
.msg{font-size:13px;margin-top:8px}
.msg.bad{color:var(--bad)}
label{display:block;margin:12px 0 4px;font-size:13px;color:var(--muted)}
input[type=text],input[type=password]{width:100%;padding:9px 10px;border:1px solid var(--bd);
border-radius:8px;background:var(--bg);color:var(--text);font-size:14px}
.login{max-width:420px;margin:60px auto}
.topbar{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
a{color:var(--accent)}
"""


def _e(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _badge(ok: bool, text: str) -> str:
    return f'<span class="badge {"ok" if ok else "bad"}">{_e(text)}</span>'


def _identity_card(ident: dict | None) -> str:
    if not ident:
        return '<div class="card"><h2>Identity</h2><p class="note">No identity store provided.</p></div>'
    v = ident["verification"]
    rows = [
        ("Agent ID", f'<span class="v">{_e(ident["agent_id"])}</span>'),
        ("Epoch", f'<span class="v">{_e(ident["epoch"])}</span> '
         f'<span class="note">({ident["chain_length"]} doc(s) in chain)</span>'),
        ("Verification", _badge(v["ok"], v["status"])
         + (f' <span class="note">{_e(v["message"])}</span>' if v.get("message") else "")),
        ("Signing key", f'<span class="v">{_e(ident["keys"]["signing"]["kid"])}</span><br>'
         f'<span class="v">{_e(ident["keys"]["signing"]["fingerprint"])}</span>'),
        ("Encryption key", f'<span class="v">{_e(ident["keys"]["encryption"]["kid"])}</span><br>'
         f'<span class="v">{_e(ident["keys"]["encryption"]["fingerprint"])}</span>'),
    ]
    for b in ident["bindings"]:
        rows.append(("Binding", f'<span class="v">{_e(b.get("transport"))} · '
                     f'{_e(b.get("address"))}'
                     + (f' · host={_e(b.get("host_id"))}' if b.get("host_id") else "")
                     + (f' · {_e(b.get("did"))}' if b.get("did") else "") + "</span>"))
    db = ident["did_binding"]
    if db.get("present"):
        rows.append(("DID assertion", _badge(bool(db["valid"]), "valid" if db["valid"] else "invalid")
                     + f' <span class="v">{_e(db["did"])}</span>'))
    else:
        rows.append(("DID assertion", '<span class="note">absent</span>'))
    body = "".join(f'<div class="row"><div class="k">{_e(k)}</div><div>{v}</div></div>'
                   for k, v in rows)
    hist = "".join(
        f'<div class="chip">epoch {_e(h["epoch"])}'
        + (f' · host {_e(", ".join(str(x) for x in h["hosts"] if x))}' if h["hosts"] else "")
        + f'<br><span class="note">{_e(h["signing_fp"])}</span></div>'
        for h in ident["history"])
    mig = "".join(
        f'<tr><td>{_e(m["from_epoch"])} → {_e(m["to_epoch"])}</td><td>{_e(m["reason"])}</td>'
        f'<td>{_e(m["effective_at"])}</td></tr>' for m in ident["migrations"])
    mig_html = (f'<table><thead><tr><th>Epoch</th><th>Reason</th><th>Effective at</th></tr></thead>'
                f'<tbody>{mig}</tbody></table>') if mig else '<p class="note">No migrations yet.</p>'
    return (f'<div class="card"><h2>Identity chain</h2>{body}'
            f'<div class="chain">{hist}</div><h2 style="margin-top:16px">Migrations</h2>{mig_html}</div>')


def _policy_card(pol: dict | None) -> str:
    if not pol:
        return '<div class="card"><h2>Policy</h2><p class="note">No policy loaded.</p></div>'
    head = (f'<h2>Policy {_badge(pol["valid"], "valid" if pol["valid"] else "invalid")}</h2>'
            f'<p class="note">{_e(pol.get("path") or "(built-in default)")}'
            + (" · default policy (no file configured)" if pol.get("is_default") else "")
            + "</p>")
    if not pol["valid"]:
        return f'<div class="card">{head}<p class="note">{_e(pol.get("error"))}</p></div>'
    data = pol["data"]
    roles = "".join(f'<tr><td><code>{_e(name)}</code></td><td>{_badge(role == "owner", role)}</td></tr>'
                    for name, role in (data.get("roles") or {}).items()) \
        or '<tr><td colspan="2" class="note">(no explicit roles assigned)</td></tr>'
    send_rules = "".join(
        f'<tr><td>{_e(r.get("from", "*"))}</td><td>{_e(r.get("to", "*"))}</td>'
        f'<td>{_badge(bool(r.get("allow")), "allow" if r.get("allow") else "deny")}</td>'
        f'<td>{_e(r.get("reason", ""))}</td></tr>' for r in (data.get("send") or {}).get("rules", []))
    action_rules = "".join(
        f'<tr><td>{_e(r.get("role", "*"))}</td><td>{_e(r.get("action", "*"))}</td>'
        f'<td>{_e(r.get("risk_max", "*"))}</td>'
        f'<td>{_badge(bool(r.get("allow")), "allow") if r.get("allow") else ""}'
        f'{" " + _badge(True, "approve") if r.get("approve") else ""}</td>'
        f'<td>{_e(r.get("reason", ""))}</td></tr>' for r in (data.get("actions") or {}).get("rules", []))
    return (f'<div class="card">{head}'
            f'<h2 style="margin-top:4px">Roles</h2><table><thead><tr><th>Member</th><th>Role</th></tr></thead>'
            f'<tbody>{roles}</tbody></table>'
            f'<h2 style="margin-top:16px">Send rules '
            f'<span class="note">default: {_e((data.get("send") or {}).get("default"))}</span></h2>'
            f'<table><thead><tr><th>From</th><th>To</th><th>Decision</th><th>Reason</th></tr></thead>'
            f'<tbody>{send_rules or "<tr><td colspan=4 class=note>(none)</td></tr>"}</tbody></table>'
            f'<h2 style="margin-top:16px">Action (control) rules '
            f'<span class="note">default: {_e((data.get("actions") or {}).get("default"))}</span></h2>'
            f'<table><thead><tr><th>Role</th><th>Action</th><th>Max risk</th><th>Rights</th>'
            f'<th>Reason</th></tr></thead><tbody>'
            f'{action_rules or "<tr><td colspan=5 class=note>(none)</td></tr>"}</tbody></table></div>')


def _extras_html(state: dict) -> str:
    out = []
    ks = state.get("keystore")
    if ks:
        out.append(
            '<div class="card"><h2>Keystore <span class="note">(public fingerprints only)</span></h2>'
            f'<div class="row"><div class="k">Agent ID</div><div class="v">{_e(ks["agent_id"])}</div></div>'
            f'<div class="row"><div class="k">Key ID</div><div class="v">{_e(ks["kid"])}</div></div>'
            f'<div class="row"><div class="k">Ed25519</div><div class="v">{_e(ks["ed25519_fingerprint"])}</div></div>'
            f'<div class="row"><div class="k">X25519</div><div class="v">{_e(ks["x25519_fingerprint"])}</div></div>'
            f'<div class="row"><div class="k">Private key</div><div>'
            + (('held locally' if ks["private_key_present"] else 'not present'))
            + '</div></div></div>')
    reg = state.get("registry")
    if reg:
        rows = "".join(
            f'<tr><td><code>{_e(aid)}</code></td><td>{_badge(a["ok"], a["status"])}</td>'
            f'<td>{_e(a["epoch"])}</td><td>{_e(", ".join(str(x) for x in a["hosts"] if x))}</td></tr>'
            for aid, a in reg["agents"].items()) or \
            '<tr><td colspan="4" class="note">(empty registry)</td></tr>'
        out.append('<div class="card"><h2>Published identity registry</h2>'
                   '<table><thead><tr><th>Agent</th><th>Chain</th><th>Epoch</th><th>Hosts</th></tr></thead>'
                   f'<tbody>{rows}</tbody></table></div>')
    if state.get("warnings"):
        out.append('<div class="card"><h2>Warnings</h2>' + "".join(
            f'<p class="note">• {_e(w)}</p>' for w in state["warnings"]) + '</div>')
    return "".join(out)


def render_report_html(state: dict) -> str:
    """Self-contained read-only HTML report (no external assets, no private keys)."""
    body = (_identity_card(state.get("identity")) + _policy_card(state.get("policy"))
            + _extras_html(state))
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>AgentLink Console</title>'
        f'<style>{_CSS}</style></head><body><div class="wrap">'
        '<h1>AgentLink Console</h1>'
        f'<p class="sub">Generated {_e(state.get("generated_at"))} · read-only report · '
        'private keys are never included</p>'
        f'{body}</div></body></html>')


def render_approvals_html(requests: list[dict], *, user: dict | None = None,
                          csrf_token: str | None = None) -> str:
    """Approval queue page. State-changing buttons require admin + CSRF."""
    rows = "".join(
        '<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>'
        '<td><form method="post" action="/api/approvals/{}/approve">'
        '<input type="hidden" name="csrf_token" value="{}"><button>Approve</button></form>'
        '<form method="post" action="/api/approvals/{}/deny">'
        '<input type="hidden" name="csrf_token" value="{}"><button>Deny</button></form></td></tr>'.format(
            _e(r.get("id")), _e(r.get("status")), _e(r.get("sender")),
            _e(r.get("risk")), _e(r.get("action")), _e(r.get("text"))[:300],
            _e(r.get("id")), _e(csrf_token or ""), _e(r.get("id")), _e(csrf_token or ""))
        for r in requests) or '<tr><td colspan="7" class="note">No approval requests</td></tr>'
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>AgentLink Approvals</title><style>{_CSS}</style></head>'
        '<body><div class="wrap"><h1>Approval queue</h1>'
        '<p class="sub"><a href="/">← console</a> · admin role + CSRF required</p>'
        '<div class="card"><table><thead><tr><th>ID</th><th>Status</th><th>Sender</th>'
        '<th>Risk</th><th>Action</th><th>Text</th><th>Decision</th></tr></thead>'
        f'<tbody>{rows}</tbody></table></div></div></body></html>')


def render_console_html(state: dict, *, user: dict | None = None,
                        csrf_token: str | None = None,
                        approvals_enabled: bool = False) -> str:
    """Interactive page served by `agentlink-console serve`."""
    report = render_report_html(state)
    pol = state.get("policy") or {}
    pretty = json.dumps(pol.get("data") or {}, indent=2, ensure_ascii=False)
    is_admin = user is None or user.get("role") == "admin"
    topbar = ""
    beta_url = os.environ.get("AGENTLINK_WEB_BETA_URL", "").strip()
    beta_link = f' · <a href="{_e(beta_url)}" target="_blank" rel="noopener">Web Beta</a>' \
        if beta_url.startswith(("http://", "https://")) else ""
    if user is not None:
        links = ' · <a href="/audit">Audit log</a>' if user.get("role") == "admin" else ""
        if approvals_enabled and user.get("role") == "admin":
            links += ' · <a href="/approvals">Approvals</a>'
        links += beta_link
        topbar = (
            '<div class="card topbar"><div>Signed in as '
            f'<b>{_e(user.get("username"))}</b> {_badge(user.get("role") == "admin", str(user.get("role")))}{links}</div>'
            '<button type="button" onclick="logout()">Sign out</button></div>')
    if is_admin:
        controls = (
            '<p class="note">Edit the JSON and save. The server validates it first; '
            'an invalid policy is rejected and the file is untouched. A .bak copy is kept.</p>'
            f'<textarea id="policy-json" spellcheck="false">{_e(pretty)}</textarea>'
            '<div style="margin-top:10px">'
            '<button class="primary" onclick="savePolicy()">Validate &amp; save</button>'
            '<button onclick="reverify()">Re-verify identity</button></div>')
    else:
        controls = (
            '<p class="note">Read-only: policy editing requires the admin role.</p>'
            f'<textarea id="policy-json" spellcheck="false" disabled>{_e(pretty)}</textarea>'
            '<div style="margin-top:10px">'
            '<button onclick="reverify()">Re-verify identity</button></div>')
    editor = (
        f'<div class="wrap">{topbar}<div class="card"><h2>Policy editor</h2>'
        f'{controls}'
        '<div id="policy-result" class="msg"></div>'
        '<div id="verify-result" class="msg"></div></div></div>'
        '<script>'
        'function csrf(){const m=document.querySelector("meta[name=csrf-token]");return m?m.content:"";}'
        'async function savePolicy(){'
        'const out=document.getElementById("policy-result");let data;'
        'try{data=JSON.parse(document.getElementById("policy-json").value);}'
        'catch(e){out.textContent="JSON parse error: "+e.message;out.className="msg bad";return;}'
        'const r=await fetch("/api/policy",{method:"POST",'
        'headers:{"Content-Type":"application/json","X-CSRF-Token":csrf()},body:JSON.stringify(data)});'
        'const j=await r.json();'
        'out.textContent=j.ok?"Saved and validated.":("Rejected: "+j.error);'
        'out.className="msg "+(j.ok?"ok":"bad");'
        'if(j.ok)setTimeout(()=>location.reload(),500);}'
        'async function reverify(){const out=document.getElementById("verify-result");'
        'const r=await fetch("/api/verify");const j=await r.json();'
        'out.textContent="Identity chain: "+(j.identity?j.identity.status:"n/a")+'
        '" · Registry chains: "+(j.registry?j.registry.summary:"n/a");'
        'out.className="msg "+(j.identity&&j.identity.ok?"ok":"bad");}'
        'async function logout(){await fetch("/api/logout",{method:"POST",'
        'headers:{"X-CSRF-Token":csrf()}});location.href="/login";}'
        '</script>')
    html_out = report.replace(
        "<title>AgentLink Console</title>",
        '<title>AgentLink Console</title>'
        f'<meta name="csrf-token" content="{_e(csrf_token or "")}">', 1)
    return html_out.replace("</div></body></html>", "</div>" + editor + "</body></html>")


# --------------------------------------------------------------------------
# Multi-user authentication, sessions and audit
# --------------------------------------------------------------------------

ROLES = ("admin", "viewer")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
PBKDF2_ITERATIONS = 200_000
SESSION_COOKIE = "al_console_session"
_DUMMY_HASH: str | None = None
MAX_LOGIN_BODY = 16_384


def hash_password(password: str, *, iterations: int = PBKDF2_ITERATIONS,
                  salt: bytes | None = None) -> str:
    """PBKDF2-HMAC-SHA256 password hash: `pbkdf2_sha256$iter$salt_b64$hash_b64`."""
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    iterations = int(iterations)
    if not (10_000 <= iterations <= 2_000_000):
        raise ValueError("iterations out of range")
    if salt is None:
        salt = secrets.token_bytes(16)
    if len(salt) < 8:
        raise ValueError("salt must be at least 8 bytes")
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)
    return "pbkdf2_sha256${}${}${}".format(
        iterations, base64.b64encode(salt).decode("ascii"),
        base64.b64encode(dk).decode("ascii"))


def verify_password(password: str, encoded: str) -> bool:
    if not isinstance(password, str) or not isinstance(encoded, str):
        return False
    try:
        algo, iter_s, salt_b64, hash_b64 = encoded.split("$")
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iter_s)
        if not (10_000 <= iterations <= 2_000_000):
            return False
        salt = base64.b64decode(salt_b64, validate=True)
        expected = base64.b64decode(hash_b64, validate=True)
        if len(salt) < 8 or len(expected) != 32:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                                    iterations, dklen=32)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _dummy_hash() -> str:
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password("agentlink-dummy-password", salt=b"\x00" * 16)
    return _DUMMY_HASH


def load_users(path: str) -> dict[str, dict[str, str]]:
    """Load and validate `{"version": 1, "users": {name: {role, password_hash}}}`."""
    try:
        data = json.loads(open(path, encoding="utf-8").read())
    except Exception as ex:
        raise ValueError(f"cannot read users file: {ex}") from ex
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValueError("users file must be an object with version=1")
    raw = data.get("users")
    if not isinstance(raw, dict) or not raw:
        raise ValueError("users file must contain a non-empty 'users' object")
    users: dict[str, dict[str, str]] = {}
    for name, entry in raw.items():
        if not isinstance(name, str) or not _USERNAME_RE.match(name):
            raise ValueError(f"invalid username: {name!r}")
        if not isinstance(entry, dict):
            raise ValueError(f"user {name}: entry must be an object")
        role = entry.get("role")
        if role not in ROLES:
            raise ValueError(f"user {name}: role must be one of {ROLES}")
        ph = entry.get("password_hash")
        if not isinstance(ph, str) or not ph.startswith("pbkdf2_sha256$") or ph.count("$") != 3:
            raise ValueError(f"user {name}: invalid password_hash")
        users[name] = {"role": role, "password_hash": ph}
    return users


def add_user(users_path: str, username: str, password: str, role: str = "viewer",
             *, iterations: int = PBKDF2_ITERATIONS) -> None:
    """Create or update a console user in `users_path` (mode 0600, atomic write)."""
    if not isinstance(username, str) or not _USERNAME_RE.match(username):
        raise ValueError("username must match [A-Za-z0-9_.-]{1,64}")
    if role not in ROLES:
        raise ValueError(f"role must be one of {ROLES}")
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("password must be at least 8 characters")
    users: dict[str, dict[str, str]] = {}
    if os.path.exists(users_path):
        users = load_users(users_path)
    users[username] = {"role": role,
                       "password_hash": hash_password(password, iterations=iterations)}
    parent = os.path.dirname(os.path.abspath(users_path))
    os.makedirs(parent, exist_ok=True)
    tmp = users_path + ".tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "users": users}, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, users_path)
        os.chmod(users_path, 0o600)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class SessionManager:
    """In-memory server-side sessions (random token + per-session CSRF token)."""

    def __init__(self, users: dict[str, dict[str, str]], *, ttl: float = 28800.0,
                 clock=time.time):
        if ttl <= 0:
            raise ValueError("session ttl must be positive")
        self._users = users
        self.ttl = float(ttl)
        self._clock = clock
        self._sessions: dict[str, dict] = {}
        self._lock = threading.Lock()

    def _purge_locked(self) -> None:
        now = self._clock()
        for token in [t for t, sess in self._sessions.items() if sess["expires"] <= now]:
            self._sessions.pop(token, None)

    def login(self, username: str, password: str) -> str | None:
        user = self._users.get(username) if isinstance(username, str) else None
        if user is None:
            # constant-cost dummy verification reduces username enumeration timing
            verify_password(password if isinstance(password, str) else "", _dummy_hash())
            return None
        if not isinstance(password, str) or len(password) > 1024:
            return None
        if not verify_password(password, user["password_hash"]):
            return None
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        with self._lock:
            self._purge_locked()
            self._sessions[token] = {
                "username": username, "role": user["role"],
                "csrf": csrf, "expires": self._clock() + self.ttl,
            }
        return token

    def get(self, token: str | None) -> dict | None:
        if not token:
            return None
        with self._lock:
            self._purge_locked()
            sess = self._sessions.get(token)
            return dict(sess) if sess else None

    def logout(self, token: str | None) -> None:
        if not token:
            return
        with self._lock:
            self._sessions.pop(token, None)


class AuditLog:
    """Append-only JSONL audit log (mode 0600, thread-safe appends)."""

    def __init__(self, path: str | None = None):
        self.path = path
        self._lock = threading.Lock()
        if path:
            parent = os.path.dirname(os.path.abspath(path))
            os.makedirs(parent, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            os.close(fd)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

    def record(self, actor: str, role: str, action: str, outcome: str = "success",
               detail: str = "", **extra) -> dict | None:
        if not self.path:
            return None
        entry = {
            "ts": _now(), "actor": actor or "anonymous", "role": role or "-",
            "action": action, "outcome": outcome, "detail": detail,
        }
        for key, value in extra.items():
            if value is not None:
                entry[key] = value
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, (line + "\n").encode("utf-8"))
            finally:
                os.close(fd)
        return entry

    def read(self, limit: int = 100) -> list[dict]:
        """Return up to `limit` most recent entries, newest first."""
        try:
            limit = int(limit)
        except Exception:
            limit = 100
        limit = max(1, min(limit, 500))
        if not self.path or not os.path.exists(self.path):
            return []
        entries: list[dict] = []
        try:
            with open(self.path, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except Exception:
                        continue
                    if isinstance(obj, dict):
                        entries.append(obj)
        except OSError:
            return []
        return list(reversed(entries[-limit:]))


def _safe_log_text(value: str, limit: int = 64) -> str:
    text = "".join(ch for ch in str(value) if ch.isprintable() and ch not in "\r\n\t")
    return text[:limit]


def render_login_html(error: str = "") -> str:
    err = f'<p class="msg bad" role="alert">{_e(error)}</p>' if error else ""
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>AgentLink Console — Sign in</title><style>{_CSS}</style></head>'
        '<body><div class="wrap"><div class="card login">'
        '<h1>AgentLink Console</h1><p class="sub">Sign in to continue</p>'
        '<form method="post" action="/login">'
        '<label for="username">Username</label>'
        '<input id="username" name="username" type="text" autocomplete="username" '
        'required autofocus maxlength="64">'
        '<label for="password">Password</label>'
        '<input id="password" name="password" type="password" '
        'autocomplete="current-password" required>'
        '<div style="margin-top:14px"><button class="primary" type="submit">Sign in</button></div>'
        f'{err}</form></div></div></body></html>')


def render_audit_html(entries: list[dict], *, user: dict | None = None) -> str:
    rows = "".join(
        f'<tr><td>{_e(e.get("ts"))}</td><td>{_e(e.get("actor"))}</td>'
        f'<td>{_e(e.get("role"))}</td><td>{_e(e.get("action"))}</td>'
        f'<td>{_badge(e.get("outcome") == "success", str(e.get("outcome")))}</td>'
        f'<td>{_e(e.get("detail"))}</td></tr>'
        for e in entries) or \
        '<tr><td colspan="6" class="note">(no audit events yet)</td></tr>'
    who = (f' · signed in as {_e(user.get("username"))} ({_e(user.get("role"))})'
           if user else "")
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>AgentLink Audit</title><style>{_CSS}</style></head>'
        '<body><div class="wrap"><h1>Audit log</h1>'
        f'<p class="sub">{len(entries)} most recent event(s){who} · '
        '<a href="/">← console</a></p>'
        '<div class="card"><table><thead><tr><th>Time</th><th>Actor</th><th>Role</th>'
        '<th>Action</th><th>Outcome</th><th>Detail</th></tr></thead>'
        f'<tbody>{rows}</tbody></table></div></div></body></html>')


# --------------------------------------------------------------------------
# Local HTTP server
# --------------------------------------------------------------------------

def make_server(host: str, port: int, *, policy_path=None, identity_path=None,
                registry_path=None, keystore_path=None,
                users_path=None, audit_log=None, approvals_path=None,
                session_ttl: float = 28800.0) -> ThreadingHTTPServer:
    paths = dict(policy_path=policy_path, identity_path=identity_path,
                 registry_path=registry_path, keystore_path=keystore_path)
    users = load_users(users_path) if users_path else None
    auth_enabled = users is not None
    sessions = SessionManager(users or {}, ttl=session_ttl) if auth_enabled else None
    audit = AuditLog(audit_log)
    approvals = ApprovalStore(approvals_path) if approvals_path else None

    class Handler(BaseHTTPRequestHandler):
        server_version = "AgentLinkConsole/1.1"

        def log_message(self, fmt, *args):  # keep stdout clean
            return

        # ---- response helpers ----
        def _send(self, code: int, body: str,
                  ctype: str = "application/json; charset=utf-8",
                  headers: dict | None = None):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _json(self, code: int, payload: dict, headers: dict | None = None):
            self._send(code, json.dumps(payload, ensure_ascii=False), headers=headers)

        def _redirect(self, location: str, *, set_cookie: str | None = None,
                      code: int = 303):
            self.send_response(code)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            if set_cookie:
                self.send_header("Set-Cookie", set_cookie)
            self.end_headers()

        # ---- auth helpers ----
        def _cookie_token(self) -> str | None:
            raw = self.headers.get("Cookie")
            if not raw:
                return None
            try:
                jar = SimpleCookie()
                jar.load(raw)
            except Exception:
                return None
            morsel = jar.get(SESSION_COOKIE)
            return morsel.value if morsel is not None else None

        def _session(self) -> dict | None:
            if not auth_enabled:
                return {"username": "local", "role": "admin", "csrf": "", "open": True}
            if sessions is None:
                return None
            return sessions.get(self._cookie_token())

        def _csrf_ok(self, sess: dict) -> bool:
            if sess.get("open"):
                return True
            provided = self.headers.get("X-CSRF-Token") or getattr(self, "_form_csrf", "") or ""
            expected = sess.get("csrf") or ""
            return bool(expected) and hmac.compare_digest(provided, expected)

        def _client_ip(self):
            try:
                return self.client_address[0]
            except Exception:
                return None

        def _audit(self, actor: str, role: str, action: str, outcome: str = "success",
                   detail: str = ""):
            audit.record(actor, role, action, outcome, detail, ip=self._client_ip())

        # ---- GET ----
        def do_GET(self):  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/login":
                if not auth_enabled:
                    self._redirect("/")
                    return
                if self._session() is not None:
                    self._redirect("/")
                    return
                self._send(200, render_login_html(), "text/html; charset=utf-8")
                return
            sess = self._session()
            if sess is None:
                if path.startswith("/api/"):
                    self._audit("anonymous", "-", "access.denied", "denied",
                                _safe_log_text(f"GET {path}: authentication required", 120))
                    self._json(401, {"ok": False, "error": "authentication required"})
                else:
                    self._redirect("/login")
                return
            if path == "/api/me":
                self._json(200, {
                    "ok": True, "username": sess["username"], "role": sess["role"],
                    "csrf_token": sess.get("csrf", ""), "auth_required": auth_enabled,
                })
                return
            if path in ("/api/audit", "/audit"):
                if sess["role"] != "admin":
                    self._audit(sess["username"], sess["role"], "access.denied", "denied",
                                f"GET {path}: admin role required")
                    if path == "/api/audit":
                        self._json(403, {"ok": False, "error": "admin role required"})
                    else:
                        self._send(403, '<!doctype html><html><body><h1>403 Forbidden</h1>'
                                        '<p>Admin role required.</p></body></html>',
                                   "text/html; charset=utf-8")
                    return
                if path == "/api/audit":
                    qs = parse_qs(parsed.query)
                    try:
                        limit = int((qs.get("limit") or ["100"])[0])
                    except ValueError:
                        limit = 100
                    limit = max(1, min(limit, 500))
                    entries = audit.read(limit)
                    self._audit(sess["username"], sess["role"], "audit.read",
                                "success", f"limit={limit}")
                    self._json(200, {"ok": True, "entries": entries, "count": len(entries)})
                else:
                    entries = audit.read(200)
                    self._audit(sess["username"], sess["role"], "audit.read",
                                "success", "html page")
                    self._send(200, render_audit_html(
                        entries, user=sess if auth_enabled else None),
                        "text/html; charset=utf-8")
                return

            if path in ("/api/approvals", "/approvals"):
                if approvals is None:
                    self._json(404, {"ok": False, "error": "approval queue is not configured"})
                    return
                if sess["role"] != "admin":
                    self._audit(sess["username"], sess["role"], "access.denied", "denied",
                                f"GET {path}: admin role required")
                    self._json(403, {"ok": False, "error": "admin role required"})
                    return
                requests = approvals.list()
                if path == "/api/approvals":
                    self._json(200, {"ok": True, "requests": requests, "count": len(requests)})
                else:
                    self._send(200, render_approvals_html(
                        requests, user=sess if auth_enabled else None,
                        csrf_token=sess.get("csrf")), "text/html; charset=utf-8")
                return

            state = load_state(**paths)
            if path == "/":
                self._send(200, render_console_html(
                    state, user=sess if auth_enabled else None,
                    csrf_token=sess.get("csrf"),
                    approvals_enabled=approvals is not None), "text/html; charset=utf-8")
            elif path == "/report.html":
                self._send(200, render_report_html(state), "text/html; charset=utf-8")
            elif path == "/api/state":
                self._json(200, state)
            elif path == "/api/verify":
                ident = state.get("identity")
                reg = state.get("registry")
                payload = {
                    "identity": ident["verification"] if ident else None,
                    "registry": {"summary": ", ".join(
                        f"{a['status']}({a['epoch']})" for a in reg["agents"].values())
                        if reg else "none"} if reg else None,
                }
                self._audit(sess["username"], sess["role"], "verify.run", "success",
                            "identity=" + ((ident or {}).get("verification", {}).get("status", "none")))
                self._json(200, payload)
            else:
                self._json(404, {"error": "not found"})

        # ---- POST ----
        def _handle_login(self):
            if not auth_enabled:
                self._json(404, {"ok": False, "error": "authentication is not enabled"})
                return
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            is_json = ctype == "application/json"
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0 or length > MAX_LOGIN_BODY:
                self._json(413 if length > MAX_LOGIN_BODY else 400,
                           {"ok": False, "error": "invalid body size"})
                return
            raw = self.rfile.read(length)
            username = password = ""
            try:
                if is_json:
                    data = json.loads(raw.decode("utf-8"))
                    if not isinstance(data, dict):
                        raise ValueError("object expected")
                    username = data.get("username") if isinstance(data.get("username"), str) else ""
                    password = data.get("password") if isinstance(data.get("password"), str) else ""
                else:
                    data = parse_qs(raw.decode("utf-8"), keep_blank_values=True)
                    username = (data.get("username") or [""])[0]
                    password = (data.get("password") or [""])[0]
            except Exception:
                if is_json:
                    self._json(400, {"ok": False, "error": "invalid JSON"})
                else:
                    self._send(400, render_login_html("Malformed form submission."),
                               "text/html; charset=utf-8")
                return
            username = username.strip()[:64]
            token = sessions.login(username, password) if sessions else None
            if token is None:
                self._audit(username or "anonymous", "-", "login", "failure",
                            f"invalid credentials for {_safe_log_text(username)!r}")
                if is_json:
                    self._json(401, {"ok": False, "error": "invalid credentials"})
                else:
                    self._send(401, render_login_html("Invalid username or password."),
                               "text/html; charset=utf-8")
                return
            sess = sessions.get(token) if sessions else None
            role = sess["role"] if sess else "-"
            csrf = sess["csrf"] if sess else ""
            self._audit(username, role, "login", "success")
            cookie = (f"{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; "
                      f"Path=/; Max-Age={int(session_ttl)}")
            if is_json:
                self._json(200, {"ok": True, "username": username, "role": role,
                                 "csrf_token": csrf}, headers={"Set-Cookie": cookie})
            else:
                self._redirect("/", set_cookie=cookie)

        def do_POST(self):  # noqa: N802
            path = urlparse(self.path).path
            if path == "/login":
                self._handle_login()
                return
            sess = self._session()
            if sess is None:
                self._audit("anonymous", "-", "access.denied", "denied",
                            _safe_log_text(f"POST {path}: authentication required", 120))
                self._json(401, {"ok": False, "error": "authentication required"})
                return
            if path == "/logout":
                if not auth_enabled:
                    self._json(404, {"ok": False, "error": "not found"})
                    return
                if not self._csrf_ok(sess):
                    self._audit(sess["username"], sess["role"], "logout", "denied",
                                "invalid or missing CSRF token")
                    self._json(403, {"ok": False, "error": "invalid or missing CSRF token"})
                    return
                if sessions is not None:
                    sessions.logout(self._cookie_token())
                self._audit(sess["username"], sess["role"], "logout", "success")
                clear = f"{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                self._json(200, {"ok": True}, headers={"Set-Cookie": clear})
                return
            if path.startswith("/api/approvals/"):
                if approvals is None:
                    self._json(404, {"ok": False, "error": "approval queue is not configured"})
                    return
                parts = path.split("/")
                if len(parts) != 5 or parts[4] not in ("approve", "deny"):
                    self._json(404, {"ok": False, "error": "not found"})
                    return
                request_id, decision = parts[3], parts[4]
                if sess["role"] != "admin":
                    self._audit(sess["username"], sess["role"], f"approval.{decision}", "denied",
                                "admin role required")
                    self._json(403, {"ok": False, "error": "admin role required"})
                    return
                ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    length = 0
                if length > MAX_BODY:
                    self._json(413, {"ok": False, "error": "invalid body size"})
                    return
                raw = self.rfile.read(max(0, length)).decode("utf-8", "replace")
                note = ""
                self._form_csrf = ""
                if raw:
                    if ctype == "application/json":
                        try:
                            payload = json.loads(raw)
                            if not isinstance(payload, dict):
                                raise ValueError("object expected")
                            note = str(payload.get("note") or "")[:400]
                        except Exception:
                            self._json(400, {"ok": False, "error": "invalid JSON"})
                            return
                    else:
                        form = parse_qs(raw, keep_blank_values=True)
                        self._form_csrf = (form.get("csrf_token") or [""])[0]
                        note = (form.get("note") or [""])[0][:400]
                if not self._csrf_ok(sess):
                    self._audit(sess["username"], sess["role"], f"approval.{decision}", "denied",
                                "invalid or missing CSRF token")
                    self._json(403, {"ok": False, "error": "invalid or missing CSRF token"})
                    return
                try:
                    decided = approvals.decide(
                        request_id, "approve" if decision == "approve" else "deny",
                        actor=sess["username"], note=note)
                except KeyError:
                    self._json(404, {"ok": False, "error": "approval request not found"})
                    return
                except ValueError as ex:
                    self._audit(sess["username"], sess["role"], f"approval.{decision}", "failure",
                                _safe_log_text(str(ex), 120))
                    self._json(400, {"ok": False, "error": str(ex)})
                    return
                self._audit(sess["username"], sess["role"], f"approval.{decision}", "success",
                            f"request={request_id} risk={decided.get('risk')}")
                self._json(200, {"ok": True, "request": decided})
                return

            if path != "/api/policy":
                self._json(404, {"ok": False, "error": "not found"})
                return
            if sess["role"] != "admin":
                self._audit(sess["username"], sess["role"], "policy.save", "denied",
                            "admin role required")
                self._json(403, {"ok": False, "error": "admin role required"})
                return
            if not self._csrf_ok(sess):
                self._audit(sess["username"], sess["role"], "policy.save", "denied",
                            "invalid or missing CSRF token")
                self._json(403, {"ok": False, "error": "invalid or missing CSRF token"})
                return
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
            if ctype != "application/json":
                self._json(415, {"ok": False, "error": "Content-Type must be application/json"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0 or length > MAX_BODY:
                self._json(413 if length > MAX_BODY else 400,
                           {"ok": False, "error": "invalid body size"})
                return
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                self._audit(sess["username"], sess["role"], "policy.save", "failure",
                            "invalid JSON")
                self._json(400, {"ok": False, "error": "invalid JSON"})
                return
            if not policy_path:
                self._json(400, {"ok": False, "error": "no policy file configured"})
                return
            ok, err = save_policy(policy_path, data)
            if ok:
                self._audit(sess["username"], sess["role"], "policy.save", "success",
                            f"path={os.path.basename(policy_path)}")
                self._json(200, {"ok": True, "saved": policy_path})
            else:
                self._audit(sess["username"], sess["role"], "policy.save", "failure",
                            f"validation rejected: {err}")
                self._json(400, {"ok": False, "error": err})

    server = ThreadingHTTPServer((host, port), Handler)
    server.auth_enabled = auth_enabled  # type: ignore[attr-defined]
    server.audit_log = audit  # type: ignore[attr-defined]
    return server


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--policy", default=os.path.join(SDK_ROOT, "policies", "default.json"),
                   help="policy JSON file")
    p.add_argument("--identity", default=None, help="IdentityStore JSON file")
    p.add_argument("--registry", default=None, help="IdentityRegistry JSON file")
    p.add_argument("--keystore", default=None, help="KeyStore JSON (public fingerprints only)")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agentlink-console",
                                description="AgentLink human console: identity chain, policy, keys")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_status = sub.add_parser("status", help="print a text summary")
    _add_common(p_status)

    p_export = sub.add_parser("export", help="write a self-contained HTML report")
    _add_common(p_export)
    p_export.add_argument("-o", "--output", required=True)

    p_serve = sub.add_parser("serve", help="local web console (policy editor + verification)")
    _add_common(p_serve)
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8787)
    p_serve.add_argument("--users", default=None,
                         help="users JSON file; enables multi-user login (viewer/admin)")
    p_serve.add_argument("--audit-log", default=None,
                         help="append-only audit JSONL path (defaults next to --users)")
    p_serve.add_argument("--session-ttl", type=int, default=28800,
                         help="session lifetime in seconds (default 28800)")
    p_serve.add_argument("--approvals", default=None,
                         help="approval queue JSON path (enables /approvals + approval API)")

    p_user = sub.add_parser("add-user", help="add or update a console user")
    p_user.add_argument("--users", required=True, help="users JSON file")
    p_user.add_argument("--username", required=True)
    p_user.add_argument("--role", choices=ROLES, default="viewer")
    p_user.add_argument("--password-stdin", action="store_true",
                        help="read the password from stdin instead of prompting")

    args = ap.parse_args(argv)

    if args.cmd == "add-user":
        try:
            if args.password_stdin:
                password = sys.stdin.readline().rstrip("\r\n")
            else:
                password = getpass.getpass("Password: ")
                confirm = getpass.getpass("Confirm password: ")
                if password != confirm:
                    print("passwords do not match", file=sys.stderr)
                    return 2
            add_user(args.users, args.username, password, args.role)
        except Exception as ex:
            print(f"add-user failed: {ex}", file=sys.stderr)
            return 2
        print(f"user added: {args.username} ({args.role}) -> {args.users}")
        return 0

    state = load_state(policy_path=args.policy, identity_path=args.identity,
                       registry_path=args.registry, keystore_path=args.keystore)

    if args.cmd == "status":
        print(render_status(state))
        return 0
    if args.cmd == "export":
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(render_report_html(state))
        print(f"report written: {args.output}")
        return 0
    if args.cmd == "serve":
        audit_log = args.audit_log
        if audit_log is None and args.users:
            audit_log = os.path.join(
                os.path.dirname(os.path.abspath(args.users)), "console-audit.jsonl")
        try:
            srv = make_server(args.host, args.port, policy_path=args.policy,
                              identity_path=args.identity, registry_path=args.registry,
                              keystore_path=args.keystore, users_path=args.users,
                              audit_log=audit_log, approvals_path=args.approvals,
                              session_ttl=args.session_ttl)
        except Exception as ex:
            print(f"console serve failed: {ex}", file=sys.stderr)
            return 2
        print(f"AgentLink console: http://{args.host}:{srv.server_address[1]}/"
              + (" (login required)" if args.users else ""))
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\nbye")
        finally:
            srv.server_close()
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
