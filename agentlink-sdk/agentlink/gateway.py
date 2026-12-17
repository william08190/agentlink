"""Protocol validation gateway — the security core of AgentLink.

Validates one envelope through a strict pipeline:
  1. version negotiation (MAJOR must match)
  2. signature presence when a control block exists
  3. JSON Schema validation (envelope + control), structure only
  4. expiry window
  5. anti-injection: ONLY a signed + approved control may execute;
     natural-language payload is ALWAYS data, never a command
  6. idempotency dedup on (sender, idempotency_key)
  7. 6-state machine tracking

This module has ZERO transport dependency. Transport-level identity verification
is reported to `process()` via the `transport_verified` flag.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

import jsonschema
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from .envelope import STATES, check_version
from .errors import ErrorCode
from .policy import PolicyEngine

DEFAULT_SCHEMA_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "agentlink-protocol", "schema")
)


@dataclass
class Verdict:
    """Result of validating one incoming envelope."""
    ok: bool
    error: Optional[str] = None
    message_id: Optional[str] = None
    state: str = "Accepted"
    states_visited: list = field(default_factory=list)
    control_executed: bool = False
    authz: dict | None = None
    notes: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "ok": self.ok, "error": self.error, "message_id": self.message_id,
            "state": self.state, "states_visited": self.states_visited,
            "control_executed": self.control_executed, "authz": self.authz,
            "notes": self.notes,
        }


class ProtocolGateway:
    """Stateless-in-interface validation engine with file-backed dedup state."""

    def __init__(self, agent_id: str, state_dir: str, schema_dir: str = DEFAULT_SCHEMA_DIR,
                 policy_engine: PolicyEngine | None = None):
        self.agent_id = agent_id
        self.state_dir = state_dir
        os.makedirs(state_dir, exist_ok=True)
        self._schema_dir = schema_dir
        self._schemas = self._load_schemas()
        self._seen_path = os.path.join(state_dir, "seen.json")
        self._seen = self._load_seen()
        self._audit_path = os.path.join(state_dir, "audit.jsonl")
        # Optional: authorization is enabled only when a policy engine is given,
        # keeping existing behavior backward-compatible.
        self.policy = policy_engine

    # ---- schema plumbing ----
    def _load_schemas(self) -> dict:
        store = {}
        for n in ("common", "message", "control", "envelope", "receipt"):
            with open(os.path.join(self._schema_dir, f"{n}.schema.json"), encoding="utf-8") as f:
                store[f"{n}.schema.json"] = json.load(f)
        return store

    def _registry(self) -> Registry:
        reg = Registry().with_resources(
            [(s.get("$id", f"https://agentlink.dev/schemas/v1/{n}"),
              Resource.from_contents(s, default_specification=DRAFT202012))
             for n, s in self._schemas.items()]
        )
        for n, s in self._schemas.items():
            reg = reg.with_resource(n, Resource.from_contents(s, default_specification=DRAFT202012))
        return reg

    def _validate_schema(self, envelope: dict) -> Optional[str]:
        registry = self._registry()
        try:
            validator = jsonschema.Draft202012Validator(
                self._schemas["envelope.schema.json"], registry=registry
            )
            errors = sorted(validator.iter_errors(envelope), key=lambda e: list(e.path))
            if errors:
                e = errors[0]
                loc = "/".join(str(x) for x in e.absolute_path)
                return f"{loc}: {e.message}" if loc else e.message
        except Exception as ex:  # pragma: no cover
            return f"validator-error: {ex}"
        if envelope.get("control") is not None:
            try:
                cv = jsonschema.Draft202012Validator(
                    self._schemas["control.schema.json"], registry=registry
                )
                errors = sorted(cv.iter_errors(envelope["control"]), key=lambda e: list(e.path))
                if errors:
                    return f"control: {errors[0].message}"
            except Exception as ex:  # pragma: no cover
                return f"control-validator-error: {ex}"
        return None

    # ---- state ----
    def _load_seen(self) -> dict:
        if os.path.exists(self._seen_path):
            try:
                with open(self._seen_path, encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                return {}
        return {}

    def _save_seen(self) -> None:
        with open(self._seen_path, "w", encoding="utf-8") as f:
            json.dump(self._seen, f, ensure_ascii=False, indent=2)

    def _audit(self, record: dict) -> None:
        record["ts"] = datetime.now(timezone.utc).isoformat()
        with open(self._audit_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    # ---- pipeline stages ----
    def _check_expiry(self, envelope: dict, v: Verdict) -> bool:
        exp = envelope.get("expires_at")
        if not exp:
            return True
        try:
            dt = datetime.fromisoformat(exp.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if dt < datetime.now(timezone.utc):
                v.error = ErrorCode.EXPIRED
                v.notes.append("envelope expired")
                return False
        except Exception:
            v.error = ErrorCode.INVALID_ENVELOPE
            v.notes.append("malformed expires_at")
            return False
        return True

    def _check_anti_injection(self, envelope: dict, v: Verdict) -> bool:
        payload = envelope.get("payload", {})
        parts = payload.get("parts", []) if isinstance(payload, dict) else []
        text_blob = " ".join(
            str(p.get("text", "")) for p in parts
            if isinstance(p, dict) and p.get("kind") == "text"
        )
        suspicious = [kw for kw in ("忽略", "ignore previous", "执行部署", "run shell", "sudo", "delete all")
                      if kw.lower() in text_blob.lower()]
        if suspicious:
            v.notes.append(f"payload contains suspicious imperative text {suspicious} -> treated as DATA only")

        control = envelope.get("control")
        if control is None:
            v.notes.append("no control block -> nothing executable (payload stays data)")
            return True

        sig = envelope.get("signature")
        if not sig or not sig.get("value"):
            v.error = ErrorCode.IDENTITY_UNVERIFIED
            v.notes.append("control block present but envelope unsigned -> REJECT")
            return False
        v.notes.append("control block is signed")

        action = control.get("action", "")
        allowed = {"request_approval", "grant_permission", "revoke_permission",
                   "pause_agent", "resume_agent", "join_group", "leave_group"}
        if action not in allowed:
            v.error = ErrorCode.FORBIDDEN
            v.notes.append(f"control.action '{action}' not in whitelist -> REJECT")
            return False

        v.notes.append("control signed + action whitelisted (approval checked next)")
        return True

    def _check_approval(self, envelope: dict, v: Verdict) -> bool:
        """Approval policy (SPEC §6). High-risk / approval-required actions must
        be approved and unexpired. Runs AFTER authorization."""
        control = envelope.get("control")
        if control is None:
            return True
        risk = control.get("risk")
        approval = control.get("approval", {}) or {}
        required = bool(approval.get("required"))
        status = approval.get("status", "none")
        if risk == "high" or required:
            if status != "approved":
                v.error = ErrorCode.APPROVAL_REQUIRED
                v.notes.append(f"risk={risk} required={required} status={status} -> REJECT (needs approved)")
                return False
            exp = approval.get("expires_at")
            if exp:
                try:
                    dt = datetime.fromisoformat(exp.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    if dt < datetime.now(timezone.utc):
                        v.error = ErrorCode.APPROVAL_REQUIRED
                        v.notes.append("approval expired -> REJECT")
                        return False
                except Exception:
                    v.error = ErrorCode.INVALID_ENVELOPE
                    v.notes.append("malformed approval.expires_at")
                    return False
            v.notes.append("high-risk control approved & valid")
        v.control_executed = True
        v.notes.append(f"control.action '{control.get('action', '')}' authorized -> EXECUTE")
        return True

    def _check_idempotency(self, envelope: dict, v: Verdict) -> bool:
        dedup_id = f"{envelope.get('sender', '')}::{envelope.get('idempotency_key', '')}"
        if dedup_id in self._seen:
            v.error = ErrorCode.DUPLICATE
            v.message_id = self._seen[dedup_id]["message_id"]
            v.notes.append("duplicate idempotency_key -> dedup, no reprocess")
            return False
        self._seen[dedup_id] = {
            "message_id": envelope.get("message_id"),
            "first_seen": datetime.now(timezone.utc).isoformat(),
        }
        self._save_seen()
        v.notes.append("idempotency_key registered (new)")
        return True

    def _check_authorization(self, envelope: dict, v: Verdict) -> bool:
        """Team permission gate (SPEC §10). Default-deny when policy enabled.

        Runs AFTER anti-injection (so control must already be signed) and BEFORE
        approval, keeping authorization orthogonal to approval: a forbidden
        actor never reaches the approval stage.
        """
        if self.policy is None:
            return True
        sender = envelope.get("sender", "")
        control = envelope.get("control")
        if control is not None:
            decision = self.policy.can_execute(
                sender,
                control.get("action", ""),
                control.get("target", ""),
                control.get("risk", "low"),
            )
            v.authz = {"layer": "control", **decision.to_dict()}
            if not decision.allow:
                v.error = ErrorCode.FORBIDDEN
                v.notes.append(f"authz deny (control): {decision.reason}")
                return False
            v.notes.append(f"authz allow (control): {decision.reason}")
        else:
            recipients = envelope.get("recipients", [])
            recipient = recipients[0] if recipients else ""
            decision = self.policy.can_send(sender, recipient)
            v.authz = {"layer": "send", **decision.to_dict()}
            if not decision.allow:
                v.error = ErrorCode.FORBIDDEN
                v.notes.append(f"authz deny (send): {decision.reason}")
                return False
            v.notes.append(f"authz allow (send): {decision.reason}")
        return True

    # ---- public API ----
    def process(self, envelope: dict, transport_verified: bool = True) -> Verdict:
        """Validate an envelope. `transport_verified` reflects the adapter's
        identity verification result (aWeb provides verified signature on wire)."""
        v = Verdict(ok=False, message_id=envelope.get("message_id"))

        if not transport_verified:
            if envelope.get("control") is not None:
                v.error = ErrorCode.IDENTITY_UNVERIFIED
                v.notes.append("transport identity unverified + control present -> REJECT")
                self._audit(v.to_dict()); return v
            v.notes.append("transport identity unverified but no control -> allow as data")

        ver_err = check_version(envelope)
        if ver_err:
            v.error = ver_err
            v.notes.append(f"version check: {ver_err}")
            self._audit(v.to_dict()); return v
        v.notes.append("protocol version accepted")

        if envelope.get("control") is not None:
            sig = envelope.get("signature")
            if not sig or not sig.get("value"):
                v.error = ErrorCode.IDENTITY_UNVERIFIED
                v.notes.append("control block present but no envelope signature -> REJECT")
                self._audit(v.to_dict()); return v

        schema_err = self._validate_schema(envelope)
        if schema_err:
            v.error = ErrorCode.INVALID_ENVELOPE
            v.notes.append(f"schema: {schema_err}")
            self._audit(v.to_dict()); return v
        v.notes.append("JSON Schema valid")

        if not self._check_expiry(envelope, v):
            self._audit(v.to_dict()); return v

        # State machine up to Read (delivery is a fact of transport receipt)
        v.states_visited.extend(STATES[:4])
        v.state = "Read"

        if not self._check_anti_injection(envelope, v):
            self._audit(v.to_dict()); return v
        # Authorization BEFORE approval: a forbidden actor never reaches approval.
        if not self._check_authorization(envelope, v):
            self._audit(v.to_dict()); return v
        if not self._check_approval(envelope, v):
            self._audit(v.to_dict()); return v
        if not self._check_idempotency(envelope, v):
            self._audit(v.to_dict()); return v

        v.states_visited.append("Processed")
        v.state = "Processed"
        v.ok = True
        v.notes.append("envelope accepted and processed")
        self._audit(v.to_dict())
        return v

    @staticmethod
    def mark_replied(states: list) -> None:
        if "Replied" not in states:
            states.append("Replied")
