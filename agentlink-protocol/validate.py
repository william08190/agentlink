#!/usr/bin/env python3
"""Validate AgentLink protocol schemas and examples."""
import json
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker

BASE = Path(__file__).parent
SCHEMA = BASE / "schema"
EXAMPLES = BASE / "examples"

# Load all schemas and register by $id for cross-ref resolution
store = {}
for p in SCHEMA.glob("*.schema.json"):
    doc = json.loads(p.read_text())
    Draft202012Validator.check_schema(doc)
    store[doc["$id"]] = doc
    print(f"[OK] schema valid: {p.name}")

from referencing import Registry, Resource

registry = Registry().with_resources(
    [(k, Resource.from_contents(v)) for k, v in store.items()]
)

def validator_for(schema_id):
    cls = Draft202012Validator
    return cls(store[schema_id], registry=registry, format_checker=FormatChecker())

ENV = validator_for("https://agentlink.dev/schemas/v1/envelope.schema.json")
RCPT = validator_for("https://agentlink.dev/schemas/v1/receipt.schema.json")

errors = 0
for p in sorted(EXAMPLES.glob("*.json")):
    doc = json.loads(p.read_text())
    v = RCPT if "receipt" in p.name else ENV
    errs = sorted(v.iter_errors(doc), key=lambda e: e.path)
    if errs:
        errors += len(errs)
        print(f"[FAIL] {p.name}")
        for e in errs:
            print(f"       - {list(e.path)}: {e.message}")
    else:
        print(f"[OK] example valid: {p.name}")

# Negative tests: invalid examples must be rejected
neg_control_unsigned = {
    "protocol": "agentlink", "protocol_version": "1.0.0",
    "message_id": "0199a1b2-c3d4-7e5f-8a90-112233445566",
    "idempotency_key": "k1", "conversation_id": "0199a1b0-0000-7000-8000-000000000001",
    "sender": "agentlink://a.com/x", "recipients": ["agentlink://b.com/y"],
    "created_at": "2026-12-16T09:00:00Z",
    "payload": {"kind": "text", "parts": [{"kind": "text", "text": "hi"}]},
    "control": {"action": "pause_agent", "target": "x", "args": {}, "risk": "low",
                "approval": {"required": False, "status": "none"}}
}
assert any(ENV.iter_errors(neg_control_unsigned)), "NEG FAIL: unsigned control should be rejected"
print("[OK] negative test: unsigned control rejected")

neg_bad_agentid = json.loads((EXAMPLES / "01-text-dm.json").read_text())
neg_bad_agentid["sender"] = "not-an-agent-id"
assert any(ENV.iter_errors(neg_bad_agentid)), "NEG FAIL: bad AgentId should be rejected"
print("[OK] negative test: malformed AgentId rejected")

# IMPORTANT: approval states are STRUCTURALLY valid (SPEC §6). "pending" must be
# transmittable so request_approval flows work. Enforcement ("high-risk must be
# approved before EXECUTION") is the receiving gateway's policy job, not schema.
pending_ctrl = json.loads((EXAMPLES / "04-control-approval.json").read_text())
pending_ctrl["control"]["approval"]["status"] = "pending"
assert not any(ENV.iter_errors(pending_ctrl)), "STRUCT FAIL: pending approval must be schema-valid"
print("[OK] structure test: pending approval is schema-valid (enforced at gateway, not schema)")

# But an INVALID approval status enum value must still be rejected structurally.
bad_status = json.loads((EXAMPLES / "04-control-approval.json").read_text())
bad_status["control"]["approval"]["status"] = "bogus"
assert any(ENV.iter_errors(bad_status)), "NEG FAIL: invalid approval status enum should be rejected"
print("[OK] negative test: invalid approval status enum rejected")

print("=" * 50)
print("RESULT:", "PASS" if errors == 0 else f"FAIL ({errors} errors)")
raise SystemExit(1 if errors else 0)
