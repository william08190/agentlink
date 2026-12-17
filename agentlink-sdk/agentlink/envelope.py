"""Envelope construction, parsing and version negotiation for AgentLink v1.

An envelope is a plain dict conforming to agentlink-protocol/schema/envelope.schema.json.
Keeping it as a dict (not a bespoke class) preserves JSON fidelity and makes the
SDK interoperable with the TypeScript definitions and JSON Schema.
"""
from __future__ import annotations

import json
import secrets
import threading
import time
from datetime import datetime, timezone
from typing import Any, Optional

PROTOCOL = "agentlink"
SUPPORTED_MAJOR = 1
PROTOCOL_VERSION = "1.0.0"

# States of the message lifecycle (SPEC v1 §5). Delivered != Processed.
STATES = ["Accepted", "Persisted", "Delivered", "Read", "Processed", "Replied"]


_UUID7_LOCK = threading.Lock()
_UUID7_LAST_MS = 0
_UUID7_LAST_RAND = 0  # 74-bit random/counter field


def uuid7() -> str:
    """Generate a monotonic UUIDv7 without external deps.

    Layout: 48-bit unix ms | version 7 | 12-bit rand_a | variant 10 | 62-bit rand_b.
    Within the same millisecond the random field is incremented, guaranteeing
    strict lexicographic ordering (RFC 9562 Method 3) — important because
    idempotency keys and message ids are time-sortable.
    """
    global _UUID7_LAST_MS, _UUID7_LAST_RAND
    ms = int(time.time() * 1000)
    with _UUID7_LOCK:
        if ms == _UUID7_LAST_MS:
            rand = (_UUID7_LAST_RAND + 1) & ((1 << 74) - 1)
        else:
            rand = secrets.randbits(74)
        _UUID7_LAST_MS, _UUID7_LAST_RAND = ms, rand

    rand_a = (rand >> 62) & 0x0FFF          # 12 bits
    rand_b = rand & ((1 << 62) - 1)         # 62 bits
    value = (ms << 80) | (0x7 << 76) | (rand_a << 64) | (0b10 << 62) | rand_b
    h = value.to_bytes(16, "big").hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def now_rfc3339() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def build_envelope(
    *,
    sender: str,
    recipients: list[str],
    text: str,
    idempotency_key: Optional[str] = None,
    conversation_id: Optional[str] = None,
    kind: str = "text",
    extra: Optional[dict[str, Any]] = None,
    metadata: Optional[dict[str, Any]] = None,
) -> dict:
    """Build a minimal valid v1 envelope carrying a text payload.

    `sender`/`recipients` use the AgentId form `agentlink://<domain>/<name>`.
    Use `extra` to add control blocks, signature, expires_at, thread_id, etc.
    `metadata` is copied into payload.metadata (signed/sealed with the envelope).
    """
    env: dict[str, Any] = {
        "protocol": PROTOCOL,
        "protocol_version": PROTOCOL_VERSION,
        "message_id": uuid7(),
        "idempotency_key": idempotency_key or uuid7(),
        "conversation_id": conversation_id or uuid7(),
        "sender": sender,
        "recipients": list(recipients),
        "created_at": now_rfc3339(),
        "payload": {"kind": kind, "parts": [{"kind": "text", "text": text}]},
    }
    if metadata is not None:
        if not isinstance(metadata, dict):
            raise ValueError("metadata must be an object")
        env["payload"]["metadata"] = dict(metadata)
    if extra:
        env.update(extra)
    return env


def envelope_to_body(envelope: dict) -> str:
    """Serialize an envelope into the string carried as a transport body."""
    return json.dumps(envelope, ensure_ascii=False, indent=2)


def envelope_from_body(body: str) -> dict:
    """Parse an envelope from a transport body. Tolerates a fenced JSON block."""
    text = body.strip()
    if text.startswith("```"):
        lines = [ln for ln in text.splitlines() if not ln.strip().startswith("```")]
        text = "\n".join(lines).strip()
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise ValueError("envelope body must decode to a JSON object")
    return obj


def check_version(envelope: dict) -> Optional[str]:
    """Return a version error code if MAJOR is unsupported, else None.

    MINOR/PATCH differences are tolerated per SPEC v1 (forward-compatible).
    """
    if envelope.get("protocol") != PROTOCOL:
        return "ERR_INVALID_ENVELOPE"
    try:
        major = int(str(envelope.get("protocol_version", "")).split(".")[0])
    except (ValueError, TypeError):
        return "ERR_INVALID_ENVELOPE"
    if major != SUPPORTED_MAJOR:
        return "ERR_PROTOCOL_UNSUPPORTED"
    return None
