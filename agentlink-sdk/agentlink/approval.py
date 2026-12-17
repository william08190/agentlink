"""File-backed approval queue shared by the AgentLink bridge and human console.

Cross-process safe: every operation re-reads the JSON file and writes atomically
via tmp + os.replace. Decisions carry the console actor and audit fields; no
private key material is ever stored here.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
from datetime import datetime, timezone
from typing import Any, Optional

from .envelope import now_rfc3339, uuid7


def _safe_text(value: Any, limit: int = 400) -> str:
    return str(value if value is not None else "")[:limit]


class ApprovalStore:
    """Pending/approved/denied approval requests for gated AgentLink control blocks."""

    VALID_DECISIONS = ("approve", "deny")

    def __init__(self, path: str) -> None:
        if not path:
            raise ValueError("approval store path is required")
        self.path = os.path.abspath(path)
        self._lock = threading.Lock()
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    def _read(self) -> dict[str, Any]:
        if not os.path.exists(self.path):
            return {"version": 1, "requests": []}
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and isinstance(data.get("requests"), list):
                return data
        except (OSError, ValueError):
            pass
        return {"version": 1, "requests": []}

    def _write(self, data: dict[str, Any]) -> None:
        parent = os.path.dirname(self.path) or "."
        fd, tmp = tempfile.mkstemp(prefix=".approvals-", suffix=".json", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)

    def create(
        self,
        *,
        message_id: str,
        sender: str,
        target: str,
        action: str,
        risk: str,
        text: str,
        conversation_id: Optional[str] = None,
        envelope: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Create one pending request; returns the stored record."""
        record: dict[str, Any] = {
            "id": uuid7(),
            "status": "pending",
            "created_at": now_rfc3339(),
            "message_id": _safe_text(message_id, 80),
            "sender": _safe_text(sender, 200),
            "target": _safe_text(target, 200),
            "action": _safe_text(action, 80),
            "risk": _safe_text(risk, 20),
            "text": _safe_text(text, 2000),
            "conversation_id": _safe_text(conversation_id, 80) if conversation_id else None,
            "envelope": envelope if isinstance(envelope, dict) else None,
            "decided_at": None,
            "decided_by": None,
            "decision_note": None,
        }
        with self._lock:
            data = self._read()
            data["requests"].append(record)
            self._write(data)
        return dict(record)

    def get(self, request_id: str) -> Optional[dict[str, Any]]:
        for item in self._read()["requests"]:
            if item.get("id") == request_id:
                return dict(item)
        return None

    def list(self, *, status: Optional[str] = None) -> list[dict[str, Any]]:
        items = self._read()["requests"]
        if status is None:
            return [dict(item) for item in items]
        return [dict(item) for item in items if item.get("status") == status]

    def decide(
        self,
        request_id: str,
        decision: str,
        *,
        actor: str,
        note: str = "",
    ) -> dict[str, Any]:
        """Approve or deny a pending request. Raises ValueError on invalid state."""
        if decision not in self.VALID_DECISIONS:
            raise ValueError(f"decision must be one of {self.VALID_DECISIONS}")
        with self._lock:
            data = self._read()
            found = None
            for item in data["requests"]:
                if item.get("id") == request_id:
                    found = item
                    break
            if found is None:
                raise KeyError(f"approval request not found: {request_id}")
            if found.get("status") != "pending":
                raise ValueError(f"approval request is {found.get('status')}, not pending")
            found["status"] = "approved" if decision == "approve" else "denied"
            found["decided_at"] = now_rfc3339()
            found["decided_by"] = _safe_text(actor, 120)
            found["decision_note"] = _safe_text(note)
            self._write(data)
            return dict(found)

    def pending_for_message(self, message_id: str) -> list[dict[str, Any]]:
        return [
            dict(item) for item in self._read()["requests"]
            if item.get("message_id") == message_id and item.get("status") == "pending"
        ]
