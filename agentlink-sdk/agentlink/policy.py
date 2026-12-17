"""Team authorization: roles, policy store and policy engine (SPEC v1 §10).

Default-deny. Two decisions:
  - can_send(sender, recipient)  -- communication permission
  - can_execute(sender, action, target, risk) -- control action permission

Storage is pluggable via PolicyStore; the core gateway depends only on
PolicyEngine semantics, mirroring the TransportAdapter decoupling.
"""
from __future__ import annotations

import copy
import json
import os
import threading
from dataclasses import dataclass
from typing import Any, Optional

# Role privilege ladder. Higher includes lower for default comparisons.
ROLE_RANK = {"guest": 1, "member": 2, "admin": 3, "owner": 4}
RISK_RANK = {"low": 1, "medium": 2, "high": 3}
ALL_ROLES = frozenset(ROLE_RANK)


def _short(agent_id: str) -> str:
    """agentlink://local/alice -> alice; keep bare names as-is."""
    s = str(agent_id)
    if "://" in s:
        s = s.split("://", 1)[1]
    return s.rsplit("/", 1)[-1]


@dataclass
class Decision:
    allow: bool
    reason: str

    def to_dict(self) -> dict:
        return {"allow": self.allow, "reason": self.reason}


class PolicyStore:
    """Loads policy JSON from a file with hot reload. Falls back to a built-in
    default policy if no path is given (so the SDK works out of the box)."""

    def __init__(self, path: Optional[str] = None):
        self.path = path
        self._lock = threading.Lock()
        self._mtime: Optional[float] = None
        self._data: dict = {}
        self.reload()

    @staticmethod
    def default_policy() -> dict:
        """Least-privilege bootstrap: owner full, admin mid, member low, guest none."""
        return {
            "version": 1,
            "roles": {},
            "send": {
                "default": "member",
                "rules": [
                    {"from": "guest", "to": "*", "allow": False,
                     "reason": "guest cannot initiate messages"},
                ],
            },
            "actions": {
                "default": "deny",
                "rules": [
                    {"role": "member", "action": "request_approval",
                     "risk_max": "low", "allow": True},
                    {"role": "admin", "action": "*", "risk_max": "medium", "allow": True},
                    {"role": "admin", "action": "*", "approve": True, "risk_max": "medium"},
                    {"role": "owner", "action": "*", "risk_max": "high", "allow": True},
                    {"role": "owner", "action": "*", "approve": True, "risk_max": "high"},
                ],
            },
        }

    def reload(self) -> None:
        with self._lock:
            if not self.path:
                self._data = self.default_policy()
                return
            if not os.path.exists(self.path):
                raise FileNotFoundError(f"policy file not found: {self.path}")
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            self._validate(data)
            self._data = data
            self._mtime = os.path.getmtime(self.path)

    def maybe_reload(self) -> None:
        """Hot reload if the underlying file changed."""
        if not self.path:
            return
        try:
            mtime = os.path.getmtime(self.path)
        except OSError:
            return
        with self._lock:
            if self._mtime is None or mtime != self._mtime:
                with open(self.path, encoding="utf-8") as f:
                    self._data = json.load(f)
                self._mtime = mtime

    def data(self) -> dict:
        return copy.deepcopy(self._data)

    @staticmethod
    def _validate(data: dict) -> None:
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ValueError("policy must be a v1 object")
        for section in ("roles", "send", "actions"):
            if section not in data:
                raise ValueError(f"policy missing section: {section}")
        for name, role in data.get("roles", {}).items():
            if role not in ALL_ROLES:
                raise ValueError(f"invalid role for {name}: {role}")
        if data.get("send", {}).get("default") not in ALL_ROLES:
            raise ValueError("send.default must be a valid role")


class PolicyEngine:
    """Evaluates authorization decisions against a PolicyStore."""

    def __init__(self, store: Optional[PolicyStore] = None):
        self.store = store or PolicyStore()

    # ---- role resolution ----
    def role_of(self, agent_id: str) -> str:
        data = self.store.data()
        roles = data.get("roles", {})
        # exact full id, exact short name, then bare form
        for key in (agent_id, _short(agent_id)):
            if key in roles:
                return roles[key]
        return data.get("send", {}).get("default", "guest")

    def _rank_at_least(self, role: str, min_role: str) -> bool:
        return ROLE_RANK.get(role, 0) >= ROLE_RANK.get(min_role, 99)

    # ---- communication permission ----
    def can_send(self, sender: str, recipient: str) -> Decision:
        self.store.maybe_reload()
        data = self.store.data()
        s_role = self.role_of(sender)
        s_short, r_short = _short(sender), _short(recipient)

        for rule in data.get("send", {}).get("rules", []):
            if self._match_party(rule.get("from"), s_short, s_role) and \
               self._match_party(rule.get("to"), r_short, self.role_of(recipient)):
                allow = bool(rule.get("allow", False))
                return Decision(allow, rule.get("reason") or f"send rule: from={rule.get('from')} to={rule.get('to')}")

        # No explicit rule: default is the minimum role required to send.
        required = data.get("send", {}).get("default", "member")
        allow = self._rank_at_least(s_role, required)
        return Decision(allow, f"default send requires role>={required} (sender={s_role})")

    @staticmethod
    def _match_party(spec: Optional[str], name: str, role: str) -> bool:
        if spec is None or spec == "*":
            return True
        if spec in ALL_ROLES:
            return spec == role
        return spec == name

    # ---- control action permission ----
    def can_execute(self, sender: str, action: str, target: str,
                    risk: str = "low") -> Decision:
        self.store.maybe_reload()
        data = self.store.data()
        role = self.role_of(sender)
        risk_lvl = RISK_RANK.get(str(risk).lower(), 0)

        for rule in data.get("actions", {}).get("rules", []):
            role_spec = rule.get("role")
            if role_spec not in ALL_ROLES or role_spec != role:
                continue
            action_spec = rule.get("action", "*")
            if action_spec not in ("*", action):
                continue
            risk_max = rule.get("risk_max", "high")
            if risk_lvl > RISK_RANK.get(risk_max, 0):
                continue
            allow = bool(rule.get("allow", False))
            reason = rule.get("reason")
            if not reason:
                bits = [f"role={role}", f"action={action_spec}", f"risk_max={risk_max}"]
                reason = "action rule: " + ", ".join(bits)
            return Decision(allow, reason)

        default = data.get("actions", {}).get("default", "deny")
        allow = default == "allow"
        return Decision(allow, f"default action policy={default} (role={role})")

    def can_approve(self, sender: str, risk: str = "high") -> Decision:
        """Whether sender may approve an action of the given risk level."""
        self.store.maybe_reload()
        data = self.store.data()
        role = self.role_of(sender)
        risk_lvl = RISK_RANK.get(str(risk).lower(), 0)
        for rule in data.get("actions", {}).get("rules", []):
            if rule.get("role") != role or not rule.get("approve"):
                continue
            if risk_lvl <= RISK_RANK.get(rule.get("risk_max", "high"), 0):
                return Decision(True, f"role={role} may approve risk<={rule.get('risk_max')}")
        return Decision(False, f"role={role} has no approval authority for risk={risk}")
