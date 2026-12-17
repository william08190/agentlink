"""Tests for team authorization (PolicyEngine + gateway integration)."""
import json
import os
import sys
import tempfile
from datetime import datetime, timezone, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentlink import (
    AgentLinkNode, ErrorCode, PolicyEngine, PolicyStore,
    ProtocolGateway, ReceivedMessage, SendReceipt, TransportAdapter,
    build_envelope, envelope_to_body,
)


class InMemoryAdapter(TransportAdapter):
    def __init__(self, aid):
        self._id, self.inbox = aid, []
    def send(self, to, body, *, subject="AgentLink", **kwargs):
        self.inbox.append(ReceivedMessage(body=body, transport="memory",
                                          transport_verified=True, transport_meta={"to": to}))
        return SendReceipt(ok=True, transport_message_id="m", status="delivered")
    def receive(self, *, limit=50, only_unread=True):
        msgs, self.inbox = self.inbox[:limit], self.inbox[limit:]
        return msgs
    def identity(self):
        return self._id
    def capabilities(self):
        return {"transport": "memory"}


def policy(roles=None, send_rules=None, action_rules=None):
    data = {
        "version": 1,
        "roles": roles or {"alice": "owner", "bob": "member", "eve": "guest"},
        "send": {"default": "member", "rules": send_rules or [
            {"from": "guest", "to": "*", "allow": False, "reason": "guests cannot initiate"}]},
        "actions": {"default": "deny", "rules": action_rules or [
            {"role": "member", "action": "request_approval", "risk_max": "low", "allow": True},
            {"role": "admin", "action": "*", "risk_max": "medium", "allow": True},
            {"role": "admin", "action": "*", "approve": True, "risk_max": "medium"},
            {"role": "owner", "action": "*", "risk_max": "high", "allow": True},
            {"role": "owner", "action": "*", "approve": True, "risk_max": "high"},
        ]},
    }
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    with open(path, "w") as f:
        json.dump(data, f)
    return PolicyStore(path), data, path


def signed(env):
    return {**env, "signature": {"signed_payload": "{}", "value": "sig",
            "key_id": "did:key:z#k1", "algorithm": "Ed25519"}}


def control(action="join_group", risk="low", status="none"):
    exp = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    return {"action": action, "target": "group:general", "args": {}, "risk": risk,
            "approval": {"required": risk == "high", "status": status, "expires_at": exp}}


# ---- role resolution ----
def test_role_resolution_full_and_short():
    store, _, _ = policy()
    eng = PolicyEngine(store)
    assert eng.role_of("agentlink://local/alice") == "owner"
    assert eng.role_of("bob") == "member"
    assert eng.role_of("unknown-agent") == "member"  # send.default


# ---- communication permission ----
def test_send_permission_member_allowed_guest_denied():
    store, _, _ = policy()
    eng = PolicyEngine(store)
    assert eng.can_send("agentlink://local/bob", "agentlink://local/alice").allow is True
    denied = eng.can_send("agentlink://local/eve", "agentlink://local/bob")
    assert denied.allow is False and "guest" in denied.reason


# ---- action permission ladder ----
def test_action_permission_by_role():
    store, _, _ = policy()
    eng = PolicyEngine(store)
    # member: low request_approval allowed, high join_group denied
    assert eng.can_execute("bob", "request_approval", "shell.exec", "low").allow is True
    assert eng.can_execute("bob", "join_group", "group:x", "high").allow is False
    # owner: everything allowed
    assert eng.can_execute("alice", "join_group", "group:x", "high").allow is True
    # unknown role -> default deny
    assert eng.can_execute("nobody", "join_group", "group:x", "low").allow is False


def test_approval_authority():
    store, _, _ = policy()
    eng = PolicyEngine(store)
    assert eng.can_approve("alice", "high").allow is True
    assert eng.can_approve("bob", "low").allow is False
    # admin (add one) can approve medium but not high
    store2, _, _ = policy(roles={"alice": "owner", "adm": "admin", "eve": "guest"})
    eng2 = PolicyEngine(store2)
    assert eng2.can_approve("adm", "medium").allow is True
    assert eng2.can_approve("adm", "high").allow is False


# ---- gateway integration ----
def gateway(policy_store, name):
    return ProtocolGateway("agentlink://local/bob", tempfile.mkdtemp(),
                           policy_engine=PolicyEngine(policy_store))


def test_gateway_guest_send_forbidden():
    gw = gateway(policy()[0], "bob")
    env = build_envelope(sender="agentlink://local/eve", recipients=["agentlink://local/bob"], text="hi")
    v = gw.process(env, transport_verified=True)
    assert not v.ok and v.error == ErrorCode.FORBIDDEN
    assert v.authz["layer"] == "send" and v.authz["allow"] is False


def test_gateway_member_low_control_ok_but_high_forbidden():
    gw = gateway(policy()[0], "bob")
    low = signed(build_envelope(sender="agentlink://local/bob", recipients=["agentlink://local/alice"],
                                text="req", extra={"control": control("request_approval", "low", "approved")}))
    v = gw.process(low, transport_verified=True)
    assert v.ok and v.control_executed is True

    gw2 = gateway(policy()[0], "bob2")
    high = signed(build_envelope(sender="agentlink://local/bob", recipients=["agentlink://local/alice"],
                                 text="join", extra={"control": control("join_group", "high", "approved")}))
    v2 = gw2.process(high, transport_verified=True)
    assert not v2.ok and v2.error == ErrorCode.FORBIDDEN


def test_authz_precedes_approval():
    """A forbidden actor with high-risk pending control gets FORBIDDEN, not APPROVAL_REQUIRED."""
    gw = gateway(policy()[0], "bob")
    env = signed(build_envelope(sender="agentlink://local/bob", recipients=["agentlink://local/alice"],
                                text="join", extra={"control": control("join_group", "high", "pending")}))
    v = gw.process(env, transport_verified=True)
    assert v.error == ErrorCode.FORBIDDEN, v.notes
    assert not any("needs approved" in n for n in v.notes)


def test_owner_high_approved_executes():
    gw = gateway(policy()[0], "bob")
    env = signed(build_envelope(sender="agentlink://local/alice", recipients=["agentlink://local/bob"],
                                text="deploy", extra={"control": control("pause_agent", "high", "approved")}))
    v = gw.process(env, transport_verified=True)
    assert v.ok and v.control_executed is True
    assert v.authz["allow"] is True


def test_node_with_policy_end_to_end():
    store, _, _ = policy()
    tr = InMemoryAdapter("agentlink://local/bob")
    node = AgentLinkNode("agentlink://local/bob", tr,
                         state_dir=tempfile.mkdtemp(),
                         policy_engine=PolicyEngine(store))
    # guest sender -> forbidden
    env = build_envelope(sender="agentlink://local/eve", recipients=["agentlink://local/bob"], text="hi")
    tr.send("bob", envelope_to_body(env))
    results = node.receive_and_process()
    assert not results[0][1].ok and results[0][1].error == ErrorCode.FORBIDDEN


def test_policy_hot_reload():
    store, data, path = policy()
    eng = PolicyEngine(store)
    assert eng.can_send("eve", "bob").allow is False
    # edit file: remove deny rule AND lower default to guest
    data["send"]["rules"] = []
    data["send"]["default"] = "guest"
    with open(path, "w") as f:
        json.dump(data, f)
    os.utime(path, (os.path.getmtime(path) + 10, os.path.getmtime(path) + 10))
    assert eng.can_send("eve", "bob").allow is True
    assert eng.role_of("eve") == "guest"


def test_invalid_policy_rejected():
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    with open(path, "w") as f:
        json.dump({"version": 2}, f)
    try:
        PolicyStore(path)
        assert False, "should reject non-v1 policy"
    except ValueError:
        pass


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
