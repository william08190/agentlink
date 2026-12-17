"""Auto-reply guard parity tests (SPEC §4.1; TS SDK v0.11.0 parity)."""
import os
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentlink import (  # noqa: E402
    AgentLinkNode, AutoReplyGuard, ReceivedMessage, SendReceipt, TransportAdapter,
    build_envelope, envelope_from_body,
)

@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="agentlink-guard-") as d:
        yield Path(d)


CONV = "0199a1b0-0000-7000-8000-0000000000aa"
ALICE = "agentlink://local/alice"
BOB = "agentlink://local/bob"


class InMemoryAdapter(TransportAdapter):
    def __init__(self, agent_id):
        self._id = agent_id
        self.sent = []
        self.inbox = []

    def send(self, to, body, *, subject="AgentLink", **kwargs):
        self.sent.append((to, body, subject, kwargs))
        self.inbox.append(ReceivedMessage(
            body=body, transport="memory", transport_verified=True,
            transport_meta={"to": to, "subject": subject}))
        return SendReceipt(ok=True, transport_message_id=f"mem-{len(self.sent)}", status="delivered")

    def receive(self, *, limit=50, only_unread=True):
        msgs, self.inbox = self.inbox[:limit], self.inbox[limit:]
        return msgs

    def identity(self):
        return self._id

    def capabilities(self):
        return {"transport": "memory"}


class SharedAdapter(InMemoryAdapter):
    """Test transport that routes sends into the named peer's inbox."""

    def __init__(self, agent_id, bus):
        super().__init__(agent_id)
        self._bus = bus

    def send(self, to, body, *, subject="AgentLink", **kwargs):
        self.sent.append((to, body, subject, kwargs))
        target = self._bus.get(to) or self._bus.get(
            "agentlink://" + to if not to.startswith("agentlink://") else to[len("agentlink://"):])
        if target is not None:
            target.inbox.append(ReceivedMessage(
                body=body, transport="memory", transport_verified=True,
                transport_meta={"from": self._id, "subject": subject}))
        return SendReceipt(ok=True, transport_message_id=f"mem-{len(self.sent)}", status="delivered")


def envelope(metadata=None, conversation_id=CONV):
    return build_envelope(sender=BOB, recipients=[ALICE], text="loop test",
                          conversation_id=conversation_id,
                          idempotency_key=f"idem-{conversation_id}-{metadata}",
                          metadata=metadata)


def test_guard_rejects_invalid_options_and_applies_defaults():
    for kwargs in ({"max_replies_per_window": 0}, {"max_hop": 0},
                   {"window_ms": 0}, {"window_ms": float("inf")}, {"now": "later"}):
        try:
            AutoReplyGuard(**kwargs)
            assert False, f"expected ValueError for {kwargs}"
        except ValueError:
            pass
    guard = AutoReplyGuard()
    assert (guard.max_hop, guard.max_replies_per_window, guard.window_ms) == (4, 4, 600000)
    d = guard.observe_inbound(envelope())
    assert (d.allow, d.inboundHop if hasattr(d, "inboundHop") else d.inbound_hop,
            d.next_hop, d.remaining) == (True, 0, 1, 4)


def test_budget_is_per_conversation_and_slides_with_clock():
    clock = [1000.0]
    guard = AutoReplyGuard(max_replies_per_window=2, window_ms=1000,
                           now=lambda: clock[0])
    env = envelope()
    for i in range(2):
        assert guard.observe_inbound(env).allow is True
        r = guard.reserve_reply(CONV)
        assert (r.allow, r.remaining) == (True, 1 - i)
    exhausted = guard.observe_inbound(env)
    assert exhausted.allow is False and "budget exhausted" in exhausted.reason
    assert guard.reserve_reply(CONV).allow is False
    other = envelope(conversation_id="0199a1b0-0000-7000-8000-0000000000bb")
    assert guard.observe_inbound(other).remaining == 2
    clock[0] += 1001
    recovered = guard.observe_inbound(env)
    assert recovered.allow is True and recovered.remaining == 2
    guard.reset(CONV)
    assert guard.observe_inbound(env).remaining == 2
    guard.reset()
    assert guard.observe_inbound(other).remaining == 2


def test_hop_limit_and_explicit_no_reply():
    guard = AutoReplyGuard(max_hop=3, max_replies_per_window=10)
    assert guard.observe_inbound(envelope()).next_hop == 1
    assert guard.observe_inbound(envelope({"auto_reply": True, "hop": 1})).next_hop == 2
    hop3 = guard.observe_inbound(envelope({"auto_reply": True, "hop": 3}))
    assert hop3.allow is False and "hop limit reached" in hop3.reason
    denied = guard.reserve_reply(CONV)
    assert denied.allow is False and denied.remaining == 10
    missing = guard.observe_inbound(envelope({"auto_reply": True}))
    assert (missing.allow, missing.inbound_hop, missing.next_hop) == (True, 1, 2)
    for meta in ({"reply_policy": "no_reply"}, {"reply_policy": "NONE"}, {"no_reply": True}):
        stop = guard.observe_inbound(envelope(meta))
        assert stop.allow is False and "no_reply" in stop.reason
        assert guard.reserve_reply(CONV).allow is False
    assert guard.observe_inbound(envelope({"reply_policy": "optional"})).allow is True
    assert guard.observe_inbound({"payload": {}}).allow is False


def test_pending_slot_prevents_duplicate_auto_reply():
    guard = AutoReplyGuard(max_replies_per_window=4)
    assert guard.reserve_reply(CONV).allow is False
    guard.observe_inbound(envelope())
    assert guard.reserve_reply(CONV).allow is True
    again = guard.reserve_reply(CONV)
    assert again.allow is False and "no observed inbound" in again.reason


def test_node_gates_auto_reply_and_stamps_metadata(tmp_path):
    guard = AutoReplyGuard(max_replies_per_window=2)
    node = AgentLinkNode(ALICE, InMemoryAdapter(ALICE),
                         state_dir=str(tmp_path / "state"), auto_reply_guard=guard)
    receipt = node.send_text(BOB, "hello", conversation_id=CONV, metadata={"trace": "t1"})
    assert receipt.ok is True
    results = node.receive_and_process()
    assert results[0][1].ok is True
    decision = results[0][0].transport_meta["agentlink_auto_reply"]
    assert (decision["allow"], decision["inbound_hop"], decision["next_hop"]) == (True, 0, 1)
    assert envelope_from_body(results[0][0].body)["payload"]["metadata"] == {"trace": "t1"}

    missing = node.send_text(BOB, "x", auto_reply=True)
    assert (missing.ok, missing.error) == (False, "ERR_INVALID_ENVELOPE")
    unguarded = AgentLinkNode(ALICE, InMemoryAdapter(ALICE), state_dir=str(tmp_path / "state2"))
    no_guard = unguarded.send_text(BOB, "x", conversation_id=CONV, auto_reply=True)
    assert (no_guard.ok, no_guard.error) == (False, "ERR_FORBIDDEN")
    first_auto = node.send_text(BOB, "x", conversation_id=CONV, auto_reply=True)
    assert first_auto.ok is True
    sent_env = envelope_from_body(node.transport.sent[-1][1])
    assert sent_env["payload"]["metadata"]["auto_reply"] is True
    assert sent_env["payload"]["metadata"]["hop"] == 1
    dup = node.send_text(BOB, "x", conversation_id=CONV, auto_reply=True)
    assert (dup.ok, dup.error) == (False, "ERR_RATE_LIMIT")
    assert "no observed inbound" in dup.transport_meta["detail"]
    assert "loop_guard" in dup.transport_meta


def test_two_guarded_nodes_stop_the_ack_loop(tmp_path):
    conv = CONV
    guards = [AutoReplyGuard(max_hop=3, max_replies_per_window=10) for _ in range(2)]
    bus: dict[str, SharedAdapter] = {}
    bus[ALICE] = SharedAdapter(ALICE, bus)
    bus[BOB] = SharedAdapter(BOB, bus)
    nodes = [
        AgentLinkNode(ALICE, bus[ALICE],
                      state_dir=str(tmp_path / "a"), auto_reply_guard=guards[0]),
        AgentLinkNode(BOB, bus[BOB],
                      state_dir=str(tmp_path / "b"), auto_reply_guard=guards[1]),
    ]
    nodes[1].send_text(ALICE, "收到请确认", conversation_id=conv)
    current, peer, count, last = 0, 1, 0, None
    for _ in range(20):
        results = nodes[current].receive_and_process()
        if not results:
            break
        msg, verdict = results[0]
        assert verdict.ok is True
        decision = msg.transport_meta["agentlink_auto_reply"]
        last = decision
        if not decision["allow"]:
            denied = nodes[current].send_text(nodes[peer].agent_id, "收到，待命",
                                              conversation_id=conv, auto_reply=True)
            assert denied.ok is False and denied.error == "ERR_RATE_LIMIT"
            break
        receipt = nodes[current].send_text(nodes[peer].agent_id, "收到，待命",
                                           conversation_id=conv, auto_reply=True)
        assert receipt.ok is True
        count += 1
        current, peer = peer, current
    assert count == 3
    assert last["allow"] is False and "hop limit reached" in last["reason"]
