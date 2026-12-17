#!/usr/bin/env python3
"""Quickstart: send an AgentLink envelope through the aWeb adapter.

Requires the local aWeb stack (agentlink-poc/vendor/aweb/server) running.
"""
import os
import sys
import time

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)

from agentlink import AgentLinkNode, envelope_from_body
from adapters import AwebAdapter

POC = os.path.normpath(os.path.join(SDK, "..", "agentlink-poc"))
AW = os.path.join(POC, "tools", "node_modules", ".bin", "aw")
ALICE = os.path.join(POC, "workspaces", "alice")
BOB = os.path.join(POC, "workspaces", "bob")
AID_ALICE = "agentlink://local/alice"
AID_BOB = "agentlink://local/bob"
STATE = os.path.join(SDK, ".quickstart-state")


def build(ws, aid, name):
    adapter = AwebAdapter(aw_bin=AW, workspace_dir=ws, agent_id=aid)
    return AgentLinkNode(aid, adapter, state_dir=os.path.join(STATE, name),
                         address_book={AID_BOB: "bob", AID_ALICE: "alice"})


def main():
    alice, bob = build(ALICE, AID_ALICE, "alice"), build(BOB, AID_BOB, "bob")

    print("1) alice -> bob: signed-free text (data only)")
    r = alice.send_text(AID_BOB, "你好 bob，这是 AgentLink SDK 的快速开始消息。",
                        idempotency_key=f"qs-{int(time.time())}")
    print("   send:", {"ok": r.ok, "status": r.status, "mid": (r.transport_message_id or "")[:8]})

    print("2) bob receives + validates")
    deadline = time.time() + 30
    while time.time() < deadline:
        results = bob.receive_and_process()
        if results:
            for msg, v in results:
                print("   verdict:", {"ok": v.ok, "state": v.state,
                                       "error": v.error, "control_executed": v.control_executed})
                if v.ok:
                    env = envelope_from_body(msg.body)
                    print("   from:", env["sender"], "| text:", env["payload"]["parts"][0]["text"])
            break
        time.sleep(1)
    else:
        print("   no message received within 30s")


if __name__ == "__main__":
    main()
