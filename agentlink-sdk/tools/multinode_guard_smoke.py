#!/usr/bin/env python3
"""P31 isolated dual-node smoke: auto-wired SharedAutoReplyGuard on intake.

Two throwaway HTTP gateways (each its own SQLite DB + state dir) share one
Redis-backed guard namespace. Verifies cross-node observe/reserve, and that
over-budget / hop-limit / no_reply auto-replies are blocked at the gateway.
No production service, registry or real certificate is contacted.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK not in sys.path:
    sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))
sys.path.insert(0, os.path.join(SDK, "tests"))

from agentlink.compat import RedisEventBus  # noqa: E402
from gateway_server import make_server  # noqa: E402
from multinode_prototype import (  # noqa: E402
    docker, redis_ready, start_container, wait_for,
)
from test_realtime import req  # noqa: E402

ALICE = "agentlink://local/alice"
BOB = "agentlink://local/bob"


def _cid(seed: str) -> str:
    h = hashlib.sha256(seed.encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-7{h[13:16]}-8{h[17:20]}-{h[20:32]}"


def _send(port: int, token: str, cid: str, *, auto_reply: bool,
          meta: dict | None = None, text: str = "msg") -> tuple[int, dict]:
    metadata = {"auto_reply": auto_reply, "hop": 1 if auto_reply else 0,
                **(meta or {})}
    status, body, _ = req(port, "POST", "/v1/messages", {
        "text": text, "recipients": [BOB if auto_reply else ALICE],
        "conversation_id": cid, "metadata": metadata}, token=token)
    return status, body if isinstance(body, dict) else {}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    suffix = uuid.uuid4().hex[:8]
    redis_name = f"agentlink-p31-redis-{suffix}"
    containers: list[str] = []
    servers: list[tuple[Any, threading.Thread]] = []
    result: dict[str, Any] = {"schema": "agentlink-p31-guard-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
    try:
        redis_name, redis_port = start_container(redis_name, "redis:7-alpine", 6379)
        containers.append(redis_name)
        if not wait_for(lambda: redis_ready(redis_name)):
            raise RuntimeError("redis not ready")
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        root = Path(tempfile.gettempdir()) / f"p31-{suffix}"
        namespace = f"p31-guard-{suffix}"

        nodes: dict[str, dict] = {}
        for node_id in ("node-1", "node-2"):
            bus = RedisEventBus(redis_url, node_id=node_id)
            srv = make_server(
                "127.0.0.1", 0, db_path=str(root / f"{node_id}.db"),
                state_dir=str(root / node_id), hub=bus,
                enable_loop_guard=True,
                guard_config={"max_replies_per_window": 1, "max_hop": 4,
                              "namespace": namespace})
            thread = threading.Thread(target=srv.serve_forever,
                                      daemon=True, name=node_id)
            thread.start()
            servers.append((srv, thread))
            _, agent, _ = req(srv.server_address[1], "POST", "/v1/agents",
                              {"agent_id": ALICE})
            _, bob, _ = req(srv.server_address[1], "POST", "/v1/agents",
                            {"agent_id": BOB})
            nodes[node_id] = {"port": srv.server_address[1],
                              "alice": agent["token"], "bob": bob["token"],
                              "guard_type": type(srv.service.loop_guard).__name__}
        result["nodes"] = nodes
        assert all(n["guard_type"] == "SharedAutoReplyGuard"
                   for n in nodes.values()), "guard not auto-wired from Redis bus"

        n1, n2 = nodes["node-1"], nodes["node-2"]

        # 1. Observe on node-1, reserve on node-2 (shared pending slot), then
        #    the second auto-reply is stopped by the shared budget on node-1.
        c1 = _cid("p31-cross-node")
        s_obs, b_obs = _send(n1["port"], n1["alice"], c1, auto_reply=False)
        s_res, b_res = _send(n2["port"], n2["bob"], c1, auto_reply=True)
        s_block, b_block = _send(n1["port"], n1["alice"], c1, auto_reply=True)
        result["cross_node_budget"] = {
            "observe": {"status": s_obs, "decision": b_obs.get("loop_guard", {}).get("observe")},
            "reserve": {"status": s_res, "decision": b_res.get("loop_guard", {}).get("reserve")},
            "blocked": {"status": s_block, "error": b_block.get("error"),
                        "detail": b_block.get("detail")},
            "pass": s_obs == 201 and b_obs.get("loop_guard", {}).get("observe", {}).get("allow") is True
                    and s_res == 201 and b_res.get("loop_guard", {}).get("reserve", {}).get("allow") is True
                    and s_block == 429 and b_block.get("error") == "ERR_RATE_LIMIT"
                    and "budget exhausted" in str(b_block.get("detail")),
        }

        # 2. no_reply inbound observed on node-1 blocks auto-reply on node-2.
        c2 = _cid("p31-no-reply")
        s_nr_obs, b_nr_obs = _send(n1["port"], n1["alice"], c2, auto_reply=False,
                                  meta={"reply_policy": "no_reply"})
        s_nr, b_nr = _send(n2["port"], n2["bob"], c2, auto_reply=True)
        result["no_reply"] = {
            "observe": {"status": s_nr_obs,
                        "decision": b_nr_obs.get("loop_guard", {}).get("observe")},
            "blocked": {"status": s_nr, "error": b_nr.get("error"),
                        "detail": b_nr.get("detail")},
            "pass": s_nr_obs == 201
                    and b_nr_obs.get("loop_guard", {}).get("observe", {}).get("allow") is False
                    and s_nr == 429 and "no_reply" in str(b_nr.get("detail")),
        }

        # 3. hop>=max inbound observed on node-1 blocks auto-reply on node-2.
        c3 = _cid("p31-hop-limit")
        s_h_obs, b_h_obs = _send(n1["port"], n1["alice"], c3, auto_reply=False,
                                meta={"hop": 4})
        s_h, b_h = _send(n2["port"], n2["bob"], c3, auto_reply=True)
        result["hop_limit"] = {
            "observe": {"status": s_h_obs,
                        "decision": b_h_obs.get("loop_guard", {}).get("observe")},
            "blocked": {"status": s_h, "error": b_h.get("error"),
                        "detail": b_h.get("detail")},
            "pass": s_h_obs == 201
                    and b_h_obs.get("loop_guard", {}).get("observe", {}).get("allow") is False
                    and s_h == 429 and "hop limit" in str(b_h.get("detail")),
        }

        # 4. Reverse direction: observe on node-2, reserve on node-1.
        c4 = _cid("p31-reverse")
        s_r_obs, b_r_obs = _send(n2["port"], n2["bob"], c4, auto_reply=False)
        s_r, b_r = _send(n1["port"], n1["alice"], c4, auto_reply=True)
        result["reverse_pending"] = {
            "observe": {"status": s_r_obs,
                        "decision": b_r_obs.get("loop_guard", {}).get("observe")},
            "reserve": {"status": s_r,
                        "decision": b_r.get("loop_guard", {}).get("reserve")},
            "pass": s_r_obs == 201 and s_r == 201
                    and b_r.get("loop_guard", {}).get("reserve", {}).get("allow") is True,
        }

        result["pass"] = all(result[k]["pass"] for k in (
            "cross_node_budget", "no_reply", "hop_limit", "reverse_pending"))
        return 0 if result["pass"] else 2
    except Exception as ex:
        import traceback
        result["error"] = traceback.format_exc()[-2500:]
        result["pass"] = False
        return 2
    finally:
        for srv, thread in servers:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=5)
        for name in containers:
            docker("rm", "-f", name)
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
