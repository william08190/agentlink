#!/usr/bin/env python3
"""P30 isolated smoke: cross-node Presence aggregation + shared loop guard."""
from __future__ import annotations

import argparse
import json
import os
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import sys
if SDK not in sys.path:
    sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))
sys.path.insert(0, os.path.join(SDK, "tests"))

from agentlink.compat import RedisEventBus, SharedAutoReplyGuard  # noqa: E402
from bench_reliability import SseReader  # noqa: E402
from gateway_server import make_server  # noqa: E402
from multinode_prototype import docker, redis_ready, start_container, wait_for  # noqa: E402
from test_realtime import req  # noqa: E402

BOB = "agentlink://local/bob"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    suffix = uuid.uuid4().hex[:8]
    redis_name = f"agentlink-p30-redis-{suffix}"
    containers: list[str] = []
    servers: list[tuple[Any, threading.Thread]] = []
    readers: list[SseReader] = []
    result: dict[str, Any] = {"schema": "agentlink-p30-presence-guard-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
    try:
        redis_name, redis_port = start_container(redis_name, "redis:7-alpine", 6379)
        containers.append(redis_name)
        if not wait_for(lambda: redis_ready(redis_name)):
            raise RuntimeError("redis not ready")
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        root = Path(tempfile.gettempdir()) / f"p30-{suffix}"

        nodes: list[dict] = []
        for node_id in ("node-1", "node-2"):
            bus = RedisEventBus(redis_url, node_id=node_id)
            srv = make_server("127.0.0.1", 0, db_path=str(root / f"{node_id}.db"),
                              state_dir=str(root / node_id), hub=bus)
            thread = threading.Thread(target=srv.serve_forever, daemon=True, name=node_id)
            thread.start()
            servers.append((srv, thread))
            _, token, _ = req(srv.server_address[1], "POST", "/v1/agents",
                              {"agent_id": BOB})
            nodes.append({"id": node_id, "port": srv.server_address[1],
                          "token": token["token"], "bus": bus})
        result["ports"] = {n["id"]: n["port"] for n in nodes}

        # Two live SSE connections: one per node, same agent identity.
        for node in nodes:
            reader = SseReader(node["port"], node["token"])
            reader.start()
            if not reader.ready.wait(timeout=10) or reader.error:
                raise RuntimeError(f"SSE failed on {node['id']}: {reader.error}")
            readers.append(reader)
        time.sleep(0.5)
        presence = {}
        for node in nodes:
            st, body, _ = req(node["port"], "GET",
                              f"/v1/presence?agent_id={BOB}", token=node["token"])
            presence[node["id"]] = {"status": st, "body": body}
        first = presence["node-1"]["body"].get("presence") or {}
        second = presence["node-2"]["body"].get("presence") or {}
        expected = {"node-1", "node-2"}
        result["presence"] = {
            "snapshots": presence,
            "consistent": set(first.get("nodes") or []) == set(second.get("nodes") or []) == expected,
            "connections": [first.get("connections"), second.get("connections")],
            "pass": presence["node-1"]["status"] == 200 and presence["node-2"]["status"] == 200
                    and set(first.get("nodes") or []) == expected
                    and set(second.get("nodes") or []) == expected
                    and first.get("connections") == 2 and second.get("connections") == 2,
        }

        # Shared AutoReplyGuard: node-2 sees the budget consumed by node-1.
        guards = [SharedAutoReplyGuard(redis_url, max_replies_per_window=1,
                                       max_hop=4, namespace="p30-guard")
                  for _ in range(2)]
        env = {"conversation_id": "p30-conv",
               "payload": {"metadata": {"auto_reply": False, "hop": 0}}}
        d1 = guards[0].observe_inbound(env)
        r1 = guards[0].reserve_reply("p30-conv")
        d2 = guards[1].observe_inbound(env)
        r2 = guards[1].reserve_reply("p30-conv")
        # Pending slot is also shared: observe on node-1, reserve on node-2.
        d3 = guards[0].observe_inbound(env)
        r3 = guards[1].reserve_reply("p30-conv")
        r4 = guards[0].reserve_reply("p30-conv")
        result["loop_guard"] = {
            "node1_first": d1.to_dict(), "node1_reserve": r1.to_dict(),
            "node2_observe": d2.to_dict(), "node2_reserve": r2.to_dict(),
            "cross_node_pending": {"observe_node1": d3.to_dict(),
                                   "reserve_node2": r3.to_dict(),
                                   "reserve_again_node1": r4.to_dict()},
            "pass": d1.allow is True and r1.allow is True
                    and d2.allow is False and r2.allow is False
                    and r3.allow is False and r4.allow is False,
        }

        result["pass"] = result["presence"]["pass"] and result["loop_guard"]["pass"]
        return 0 if result["pass"] else 2
    except Exception as ex:
        import traceback
        result["error"] = traceback.format_exc()[-2500:]
        result["pass"] = False
        return 2
    finally:
        for reader in readers:
            reader.close()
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
