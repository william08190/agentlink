#!/usr/bin/env python3
"""P27 isolated Redis Streams smoke: group/ACK/reclaim/DLQ/idempotency.

Two HTTP nodes share a throwaway PostgreSQL + Redis pair. The production
SQLite backend, gateway 8800, console 8791, bridge and Hermes are untouched.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from redis import Redis

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK not in sys.path:
    sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))
sys.path.insert(0, os.path.join(SDK, "tests"))

from agentlink import KeyStore, build_envelope, sign_envelope  # noqa: E402
from gateway_server import make_server  # noqa: E402
from multinode_prototype import (  # noqa: E402
    docker, pg_ready, redis_ready, start_container, wait_for,
)
from multinode_api_smoke import sse_collect  # noqa: E402
from test_realtime import req  # noqa: E402

ALICE = "agentlink://local/alice"
BOB = "agentlink://local/bob"


def start_http(root: Path, name: str, dsn: str, redis_url: str):
    srv = make_server("127.0.0.1", 0, db_path=str(root / f"{name}.db"),
                      state_dir=str(root / name), backend="postgres",
                      pg_dsn=dsn, redis_url=redis_url)
    thread = threading.Thread(target=srv.serve_forever, daemon=True, name=name)
    thread.start()
    return srv, thread, srv.server_address[1]


def wait_for_event(q, predicate, timeout: float = 10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            event = q.get(timeout=0.5)
        except Exception:
            continue
        if predicate(event):
            return event
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    suffix = f"{os.getpid()}-{uuid.uuid4().hex[:6]}"
    pg_name = f"agentlink-p27-pg-{suffix}"
    redis_name = f"agentlink-p27-redis-{suffix}"
    containers: list[str] = []
    servers: list[tuple[Any, threading.Thread]] = []
    result: dict[str, Any] = {"schema": "agentlink-p27-streams-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
    try:
        pg_name, pg_port = start_container(
            pg_name, "postgres:16-alpine", 5432,
            ["-e", "POSTGRES_PASSWORD=agentlink-test"])
        containers.append(pg_name)
        redis_name, redis_port = start_container(redis_name, "redis:7-alpine", 6379)
        containers.append(redis_name)
        if not wait_for(lambda: pg_ready(pg_name)) or not wait_for(lambda: redis_ready(redis_name)):
            raise RuntimeError("containers not ready")
        time.sleep(2.0)
        dsn = (f"dbname=postgres user=postgres password=agentlink-test "
               f"host=127.0.0.1 port={pg_port}")
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        root = Path(tempfile.gettempdir()) / f"p27-{suffix}"
        node1, t1, port1 = start_http(root, "node1", dsn, redis_url)
        node2, t2, port2 = start_http(root, "node2", dsn, redis_url)
        servers += [(node1, t1), (node2, t2)]
        result["ports"] = {"node1": port1, "node2": port2,
                           "postgres": pg_port, "redis": redis_port}

        _, a, _ = req(port1, "POST", "/v1/agents", {"agent_id": ALICE})
        _, b, _ = req(port1, "POST", "/v1/agents", {"agent_id": BOB})
        alice_token, bob_token = a["token"], b["token"]
        keystore = KeyStore.load_or_create(str(root / "alice.json"), ALICE)

        # 1) cross-node delivery via HTTP + SSE
        received: list[dict] = []
        errors: list[str] = []
        debug: list[str] = []
        reader = threading.Thread(target=sse_collect,
                                  args=(port2, bob_token, [], received, errors, debug),
                                  daemon=True)
        reader.start()
        time.sleep(0.8)
        envelope = sign_envelope(build_envelope(
            sender=ALICE, recipients=[BOB], text="P27 streams"), keystore)
        st, sent, _ = req(port1, "POST", "/v1/messages",
                          {"envelope": envelope}, token=alice_token)
        result["send_debug"] = {"status": st, "body": sent}
        mid = str(sent["message_id"])
        deadline = time.time() + 12
        while time.time() < deadline and not received:
            time.sleep(0.05)
        reader.join(timeout=3)
        result["cross_node"] = {
            "send_status": st, "message_id": mid,
            "received": any(str((e.get("payload") or {}).get("message_id")) == mid
                            for e in received),
            "errors": errors,
        }
        result["cross_node"]["pass"] = result["cross_node"]["received"] and not errors

        # 2) consumer dropout -> pending reclaim
        bus = node2.service.bus
        q1 = bus.subscribe(BOB)
        pending_mid = "P27-PENDING-" + uuid.uuid4().hex[:8]
        bus.publish({"agent_id": BOB, "type": "message", "seq": 0,
                     "payload": {"message_id": pending_mid},
                     "created_at": datetime.now(timezone.utc).isoformat()})
        first = wait_for_event(q1, lambda e: ((e.payload or {}).get("message_id")
                                              == pending_mid), timeout=8)
        bus.unsubscribe(BOB, q1)  # no ACK: entry stays in PEL
        time.sleep(2.5)  # > min_idle_ms default 2000
        q2 = bus.subscribe(BOB)
        reclaimed = wait_for_event(
            q2, lambda e: ((e.payload or {}).get("message_id") == pending_mid
                           and getattr(e, "entry_id", None)
                           == getattr(first, "entry_id", None)), timeout=12)
        acked = bool(reclaimed and bus.ack(reclaimed))
        bus.unsubscribe(BOB, q2)
        result["pending_reclaim"] = {
            "message_id": pending_mid,
            "entry_id": getattr(first, "entry_id", None),
            "reclaimed": bool(reclaimed), "acked": acked,
            "pass": bool(first and reclaimed and acked),
        }

        # 3) poison message -> retries exhausted -> dead letter
        client = Redis.from_url(redis_url, decode_responses=True)
        stream = bus._stream(BOB)
        client.xadd(stream, {"data": "definitely-not-json"})
        client.close()
        q3 = bus.subscribe(BOB)
        deadline = time.time() + 20
        dlq: list[dict] = []
        while time.time() < deadline:
            dlq = bus.dead_letters(limit=20)
            if any(item.get("reason", "").startswith("JSONDecodeError") for item in dlq):
                break
            time.sleep(0.5)
        bus.unsubscribe(BOB, q3)
        st_dlq, dlq_http, _ = req(port2, "GET", "/v1/dead-letters", token=bob_token)
        result["dead_letter"] = {
            "entries": dlq[:3], "http_status": st_dlq,
            "http_count": dlq_http.get("count"),
            "pass": any(item.get("reason", "").startswith("JSONDecodeError")
                        for item in dlq) and st_dlq == 200,
        }

        # 4) duplicate idempotency: same key must not persist twice
        idem_key = "p27-" + uuid.uuid4().hex
        common = dict(sender=ALICE, recipients=[BOB], text="duplicate",
                      idempotency_key=idem_key)
        st1, out1, _ = req(port1, "POST", "/v1/messages", common, token=alice_token)
        st2, out2, _ = req(port1, "POST", "/v1/messages", common, token=alice_token)
        _, inbox, _ = req(port1, "GET", "/v1/messages/inbox?unread=false", token=bob_token)
        copies = [m for m in inbox.get("messages", [])
                  if m.get("message_id") == out1.get("message_id")]
        result["idempotency"] = {
            "statuses": [st1, st2], "second_error": out2.get("error"),
            "persisted_copies": len(copies),
            "pass": st1 == 201 and st2 == 409 and len(copies) == 1,
        }

        result["pass"] = all(item.get("pass") for item in (
            result["cross_node"], result["pending_reclaim"],
            result["dead_letter"], result["idempotency"]))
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
