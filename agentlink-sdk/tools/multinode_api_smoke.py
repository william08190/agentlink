#!/usr/bin/env python3
"""P26 isolated HTTP-level multi-node smoke (SQLite default untouched).

Starts two HTTP gateway processes backed by the same throwaway PostgreSQL +
Redis containers, verifies cross-node SSE delivery and protocol-gate blocking
of unapproved sensitive actions. No production service is contacted.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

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


def sse_collect(port: int, token: str, expected: list[str],
                received: list[dict], errors: list[str], debug: list[str]):
    import http.client
    import ssl
    # Plain HTTP here: this is a loopback test behind no reverse proxy.
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request("GET", "/v1/events?token=" + token,
                     headers={"Accept": "text/event-stream"})
        resp = conn.getresponse()
        if resp.status != 200:
            errors.append(f"SSE HTTP {resp.status}")
            return
        event_type = ""
        data = ""
        while True:
            line = resp.fp.readline()
            if not line:
                return
            text = line.decode("utf-8", "replace").rstrip("\r\n")
            if text == "":
                if data:
                    try:
                        obj = json.loads(data)
                    except ValueError:
                        obj = None
                    if isinstance(obj, dict):
                        debug.append(str(obj.get("type")))
                    if isinstance(obj, dict) and obj.get("type") == "message":
                        received.append(obj)
                        return
                event_type, data = "", ""
            elif text.startswith("event: "):
                event_type = text[7:]
            elif text.startswith("data: "):
                data = text[6:]
    except Exception as ex:  # pragma: no cover
        errors.append(f"{type(ex).__name__}: {str(ex)[:120]}")
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    suffix = f"{os.getpid()}-{uuid.uuid4().hex[:6]}"
    pg_name = f"agentlink-p26-pg-{suffix}"
    redis_name = f"agentlink-p26-redis-{suffix}"
    containers: list[str] = []
    servers: list[tuple[Any, threading.Thread]] = []
    result: dict[str, Any] = {"schema": "agentlink-p26-api-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
    try:
        pg_name, pg_port = start_container(
            pg_name, "postgres:16-alpine", 5432,
            ["-e", "POSTGRES_PASSWORD=agentlink-test"])
        containers.append(pg_name)
        redis_name, redis_port = start_container(
            redis_name, "redis:7-alpine", 6379)
        containers.append(redis_name)
        if not wait_for(lambda: pg_ready(pg_name)):
            raise RuntimeError("postgres not ready")
        if not wait_for(lambda: redis_ready(redis_name)):
            raise RuntimeError("redis not ready")
        time.sleep(2.0)
        dsn = (f"dbname=postgres user=postgres password=agentlink-test "
               f"host=127.0.0.1 port={pg_port}")
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        result["containers"] = {"postgres_port": pg_port, "redis_port": redis_port}

        node1, t1, port1 = start_http(Path(tempfile.gettempdir()) / f"p26-{suffix}",
                                      "node1", dsn, redis_url)
        node2, t2, port2 = start_http(Path(tempfile.gettempdir()) / f"p26-{suffix}",
                                      "node2", dsn, redis_url)
        servers += [(node1, t1), (node2, t2)]
        result["http_ports"] = {"node1": port1, "node2": port2}
        result["health"] = {
            "node1": req(port1, "GET", "/healthz")[0],
            "node2": req(port2, "GET", "/healthz")[0],
        }

        _, a, _ = req(port1, "POST", "/v1/agents", {"agent_id": ALICE})
        _, b, _ = req(port1, "POST", "/v1/agents", {"agent_id": BOB})
        alice_token, bob_token = a["token"], b["token"]

        keystore = KeyStore.load_or_create(
            os.path.join(tempfile.gettempdir(), f"p26-{suffix}-alice.json"), ALICE)
        envelope = sign_envelope(build_envelope(
            sender=ALICE, recipients=[BOB], text="P26 cross-node HTTP"), keystore)
        received: list[dict] = []
        errors: list[str] = []
        debug: list[str] = []
        expected: list[str] = []
        reader = threading.Thread(target=sse_collect,
                                  args=(port2, bob_token, expected, received, errors, debug),
                                  daemon=True)
        reader.start()
        time.sleep(0.6)  # let the Redis subscription become active on node2
        # Warm the subscription: consume the subscribe ack before the real event.
        node2.service.bus.publish({
            "agent_id": BOB, "type": "preflight", "payload": {}, "seq": 0,
            "created_at": datetime.now(timezone.utc).isoformat()})
        time.sleep(0.2)
        st, sent, _ = req(port1, "POST", "/v1/messages",
                          {"envelope": envelope}, token=alice_token)
        mid = sent["message_id"]
        deadline = time.time() + 12
        while time.time() < deadline and not received:
            time.sleep(0.05)
        reader.join(timeout=3)
        matched = [e for e in received
                   if str((e.get("payload") or {}).get("message_id") or "") == mid]
        result["cross_node_http"] = {
            "send_status": st, "message_id": mid,
            "received_on_node2": bool(matched), "errors": errors,
            "event_types_seen": debug[:20],
            "received_message_ids": [str((e.get("payload") or {}).get("message_id"))
                                     for e in received[:5]],
            "pass": st == 201 and bool(matched) and not errors,
        }

        expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        control = {"action": "grant_permission", "target": BOB,
                   "args": {"scope": "shell.exec"}, "risk": "high",
                   "approval": {"required": True, "status": "pending",
                                "expires_at": expires}}
        unsigned = build_envelope(sender=ALICE, recipients=[BOB],
                                  text="sensitive", extra={"control": control})
        st_u, out_u, _ = req(port1, "POST", "/v1/messages",
                             {"envelope": unsigned}, token=alice_token)
        signed_pending = sign_envelope(unsigned, keystore)
        st_p, out_p, _ = req(port1, "POST", "/v1/messages",
                             {"envelope": signed_pending}, token=alice_token)
        result["sensitive_block"] = {
            "unsigned_status": st_u, "unsigned_code": out_u.get("error"),
            "signed_pending_status": st_p, "signed_pending_code": out_p.get("error"),
            "pass": st_u == 400 and out_u.get("error") == "ERR_IDENTITY_UNVERIFIED"
                    and st_p == 400 and out_p.get("error") == "ERR_APPROVAL_REQUIRED",
        }
        result["pass"] = (result["health"]["node1"] == 200 and
                          result["health"]["node2"] == 200 and
                          result["cross_node_http"]["pass"] and
                          result["sensitive_block"]["pass"])
        return 0 if result["pass"] else 2
    except Exception as ex:
        result["error"] = f"{type(ex).__name__}: {str(ex)[:300]}"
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
