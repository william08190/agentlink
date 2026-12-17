#!/usr/bin/env python3
"""P29 isolated DLQ management smoke: replay, idempotency, delete, export, alert."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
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

from bench_reliability import SseReader  # noqa: E402
from gateway_server import make_server  # noqa: E402
from multinode_prototype import docker, pg_ready, start_container, wait_for  # noqa: E402
from test_realtime import req  # noqa: E402

ALICE = "agentlink://local/alice"
BOB = "agentlink://local/bob"


def wait_for_fn(predicate, timeout: float, label: str):
    end = time.time() + timeout
    while time.time() < end:
        value = predicate()
        if value:
            return value
        time.sleep(0.25)
    raise TimeoutError(f"timeout waiting for {label}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    suffix = uuid.uuid4().hex[:8]
    pg_name = f"agentlink-p29-pg-{suffix}"
    redis_name = f"agentlink-p29-redis-{suffix}"
    containers: list[str] = []
    servers: list[tuple[Any, threading.Thread]] = []
    result: dict[str, Any] = {"schema": "agentlink-p29-dlq-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
    try:
        pg_name, pg_port = start_container(
            pg_name, "postgres:16-alpine", 5432,
            ["-e", "POSTGRES_PASSWORD=agentlink-test"])
        containers.append(pg_name)
        redis_name, redis_port = start_container(redis_name, "redis:7-alpine", 6379)
        containers.append(redis_name)
        if not wait_for(lambda: pg_ready(pg_name)):
            raise RuntimeError("postgres not ready")
        time.sleep(2.0)
        dsn = (f"dbname=postgres user=postgres password=agentlink-test "
               f"host=127.0.0.1 port={pg_port}")
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        root = Path(tempfile.gettempdir()) / f"p29-{suffix}"
        os.environ["AGENTLINK_DLQ_WARN_THRESHOLD"] = "1"
        srv = make_server("127.0.0.1", 0, db_path=str(root / "gateway.db"),
                          state_dir=str(root / "state"), backend="postgres",
                          pg_dsn=dsn, redis_url=redis_url)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        servers.append((srv, thread))
        port = srv.server_address[1]
        result["ports"] = {"gateway": port, "postgres": pg_port, "redis": redis_port}

        _, a, _ = req(port, "POST", "/v1/agents", {"agent_id": ALICE})
        _, b, _ = req(port, "POST", "/v1/agents", {"agent_id": BOB})
        alice_token, bob_token = a["token"], b["token"]
        assert alice_token  # used only for authenticated management calls

        events: list[dict] = []
        reader = SseReader(port, bob_token, on_event=lambda e: events.append(e))
        reader.start()
        if not reader.ready.wait(timeout=10) or reader.error:
            raise RuntimeError("SSE reader failed: " + reader.error)
        time.sleep(0.3)
        bus = srv.service.bus
        stream = bus._stream(BOB)
        client = Redis.from_url(redis_url, decode_responses=True)

        # 1) poison -> DLQ, export, alert metric
        client.xadd(stream, {"data": "not-json"})
        client.close()
        entries = wait_for_fn(lambda: bus.dead_letters(10) or None, 15, "dlq entry")
        dlq_id = entries[0]["dlq_id"]
        st_export, exported, _ = req(port, "GET", "/v1/dead-letters/export", token=bob_token)
        st_metrics, metrics, _ = req(port, "GET", "/v1/metrics", token=bob_token)
        result["poison_and_alert"] = {
            "dlq_id": dlq_id, "reason": entries[0].get("reason"),
            "export_status": st_export, "export_count": exported.get("count"),
            "metrics_status": st_metrics,
            "dlq_depth": metrics.get("dlq_depth"),
            "dlq_alert": metrics.get("dlq_alert"),
            "threshold": metrics.get("dlq_warn_threshold"),
            "pass": st_export == 200 and exported.get("count", 0) >= 1
                    and st_metrics == 200 and metrics.get("dlq_alert") is True,
        }

        # 2) replay with a repaired payload -> delivered exactly once
        fixed_mid = "P29-FIXED-" + uuid.uuid4().hex[:8]
        patch = {
            "agent_id": BOB, "type": "message", "seq": 0,
            "payload": {"message_id": fixed_mid, "text": "repaired payload"},
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        st_replay, replay, _ = req(
            port, "POST", "/v1/dead-letters/replay",
            {"ids": [dlq_id], "patch": patch}, token=alice_token)
        wait_for_fn(lambda: [e for e in events
                             if ((e.get("payload") or {}).get("message_id") == fixed_mid)]
                    or None, 10, "replayed event delivered")
        delivered = [e for e in events
                     if ((e.get("payload") or {}).get("message_id") == fixed_mid)]
        time.sleep(0.5)
        delivered_after = [e for e in events
                           if ((e.get("payload") or {}).get("message_id") == fixed_mid)]
        st_replay2, replay2, _ = req(
            port, "POST", "/v1/dead-letters/replay",
            {"id": dlq_id, "patch": patch}, token=alice_token)
        result["replay"] = {
            "status": st_replay, "replayed": replay.get("replayed"),
            "delivered": len(delivered), "delivered_after_second": len(delivered_after),
            "second_status": st_replay2, "second_already": replay2.get("already"),
            "pass": st_replay == 200 and dlq_id in (replay.get("replayed") or [])
                    and len(delivered) == 1 and len(delivered_after) == 1
                    and dlq_id in (replay2.get("already") or []),
        }

        # 3) delete another poison entry + CLI export/list
        client = Redis.from_url(redis_url, decode_responses=True)
        client.xadd(stream, {"data": "second-poison"})
        client.close()
        entries2 = wait_for_fn(lambda: bus.dead_letters(10) or None, 15, "second dlq entry")
        dlq_id2 = entries2[0]["dlq_id"]
        st_del, deleted, _ = req(port, "DELETE", f"/v1/dead-letters/{dlq_id2}",
                                 token=alice_token)
        time.sleep(0.3)
        remaining = bus.dead_letters(10)
        cli = subprocess.run([sys.executable, os.path.join(SDK, "tools", "dlq_cli.py"),
                              "--redis-url", redis_url, "list"],
                             capture_output=True, text=True, timeout=30)
        result["delete_and_cli"] = {
            "delete_status": st_del, "deleted": deleted.get("deleted"),
            "remaining": len(remaining), "cli_returncode": cli.returncode,
            "cli_output": cli.stdout[:300],
            "pass": st_del == 200 and deleted.get("deleted") is True
                    and not any(e["dlq_id"] == dlq_id2 for e in remaining)
                    and cli.returncode == 0,
        }

        reader.close()
        result["pass"] = all(item.get("pass") for item in (
            result["poison_and_alert"], result["replay"], result["delete_and_cli"]))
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
