#!/usr/bin/env python3
"""P40 isolated smoke: atomic concurrent enqueue across two nodes (no loss,
no duplicate delivery) and cross-node counter aggregation in Redis/metrics.
Local mock webhook + throwaway Redis only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK not in sys.path:
    sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))
sys.path.insert(0, os.path.join(SDK, "tests"))

from agentlink.alerting import WebhookAlerter  # noqa: E402
from agentlink.compat import RedisAlertStateStore, RedisDrainLock, RedisEventBus  # noqa: E402
from multinode_prototype import docker, redis_ready, start_container, wait_for  # noqa: E402

SECRET = "p40-secret"


class _Hook(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.server.calls.append(json.loads(self.rfile.read(n) or b"{}"))
        self.send_response(200)
        self.end_headers()


def wait_for_fn(predicate, timeout, label):
    end = time.time() + timeout
    while time.time() < end:
        if predicate():
            return True
        time.sleep(0.1)
    raise TimeoutError(label)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    suffix = uuid.uuid4().hex[:8]
    redis_name = f"agentlink-p40-redis-{suffix}"
    containers: list[str] = []
    hook: ThreadingHTTPServer | None = None
    hook_thread: threading.Thread | None = None
    result: dict[str, Any] = {"schema": "agentlink-p40-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
    try:
        redis_name, redis_port = start_container(redis_name, "redis:7-alpine", 6379)
        containers.append(redis_name)
        if not wait_for(lambda: redis_ready(redis_name)):
            raise RuntimeError("redis not ready")
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        hook = ThreadingHTTPServer(("127.0.0.1", 0), _Hook)
        hook.calls = []
        hook_thread = threading.Thread(target=hook.serve_forever, daemon=True)
        hook_thread.start()
        hook_url = f"http://127.0.0.1:{hook.server_address[1]}/hook"

        ns = f"p40:{suffix}"
        store = RedisAlertStateStore(redis_url, namespace=ns)
        lock = RedisDrainLock(redis_url)
        common = dict(warn_threshold=1, critical_threshold=2,
                      signing_secret=SECRET, max_retries=2,
                      retry_base_ms=10, state_store=store,
                      drain_lock=lock, drain_lock_key=f"{ns}:drain")
        node_a = WebhookAlerter([hook_url], drain_owner="node-a", **common)
        node_b = WebhookAlerter([hook_url], drain_owner="node-b", **common)

        # Both nodes' deliveries fail initially -> each tries to enqueue into
        # the SAME shared queue concurrently (lock-protected reload-modify-save).
        def down(u, b, a):
            return {"url": u, "error": "mock down"}

        node_a._post = down
        node_b._post = down
        n = 12
        threads = []
        for i in range(n):
            alerter = node_a if i % 2 == 0 else node_b
            threads.append(threading.Thread(
                target=alerter.send,
                args=({"send": True, "tier": "warning",
                       "event_id": f"e{i}", "_at": float(i)},),
                daemon=True))
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        # Shared queue must contain all n records (no lost sibling enqueues).
        persisted = store.load_retries()
        distinct_events = {r.get("event_id") for r in persisted}
        result["concurrent_enqueue"] = {
            "expected": n, "persisted": len(persisted),
            "distinct_event_ids": len(distinct_events),
            "pass": len(persisted) == n and len(distinct_events) == n,
        }

        # Now make delivery succeed and drain once: every event delivered once.
        delivered_ids: list[str] = []

        def up(u, b, a):
            try:
                delivered_ids.append(json.loads(b).get("event_id"))
            except Exception:
                pass
            return {"url": u, "status": 200}

        node_a._post = up
        node_b._post = up
        drained = node_a.drain_retries(at=time.time() * 1000 + 60_000)
        result["no_duplicate_delivery"] = {
            "delivered": len(delivered_ids),
            "distinct": len(set(delivered_ids)),
            "drain_result": {k: (len(v) if isinstance(v, list) else v)
                             for k, v in drained.items()},
            "pass": len(delivered_ids) == n and len(set(delivered_ids)) == n,
        }

        # Cross-node metric aggregation: force drain-lock busy on node-b by
        # holding the lease, then both nodes must observe the shared counter.
        lock.acquire(common["drain_lock_key"], "holder", 5000)
        node_b.drain_retries(at=time.time() * 1000)   # skipped -> shared incr
        lock.release(common["drain_lock_key"], "holder")
        store_metrics = store.metrics()
        a_state = node_a.state()
        b_state = node_b.state()
        skip_shared = int(store_metrics.get("drain_lock_skipped", 0))
        result["cross_node_metrics"] = {
            "store_metrics": store_metrics,
            "node_a_view": a_state.get("drain_lock_skipped"),
            "node_b_view": b_state.get("drain_lock_skipped"),
            "node_a_cross": a_state.get("cross_node_metrics"),
            "pass": skip_shared >= 1
                    and a_state.get("drain_lock_skipped") == skip_shared
                    and b_state.get("drain_lock_skipped") == skip_shared,
        }

        # Also verify via a real bus metrics() surface.
        bus = RedisEventBus(
            redis_url, prefix=f"{ns}bus:", warn_threshold=1, critical_threshold=2,
            webhook_urls=[hook_url], webhook_secret=SECRET)
        bus.webhook_state_store = store
        bus.alerter.state_store = store
        m = bus.metrics()
        result["bus_metrics"] = {
            "cross_node_metrics": m.get("dlq_webhook_cross_node_metrics"),
            "pass": isinstance(m.get("dlq_webhook_cross_node_metrics"), dict)
                    and m["dlq_webhook_cross_node_metrics"].get("drain_lock_skipped", 0) >= 1,
        }

        result["pass"] = all(result[k]["pass"] for k in (
            "concurrent_enqueue", "no_duplicate_delivery",
            "cross_node_metrics", "bus_metrics"))
        return 0 if result["pass"] else 2
    except Exception as ex:
        import traceback
        result["error"] = traceback.format_exc()[-2500:]
        result["pass"] = False
        return 2
    finally:
        if hook is not None:
            hook.shutdown()
            hook.server_close()
        if hook_thread is not None:
            hook_thread.join(timeout=3)
        for name in containers:
            docker("rm", "-f", name)
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
