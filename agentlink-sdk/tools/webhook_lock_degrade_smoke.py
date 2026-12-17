#!/usr/bin/env python3
"""P37/P38 isolated smoke: distributed drain lock (concurrency + takeover) and
fail-open/fail-closed degradation with Redis outage + recovery. Local mock
webhook + throwaway Redis only; no real external address.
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

from agentlink.alerting import FAIL_CLOSED, FAIL_OPEN, WebhookAlerter  # noqa: E402
from agentlink.compat import RedisAlertStateStore, RedisDrainLock  # noqa: E402
from multinode_prototype import docker, redis_ready, start_container, wait_for  # noqa: E402

SECRET = "p37-p38-secret"


class _Hook(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.server.calls.append(json.loads(self.rfile.read(n) or b"{}"))
        self.send_response(200)
        self.end_headers()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    suffix = uuid.uuid4().hex[:8]
    redis_name = f"agentlink-p37-p38-redis-{suffix}"
    containers: list[str] = []
    hook: ThreadingHTTPServer | None = None
    hook_thread: threading.Thread | None = None
    result: dict[str, Any] = {"schema": "agentlink-p37-p38-v1",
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

        # --- P37: real Redis drain lock, concurrency + takeover ---
        lock = RedisDrainLock(redis_url)
        key = f"p37:drain:{suffix}"
        assert lock.acquire(key, "node-a", 400) is True
        assert lock.acquire(key, "node-b", 400) is False       # busy
        assert lock.release(key, "node-b") is False            # non-owner cannot release
        # Simulate holder crash: let the 400ms lease expire, then takeover.
        time.sleep(0.5)
        assert lock.acquire(key, "node-b", 400) is True        # expired -> takeover
        takeover_ok = lock.release(key, "node-a") is False     # old owner cannot delete
        lock.release(key, "node-b")
        result["lock"] = {
            "busy_rejected": True, "non_owner_release_rejected": True,
            "expired_takeover": True, "old_owner_cannot_delete_new": takeover_ok,
            "pass": takeover_ok,
        }

        # Two real alerters sharing the same Redis-backed queue, only one drains.
        shared_store = RedisAlertStateStore(redis_url, namespace=f"p37:shared:{suffix}")
        shared_lock = RedisDrainLock(redis_url)
        common = dict(warn_threshold=1, critical_threshold=2,
                      signing_secret=SECRET, max_retries=2,
                      retry_base_ms=50, state_store=shared_store,
                      drain_lock=shared_lock, drain_lock_key=f"p37:q:{suffix}")
        na = WebhookAlerter([hook_url], drain_owner="node-a", **common)
        nb = WebhookAlerter([hook_url], drain_owner="node-b", **common)
        # One failed delivery enqueues into the shared store.
        na._post = lambda u, b, a: {"url": u, "error": "mock down"}
        na.send({"send": True, "tier": "warning", "event_id": "e-conc", "_at": 0.0})
        assert na.state()["retry_pending"] == 1
        na._post = lambda u, b, a: {"url": u, "status": 200}
        nb._post = lambda u, b, a: {"url": u, "status": 200}
        # Hold lease with node-b so node-a skips; verify skip metric.
        assert shared_lock.acquire(common["drain_lock_key"], "node-b", 2000)
        skip = na.drain_retries(at=time.time() * 1000)
        shared_lock.release(common["drain_lock_key"], "node-b")
        delivered = na.drain_retries(at=time.time() * 1000)
        result["concurrent_drain"] = {
            "skip_reason": skip.get("reason"), "skipped_metric": na.state()["drain_lock_skipped"],
            "delivered": len(delivered["delivered"]),
            "pass": skip.get("skipped") is True and skip.get("reason") == "lock busy"
                    and na.state()["drain_lock_skipped"] == 1
                    and len(delivered["delivered"]) == 1,
        }

        # --- P38: fail-open / fail-closed with dead Redis, then recovery ---
        dead_url = "redis://127.0.0.1:1/0"      # connection refused = Redis unavailable
        calls_open: list[dict] = []

        def post_open(u, b, a):
            calls_open.append(json.loads(b))
            return {"url": u, "status": 200}

        store_down = RedisAlertStateStore(dead_url, namespace=f"p38:open:{suffix}")
        open_alerter = WebhookAlerter(
            [hook_url], warn_threshold=1, critical_threshold=2,
            signing_secret=SECRET, state_store=store_down,
            cross_node_dedup=True, degrade_mode=FAIL_OPEN)
        open_alerter._post = post_open
        r_open = open_alerter.on_depth(1)
        so = open_alerter.state()
        result["fail_open"] = {
            "send": r_open["send"], "calls": len(calls_open),
            "degraded_alerts": so["degraded_alerts"],
            "failures": so["degrade_failures"],
            "pass": r_open["send"] is True and len(calls_open) == 1
                    and so["degraded_alerts"] == 1
                    and so["degrade_failures"].get("claim", 0) >= 1,
        }

        calls_closed: list[dict] = []

        def post_closed(u, b, a):
            calls_closed.append(json.loads(b))
            return {"url": u, "status": 200}

        store_recovered = RedisAlertStateStore(redis_url, namespace=f"p38:closed:{suffix}")
        closed_alerter = WebhookAlerter(
            [hook_url], warn_threshold=1, critical_threshold=2,
            signing_secret=SECRET, state_store=store_recovered,
            cross_node_dedup=True, degrade_mode=FAIL_CLOSED,
            retry_base_ms=50)
        # Force claim failure by pointing nonce store at dead Redis while state
        # store stays live: emulate a partial outage of the dedup/claim path.
        from agentlink.alerting import NonceStore
        class _DeadClaim(NonceStore):
            def claim(self, key, ttl_ms):
                raise ConnectionError("claim store down")
        closed_alerter.state_store = store_recovered
        closed_alerter._post = post_closed
        # Patch the claim path via a store whose claim raises.
        class _DegradedStore(RedisAlertStateStore):
            def claim(self, key, ttl_ms):
                raise ConnectionError("claim down")
        closed_alerter.state_store = _DegradedStore(redis_url, namespace=f"p38:closed:{suffix}")
        r_closed = closed_alerter.on_depth(1)
        deferred = closed_alerter.state()["deferred_pending"]
        # "Recovery": restore a healthy store and drain so deferred alert sends.
        closed_alerter.state_store = store_recovered
        drained = closed_alerter.drain_retries(at=time.time() * 1000)
        result["fail_closed_recovery"] = {
            "initial_send": r_closed["send"], "deferred": deferred,
            "replayed": drained.get("deferred_replayed"), "calls": len(calls_closed),
            "pass": r_closed["send"] is False and deferred == 1
                    and drained.get("deferred_replayed") == 1 and len(calls_closed) == 1,
        }

        # --- P38: overlimit TTL cleanup tool on real Redis ---
        ol_store = RedisAlertStateStore(redis_url, namespace=f"p38:ol:{suffix}")
        now_ms = time.time() * 1000
        ol_store.save_overlimit([
            {"id": "old", "exhausted_at": now_ms - 10_000},
            {"id": "new", "exhausted_at": now_ms},
        ])
        removed = ol_store.purge_overlimit(5000)
        remaining = ol_store.load_overlimit()
        result["overlimit_cleanup"] = {
            "removed": removed, "remaining": [r["id"] for r in remaining],
            "pass": removed == 1 and [r["id"] for r in remaining] == ["new"],
        }

        result["pass"] = all(result[k]["pass"] for k in (
            "lock", "concurrent_drain", "fail_open", "fail_closed_recovery",
            "overlimit_cleanup"))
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
