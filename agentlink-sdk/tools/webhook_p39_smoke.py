#!/usr/bin/env python3
"""P39 isolated smoke: deferred alert queue survives process restart, and
overlimit TTL is cleaned by the periodic loop (not just the purge endpoint).
Local mock webhook + throwaway Redis only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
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

from agentlink.alerting import FAIL_CLOSED, WebhookAlerter  # noqa: E402
from agentlink.compat import RedisAlertStateStore, RedisEventBus  # noqa: E402
from multinode_prototype import docker, redis_ready, start_container, wait_for  # noqa: E402

SECRET = "p39-secret"


class _Hook(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.server.calls.append(json.loads(self.rfile.read(n) or b"{}"))
        self.send_response(200)
        self.end_headers()


class _DeadClaimStore(RedisAlertStateStore):
    def claim(self, key, ttl_ms):
        raise ConnectionError("claim store down (simulated outage)")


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
    redis_name = f"agentlink-p39-redis-{suffix}"
    containers: list[str] = []
    hook: ThreadingHTTPServer | None = None
    hook_thread: threading.Thread | None = None
    result: dict[str, Any] = {"schema": "agentlink-p39-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
    import threading
    d = tempfile.mkdtemp(prefix="p39-deferred-")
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
        deferred_path = os.path.join(d, "deferred.json")

        # --- process 1: Redis claim outage, fail-closed -> deferred to disk ---
        p1 = WebhookAlerter(
            [hook_url], warn_threshold=1, critical_threshold=2,
            signing_secret=SECRET, state_store=_DeadClaimStore(
                redis_url, namespace=f"p39:{suffix}"),
            cross_node_dedup=True, degrade_mode=FAIL_CLOSED,
            deferred_state_path=deferred_path, retry_base_ms=50,
            drain_lock=None)
        r = p1.on_depth(1)
        assert r["delivery"].get("deferred") is True
        assert os.path.exists(deferred_path)
        # process "crashes": p1 object discarded, no drain run.

        # --- process 2: fresh alerter, Redis restored, same deferred path ---
        p2 = WebhookAlerter(
            [hook_url], warn_threshold=1, critical_threshold=2,
            signing_secret=SECRET,
            state_store=RedisAlertStateStore(redis_url, namespace=f"p39:{suffix}"),
            cross_node_dedup=True, degrade_mode=FAIL_CLOSED,
            deferred_state_path=deferred_path, retry_base_ms=50,
            drain_lock=None)
        recovered = p2.state()["deferred_pending"]
        drained = p2.drain_retries(at=time.time() * 1000)
        result["deferred_restart"] = {
            "file_exists": os.path.exists(deferred_path),
            "recovered_pending": recovered,
            "replayed": drained.get("deferred_replayed"),
            "delivered": len(hook.calls),
            "pending_after": p2.state()["deferred_pending"],
            "pass": recovered == 1 and drained.get("deferred_replayed") == 1
                    and len(hook.calls) == 1 and p2.state()["deferred_pending"] == 0,
        }

        # --- periodic overlimit TTL cleanup via RedisEventBus internal loop ---
        ol_store = RedisAlertStateStore(redis_url, namespace=f"p39:ol:{suffix}")
        now_ms = time.time() * 1000
        ol_store.save_overlimit([
            {"id": "old", "exhausted_at": now_ms - 10_000},
            {"id": "new", "exhausted_at": now_ms},
        ])
        # No manual purge: start bus with TTL + short loop interval.
        bus = RedisEventBus(
            redis_url, prefix=f"p39bus:{suffix}:",
            warn_threshold=1, critical_threshold=2,
            webhook_urls=[hook_url], webhook_secret=SECRET,
            webhook_degrade_mode=FAIL_CLOSED,
            webhook_overlimit_ttl_ms=5000,
            webhook_drain_interval_ms=100,
            webhook_drain_enabled=False)  # TTL-only drives the loop
        # Reuse the same namespace for the bus store as the seeded records.
        bus.webhook_state_store = RedisAlertStateStore(
            redis_url, namespace=f"p39:ol:{suffix}")
        try:
            wait_for_fn(lambda: len(bus.webhook_state_store.load_overlimit()) <= 1,
                        5, "periodic overlimit prune")
        finally:
            bus.stop_webhook_drain()
        remaining = bus.webhook_state_store.load_overlimit()
        result["overlimit_periodic"] = {
            "remaining": [r["id"] for r in remaining],
            "pass": [r["id"] for r in remaining] == ["new"],
        }

        result["pass"] = result["deferred_restart"]["pass"] and result["overlimit_periodic"]["pass"]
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
        shutil_rm = os.environ.get("NO_CLEAN")  # keep dir on failure for debug
        if not shutil_rm:
            import shutil
            shutil.rmtree(d, ignore_errors=True)
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
