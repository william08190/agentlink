#!/usr/bin/env python3
"""P35/P36 isolated smoke: retry/overlimit persistence across instance restart,
in-gateway scheduled drain, and cross-node alert dedup. Redis + loopback mock
webhook only; no real external address.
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

from redis import Redis

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK not in sys.path:
    sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))
sys.path.insert(0, os.path.join(SDK, "tests"))

from agentlink.compat import RedisAlertStateStore, RedisEventBus  # noqa: E402
from multinode_prototype import docker, redis_ready, start_container, wait_for  # noqa: E402

BOB = "agentlink://local/bob"
SECRET = "p35-p36-isolated-secret"


class _Hook(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        self.server.calls.append({"body": raw, "json": json.loads(raw or b"{}")})
        if len(self.server.calls) <= self.server.fail_times:
            self.send_response(503)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()


def wait_for_fn(predicate, timeout: float, label: str):
    end = time.time() + timeout
    while time.time() < end:
        value = predicate()
        if value:
            return value
        time.sleep(0.15)
    raise TimeoutError(f"timeout waiting for {label}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    suffix = uuid.uuid4().hex[:8]
    redis_name = f"agentlink-p35-p36-redis-{suffix}"
    containers: list[str] = []
    hook: ThreadingHTTPServer | None = None
    hook_thread: threading.Thread | None = None
    buses: list[RedisEventBus] = []
    result: dict[str, Any] = {"schema": "agentlink-p35-p36-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
    try:
        redis_name, redis_port = start_container(redis_name, "redis:7-alpine", 6379)
        containers.append(redis_name)
        if not wait_for(lambda: redis_ready(redis_name)):
            raise RuntimeError("redis not ready")
        redis_url = f"redis://127.0.0.1:{redis_port}/0"

        hook = ThreadingHTTPServer(("127.0.0.1", 0), _Hook)
        hook.calls = []
        hook.fail_times = 0
        hook_thread = threading.Thread(target=hook.serve_forever, daemon=True)
        hook_thread.start()
        hook_url = f"http://127.0.0.1:{hook.server_address[1]}/hook"

        ns = f"p35p36:{suffix}:"
        # --- Instance A: enqueue a failing delivery, persisted to Redis ---
        hook.fail_times = 1
        a = RedisEventBus(
            redis_url, prefix=ns, node_id="node-a",
            warn_threshold=1, critical_threshold=3, alert_throttle_ms=60_000,
            max_retries=0, block_ms=100, webhook_urls=[hook_url],
            webhook_secret=SECRET, webhook_max_retries=3,
            webhook_retry_base_ms=100, webhook_retry_max_ms=400)
        buses.append(a)
        qa = a.subscribe(BOB)
        client = Redis.from_url(redis_url, decode_responses=True)
        stream = a._stream(BOB)
        client.xadd(stream, {"data": "not-json-P35"})
        wait_for_fn(lambda: len(hook.calls) >= 1, 15, "first alert")
        wait_for_fn(lambda: a.alerter.state()["retry_pending"] >= 1, 5, "retry enqueued")
        pending_before_restart = a.alerter.state()["retry_pending"]
        a.stop_webhook_drain()
        a.unsubscribe(BOB, qa)                      # simulate instance teardown

        # --- Instance B: fresh bus/alerter, same Redis store; internal drain on ---
        hook.fail_times = len(hook.calls)           # no more forced failures
        b = RedisEventBus(
            redis_url, prefix=ns, node_id="node-b",
            warn_threshold=1, critical_threshold=3, alert_throttle_ms=60_000,
            max_retries=0, block_ms=100, webhook_urls=[hook_url],
            webhook_secret=SECRET, webhook_max_retries=3,
            webhook_retry_base_ms=100, webhook_retry_max_ms=400,
            webhook_drain_enabled=True, webhook_drain_interval_ms=200)
        buses.append(b)
        qb = b.subscribe(BOB)
        recovered = b.alerter.state()["retry_pending"]
        calls_before = len(hook.calls)
        wait_for_fn(lambda: len(hook.calls) > calls_before, 8, "scheduled drain retry")
        result["restart_recovery"] = {
            "pending_before_restart": pending_before_restart,
            "recovered_after_restart": recovered,
            "calls_before": calls_before, "calls_after": len(hook.calls),
            "pending_after": b.alerter.state()["retry_pending"],
            "pass": pending_before_restart >= 1 and recovered >= 1
                    and len(hook.calls) > calls_before
                    and b.alerter.state()["retry_pending"] == 0,
        }
        b.stop_webhook_drain()
        b.unsubscribe(BOB, qb)

        # --- Overlimit recovery via a standalone store-backed alerter ---
        from agentlink.alerting import WebhookAlerter
        dead_url = "http://127.0.0.1:1/hook"
        store = RedisAlertStateStore(redis_url, namespace=ns + "dead:")
        t = [0.0]
        first = WebhookAlerter([dead_url], warn_threshold=1, critical_threshold=2,
                               signing_secret=SECRET, max_retries=2,
                               retry_base_ms=10, retry_max_ms=20,
                               state_store=store, now=lambda: t[0])
        first.on_depth(1, at=0.0)
        first.drain_retries(at=20.0)
        first.drain_retries(at=60.0)
        # "restart"
        second = WebhookAlerter([dead_url], warn_threshold=1, critical_threshold=2,
                                state_store=store, now=lambda: t[0])
        overlimit = second.state()["overlimit"]
        result["overlimit_recovery"] = {
            "count": len(overlimit),
            "attempt": overlimit[0]["attempt"] if overlimit else None,
            "pass": len(overlimit) == 1 and overlimit[0]["attempt"] == 3,
        }

        # --- Cross-node dedup: two alerters sharing Redis store, same tier ---
        hook.fail_times = len(hook.calls)  # succeed
        shared_store = RedisAlertStateStore(redis_url, namespace=ns + "dedup:")
        from agentlink.alerting import WebhookAlerter
        settings = dict(warn_threshold=1, critical_threshold=2,
                        signing_secret=SECRET, state_store=shared_store,
                        cross_node_dedup=True, nonce_store=shared_store,
                        dedup_ttl_ms=60_000)
        a1 = WebhookAlerter([hook_url], **settings)
        a2 = WebhookAlerter([hook_url], **settings)
        before = len(hook.calls)
        r1 = a1.on_depth(1)
        r2 = a2.on_depth(1)
        after = len(hook.calls)
        result["cross_node_dedup"] = {
            "node1_send": r1["send"], "node2_send": r2["send"],
            "webhook_calls_added": after - before,
            "pass": r1["send"] is True and r2["send"] is False
                    and after - before == 1,
        }
        client.close()
        result["pass"] = all(result[k]["pass"] for k in (
            "restart_recovery", "overlimit_recovery", "cross_node_dedup"))
        return 0 if result["pass"] else 2
    except Exception as ex:
        import traceback
        result["error"] = traceback.format_exc()[-2500:]
        result["pass"] = False
        return 2
    finally:
        for bus in buses:
            try:
                bus.stop_webhook_drain()
            except Exception:
                pass
        for name in containers:
            docker("rm", "-f", name)
        if hook is not None:
            hook.shutdown()
            hook.server_close()
        if hook_thread is not None:
            hook_thread.join(timeout=3)
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
