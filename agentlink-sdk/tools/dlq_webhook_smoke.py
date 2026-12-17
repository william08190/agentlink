#!/usr/bin/env python3
"""P32 isolated DLQ webhook alert smoke: real Redis + loopback mock webhook.

Exercises the real ``_move_to_dlq -> alerter -> webhook POST`` path with tiered
thresholds, dedup and throttle. Only a loopback mock webhook is used; no real
external address is contacted and no real notification is sent.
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

from agentlink.compat import RedisEventBus  # noqa: E402
from multinode_prototype import docker, redis_ready, start_container, wait_for  # noqa: E402

BOB = "agentlink://local/bob"


class _Hook(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        self.server.calls.append({
            "body": json.loads(raw or b"{}"),
            "path": self.path,
            "peer": self.client_address[0],
        })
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
    redis_name = f"agentlink-p32-redis-{suffix}"
    containers: list[str] = []
    hook: ThreadingHTTPServer | None = None
    hook_thread: threading.Thread | None = None
    bus: RedisEventBus | None = None
    result: dict[str, Any] = {"schema": "agentlink-p32-webhook-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
    try:
        # 1) temporary Redis
        redis_name, redis_port = start_container(redis_name, "redis:7-alpine", 6379)
        containers.append(redis_name)
        if not wait_for(lambda: redis_ready(redis_name)):
            raise RuntimeError("redis not ready")
        redis_url = f"redis://127.0.0.1:{redis_port}/0"

        # 2) loopback mock webhook (no external address)
        hook = ThreadingHTTPServer(("127.0.0.1", 0), _Hook)
        hook.calls = []
        hook_thread = threading.Thread(target=hook.serve_forever, daemon=True)
        hook_thread.start()
        hook_url = f"http://127.0.0.1:{hook.server_address[1]}/dlq-hook"

        # 3) real bus wired to the mock webhook, low thresholds for fast tiers
        bus = RedisEventBus(
            redis_url, prefix=f"p32:{suffix}:", node_id="p32-node",
            warn_threshold=1, critical_threshold=3,
            alert_throttle_ms=60_000, max_retries=0, block_ms=100,
            webhook_urls=[hook_url])
        queue = bus.subscribe(BOB)            # starts reader / DLQ handling
        stream = bus._stream(BOB)
        client = Redis.from_url(redis_url, decode_responses=True)

        def depth():
            return int(client.xlen(bus.dlq_key))

        def poison():
            client.xadd(stream, {"data": "not-json-P32"})

        observed: list[dict] = []
        for target in (1, 2, 3, 4):
            poison()
            wait_for_fn(lambda: depth() >= target and len(hook.calls) >= (1 if target >= 1 else 0),
                        15, f"dlq depth {target}")
            # allow the alerter POST to settle
            deadline = time.time() + 5
            while time.time() < deadline:
                if depth() == target:
                    break
                time.sleep(0.1)
            observed.append({"depth": depth(), "webhook_calls": len(hook.calls)})
        client.close()

        tiers = [c["body"]["tier"] for c in hook.calls]
        depths = [c["body"]["depth"] for c in hook.calls]
        metrics = bus.metrics()
        all_loopback = all(c["peer"] == "127.0.0.1" for c in hook.calls)
        result["observed"] = observed
        result["webhook"] = {
            "url": "loopback mock only", "calls": hook.calls,
            "tiers": tiers, "depths": depths, "all_loopback": all_loopback,
        }
        result["metrics"] = metrics
        # warn at depth 1, dedup at 2, critical at 3, dedup at 4
        result["pass"] = (tiers == ["warning", "critical"]
                          and depths == [1, 3]
                          and all_loopback
                          and metrics.get("dlq_webhook_enabled") is True
                          and metrics.get("dlq_alert_tier") == "critical"
                          and metrics.get("dlq_alert_sent") == 2)
        return 0 if result["pass"] else 2
    except Exception as ex:
        import traceback
        result["error"] = traceback.format_exc()[-2500:]
        result["pass"] = False
        return 2
    finally:
        if bus is not None:
            try:
                bus.unsubscribe(BOB, queue)
            except Exception:
                pass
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
