#!/usr/bin/env python3
"""P34 isolated smoke: webhook HMAC signature + failure retry queue.

Real Redis DLQ moves drive ``_move_to_dlq -> alerter``; a loopback mock webhook
captures signatures and can be told to fail. Verifies signature validity,
exponential-backoff retry success and overlimit recording. No real external
address is contacted.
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

from agentlink.alerting import (  # noqa: E402
    SIGNATURE_HEADER, TIMESTAMP_HEADER, verify_webhook_signature,
)
from agentlink.compat import RedisEventBus  # noqa: E402
from multinode_prototype import docker, redis_ready, start_container, wait_for  # noqa: E402

BOB = "agentlink://local/bob"
SECRET = "p34-isolated-secret"


class _Hook(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        self.server.calls.append({
            "body": raw,
            "json": json.loads(raw or b"{}"),
            "sig": self.headers.get(SIGNATURE_HEADER),
            "ts": self.headers.get(TIMESTAMP_HEADER),
        })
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
    redis_name = f"agentlink-p34-redis-{suffix}"
    containers: list[str] = []
    hook: ThreadingHTTPServer | None = None
    hook_thread: threading.Thread | None = None
    bus: RedisEventBus | None = None
    result: dict[str, Any] = {"schema": "agentlink-p34-webhook-security-v1",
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
        hook_url = f"http://127.0.0.1:{hook.server_address[1]}/dlq-hook"

        bus = RedisEventBus(
            redis_url, prefix=f"p34:{suffix}:", node_id="p34-node",
            warn_threshold=1, critical_threshold=3,
            alert_throttle_ms=60_000, max_retries=0, block_ms=100,
            webhook_urls=[hook_url], webhook_secret=SECRET,
            webhook_max_retries=2, webhook_retry_base_ms=100,
            webhook_retry_max_ms=400)
        queue = bus.subscribe(BOB)
        client = Redis.from_url(redis_url, decode_responses=True)
        stream = bus._stream(BOB)

        # 1) Signed delivery through the real DLQ path.
        client.xadd(stream, {"data": "not-json-P34"})
        wait_for_fn(lambda: len(hook.calls) >= 1, 15, "signed webhook")
        first = hook.calls[0]
        sig_ok = verify_webhook_signature(
            SECRET, int(first["ts"]), first["body"], first["sig"])
        bad_sig_ok = verify_webhook_signature(
            "wrong", int(first["ts"]), first["body"], first["sig"])
        result["signature"] = {
            "header": first["sig"], "timestamp": first["ts"],
            "valid": sig_ok, "rejects_wrong_secret": not bad_sig_ok,
            "peer": "loopback",
            "pass": bool(first["sig"] and sig_ok and not bad_sig_ok),
        }

        # 2) Failure -> backoff -> success. A tier change (warning -> critical)
        #    bypasses throttle so a second alert is guaranteed. Force its
        #    first POST to fail by raising fail_times to cover that call.
        hook.fail_times = len(hook.calls) + 1
        # DLQ depth must reach critical_threshold (3): two more poison entries.
        client.xadd(stream, {"data": "not-json-P34-r2"})
        client.xadd(stream, {"data": "not-json-P34-r3"})
        wait_for_fn(lambda: len(hook.calls) >= 2, 15, "failed webhook")
        before = len(hook.calls)
        pending = bus.alerter.state()["retry_pending"]
        # First retry is scheduled 100ms out; send an explicit clock value far
        # enough ahead to make it due without real sleeping.
        drain1 = bus.drain_webhook_retries(at=bus.alerter._now() + 200)
        # Second retry (attempt 2 -> +200ms) also due with a larger jump.
        drain2 = bus.drain_webhook_retries(at=bus.alerter._now() + 1000)
        after = len(hook.calls)
        result["retry_backoff"] = {
            "before_calls": before, "after_calls": after,
            "pending_after_failure": pending,
            "drain1": drain1, "drain2": drain2,
            "pass": pending >= 1 and after >= before + 1
                    and bus.alerter.state()["retry_pending"] == 0,
        }
        client.close()

        # 3) Overlimit: point alerter at a dead loopback port, force failures,
        #    then drain past max_retries and verify the dead record.
        dead_url = "http://127.0.0.1:1/hook"
        from agentlink.alerting import WebhookAlerter
        t = [0.0]
        dead = WebhookAlerter([dead_url], warn_threshold=1, critical_threshold=2,
                              signing_secret=SECRET, max_retries=2,
                              retry_base_ms=10, retry_max_ms=20,
                              now=lambda: t[0])
        dead.on_depth(1, at=0.0)
        dead.drain_retries(at=20.0)
        exhausted = dead.drain_retries(at=60.0)
        state = dead.state()
        result["overlimit"] = {
            "exhausted": exhausted["exhausted"], "pending": state["retry_pending"],
            "overlimit_count": len(state["overlimit"]),
            "pass": len(exhausted["exhausted"]) == 1
                    and state["retry_pending"] == 0
                    and len(state["overlimit"]) == 1,
        }

        metrics = bus.metrics()
        result["metrics"] = metrics
        result["pass"] = (result["signature"]["pass"]
                          and result["retry_backoff"]["pass"]
                          and result["overlimit"]["pass"]
                          and metrics.get("dlq_webhook_signed") is True)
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
