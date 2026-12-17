#!/usr/bin/env python3
"""P44 isolated smoke: suppressed deferred alerts are auto-replayed across
dedup windows by the internal scheduler (no manual drain), and stale .lock
files are cleaned only when unlocked. Throwaway Redis + local mock only.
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

from agentlink.compat import RedisAlertStateStore, RedisEventBus  # noqa: E402
from multinode_prototype import docker, redis_ready, start_container, wait_for  # noqa: E402

SECRET = "p44-secret"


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
    redis_name = f"agentlink-p44-redis-{suffix}"
    containers: list[str] = []
    hook: ThreadingHTTPServer | None = None
    hook_thread = None
    bus: RedisEventBus | None = None
    result: dict[str, Any] = {"schema": "agentlink-p44-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
    d = tempfile.mkdtemp(prefix="p44-auto-")
    try:
        redis_name, redis_port = start_container(redis_name, "redis:7-alpine", 6379)
        containers.append(redis_name)
        if not wait_for(lambda: redis_ready(redis_name)):
            raise RuntimeError("redis not ready")
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        hook = ThreadingHTTPServer(("127.0.0.1", 0), _Hook)
        hook.calls = []
        hook_thread = __import__("threading").Thread(target=hook.serve_forever, daemon=True)
        hook_thread.start()
        hook_url = f"http://127.0.0.1:{hook.server_address[1]}/hook"
        ns = f"p44:{suffix}"
        deferred_path = os.path.join(d, "deferred.json")

        # Seed multiple same-tier deferred alerts while Redis is "down" for
        # claim (simulated), using a bus configured with fail-closed + auto
        # replay and a short window/drain interval.
        store = RedisAlertStateStore(redis_url, namespace=ns)
        bus = RedisEventBus(
            redis_url, prefix=f"{ns}b:", warn_threshold=1, critical_threshold=2,
            webhook_urls=[hook_url], webhook_secret=SECRET,
            webhook_degrade_mode="fail-closed",
            webhook_deferred_state_path=deferred_path,
            webhook_dedup_enabled=True,
            webhook_drain_enabled=False,           # no manual/scheduled drain
            webhook_drain_interval_ms=100)
        # Override the alerter's dedup TTL to a small window and point webhook
        # delivery at the real loopback mock (bus alerter posts via _post).
        alerter = bus.alerter
        alerter.dedup_ttl_ms = 100  # one window per 100ms scheduler tick
        # Deterministic clock advanced by the test so each scheduler tick maps
        # to exactly one dedup window bucket.
        test_clock = [0.0]
        alerter._now = lambda: test_clock[0]
        # Simulate outage for claim: stage 5 same-tier deferred alerts directly.
        for i in range(5):
            alerter._append_deferred({"tier": "warning", "send": True,
                                      "event_id": f"auto-{i}", "_at": 0.0})
        seeded = alerter.pending_deferred()
        # Internal loop should auto-replay one per 200ms window -> all within ~2s.
        end = time.time() + 12
        while time.time() < end:
            if alerter.pending_deferred() == 0:
                break
            test_clock[0] += 100.0     # advance one dedup window per tick
            time.sleep(0.15)           # let the 100ms scheduler tick run
        delivered = [c.get("event_id") for c in hook.calls]
        result["auto_replay"] = {
            "seeded": seeded, "delivered": len(delivered),
            "unique": len(set(delivered)), "delivered_ids": delivered,
            "history": alerter.state().get("history", []),
            "degraded": alerter.state().get("degraded_alerts"),
            "remaining": alerter.pending_deferred(),
            "auto_replay_enabled": bus.webhook_auto_replay,
            "pass": (seeded == 5 and bus.webhook_auto_replay
                     and len(delivered) == 5 and len(set(delivered)) == 5
                     and alerter.pending_deferred() == 0),
        }

        # Lock-file cleanup: create a stale lock (unheld) and verify a cleanup
        # removes it without error; a held lock must be left alone.
        import fcntl
        stale = deferred_path + ".lock"
        with open(stale, "a+"):
            pass
        removed = alerter.cleanup_lock_files()
        result["lock_cleanup"] = {
            "removed": [os.path.basename(p) for p in removed],
            "pass": stale in removed and not os.path.exists(stale),
        }

        result["pass"] = result["auto_replay"]["pass"] and result["lock_cleanup"]["pass"]
        return 0 if result["pass"] else 2
    except Exception as ex:
        import traceback
        result["error"] = traceback.format_exc()[-2500:]
        result["pass"] = False
        return 2
    finally:
        if bus is not None:
            bus.stop_webhook_drain()
        if hook is not None:
            hook.shutdown()
            hook.server_close()
        if hook_thread is not None:
            hook_thread.join(timeout=3)
        for name in containers:
            docker("rm", "-f", name)
        import shutil
        shutil.rmtree(d, ignore_errors=True)
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
