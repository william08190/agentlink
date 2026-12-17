#!/usr/bin/env python3
"""P46 isolated smoke: configurable per-window batch release for large
same-tier deferred queues (throughput, no duplicates) and lock cleanup race
hardening (held lock never removed). Throwaway Redis + local mock only.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK not in sys.path:
    sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))

from agentlink.compat import RedisAlertStateStore  # noqa: E402
from multinode_prototype import docker, redis_ready, start_container, wait_for  # noqa: E402

SECRET = "p46-secret"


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
    redis_name = f"agentlink-p46-redis-{suffix}"
    containers: list[str] = []
    hook: ThreadingHTTPServer | None = None
    hook_thread = None
    result: dict[str, Any] = {"schema": "agentlink-p46-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
    d = tempfile.mkdtemp(prefix="p46-")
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
        ns = f"p46:{suffix}"

        # Build an alerter with quota=10; seed 30 same-tier deferred alerts,
        # then drain in 3 windows -> 10 delivered per window.
        from agentlink.alerting import WebhookAlerter
        store = RedisAlertStateStore(redis_url, namespace=ns)
        clock = [0.0]
        a = WebhookAlerter([hook_url], warn_threshold=1, critical_threshold=2,
                           signing_secret=SECRET, state_store=store,
                           cross_node_dedup=True, replay_batch_quota=10,
                           dedup_ttl_ms=100, now=lambda: clock[0])
        for i in range(30):
            a._append_deferred({"tier": "warning", "send": True,
                                "event_id": f"bulk-{i}", "_at": 0.0})
        seeded = a.pending_deferred()
        for window in range(1, 4):
            clock[0] = window * 100.0
            a.drain_retries(at=clock[0])
        delivered = [c["event_id"] for c in hook.calls]
        result["batch_release"] = {
            "seeded": seeded, "delivered": len(delivered),
            "unique": len(set(delivered)), "remaining": a.pending_deferred(),
            "pass": seeded == 30 and len(delivered) == 30
                    and len(set(delivered)) == 30
                    and a.pending_deferred() == 0,
        }

        # Lock cleanup: a held lock must NOT be removed even with retries.
        path = os.path.join(d, "deferred.json")
        b = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                           deferred_state_path=path)
        held = path + ".lock"
        with open(held, "a+") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            removed = b.cleanup_lock_files(retries=3)
        result["lock_race"] = {
            "removed_while_held": held in removed,
            "still_exists": os.path.exists(held),
            "pass": held not in removed and os.path.exists(held),
        }

        result["pass"] = result["batch_release"]["pass"] and result["lock_race"]["pass"]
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
        import shutil
        shutil.rmtree(d, ignore_errors=True)
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
