#!/usr/bin/env python3
"""P47 isolated smoke: per-tier replay quotas independent and event-id
idempotent replay (duplicate consumes no quota, no re-delivery). Real Redis +
local mock webhook only.
"""
from __future__ import annotations

import argparse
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

from agentlink.alerting import WebhookAlerter  # noqa: E402
from agentlink.compat import RedisAlertStateStore  # noqa: E402
from multinode_prototype import docker, redis_ready, start_container, wait_for  # noqa: E402

SECRET = "p47-secret"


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
    redis_name = f"agentlink-p47-redis-{suffix}"
    containers: list[str] = []
    hook: ThreadingHTTPServer | None = None
    hook_thread = None
    result: dict[str, Any] = {"schema": "agentlink-p47-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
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
        ns = f"p47:{suffix}"
        store = RedisAlertStateStore(redis_url, namespace=ns)
        clock = [0.0]
        a = WebhookAlerter([hook_url], warn_threshold=1, critical_threshold=3,
                           signing_secret=SECRET, state_store=store,
                           cross_node_dedup=True, dedup_ttl_ms=100,
                           replay_batch_quota={"warning": 3, "critical": 2},
                           now=lambda: clock[0])
        for tier, n in (("warning", 3), ("critical", 2)):
            for i in range(n):
                a._append_deferred({"tier": tier, "send": True,
                                    "event_id": f"{tier}-{i}", "_at": 0.0})
        a.drain_retries(at=0.0)
        delivered = [c["event_id"] for c in hook.calls]
        result["per_tier_quota"] = {
            "quotas": {"warning": a.quota_for_tier("warning"),
                       "critical": a.quota_for_tier("critical"),
                       "default": a.quota_for_tier("info")},
            "delivered": sorted(delivered),
            "pass": (a.quota_for_tier("warning") == 3
                     and a.quota_for_tier("critical") == 2
                     and a.quota_for_tier("info") == 1
                     and sorted(delivered) == ["critical-0", "critical-1",
                                               "warning-0", "warning-1", "warning-2"]),
        }

        # Duplicate replay in a NEW window: event markers expire with window,
        # so use the SAME window (t=0) for a genuine duplicate. Re-append the
        # first event and drain at t=0 again -> must NOT re-deliver.
        before = len(hook.calls)
        a._append_deferred({"tier": "warning", "send": True,
                            "event_id": "warning-0", "_at": 0.0})
        a.drain_retries(at=0.0)
        after = len(hook.calls)
        # A distinct event in same window is denied (warning quota=3 already
        # used) -> stays queued.
        a._append_deferred({"tier": "warning", "send": True,
                            "event_id": "warning-extra", "_at": 0.0})
        a.drain_retries(at=0.0)
        result["duplicate_replay"] = {
            "calls_before": before, "calls_after_duplicate": after,
            "calls_after_new_event": len(hook.calls),
            "pending": a.pending_deferred(),
            "pass": after == before and len(hook.calls) == after
                    and a.pending_deferred() == 1,
        }

        result["pass"] = (result["per_tier_quota"]["pass"]
                          and result["duplicate_replay"]["pass"])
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
