#!/usr/bin/env python3
"""P42 isolated smoke: shared counters staged during Redis outage and
backfilled on recovery without loss or duplication. Throwaway Redis only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK not in sys.path:
    sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))

from agentlink.alerting import WebhookAlerter  # noqa: E402
from agentlink.compat import RedisAlertStateStore, RedisDrainLock  # noqa: E402
from multinode_prototype import docker, redis_ready, start_container, wait_for  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    suffix = uuid.uuid4().hex[:8]
    redis_name = f"agentlink-p42-redis-{suffix}"
    containers: list[str] = []
    result: dict[str, Any] = {"schema": "agentlink-p42-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
    d = tempfile.mkdtemp(prefix="p42-metrics-")
    try:
        redis_name, redis_port = start_container(redis_name, "redis:7-alpine", 6379)
        containers.append(redis_name)
        if not wait_for(lambda: redis_ready(redis_name)):
            raise RuntimeError("redis not ready")
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        dead_url = "redis://127.0.0.1:1/0"
        ns = f"p42:{suffix}"
        path = os.path.join(d, "deferred.json")

        # --- Outage: point store at dead Redis, increment counters ---
        dead = RedisAlertStateStore(dead_url, namespace=ns)
        a = WebhookAlerter(["http://127.0.0.1:1/h"], warn_threshold=1,
                           critical_threshold=2, state_store=dead,
                           deferred_state_path=path, drain_lock=RedisDrainLock(dead_url))
        a._incr_shared("drain_lock_skipped", 5)
        a._incr_shared("degrade:claim", 3)
        a._incr_shared("degraded_alerts", 2)
        staged = a.state()["pending_metrics"]
        result["staged_during_outage"] = {
            "pending": staged,
            "pass": staged == {"drain_lock_skipped": 5, "degrade:claim": 3,
                               "degraded_alerts": 2},
        }

        # --- Recovery: fresh instance with live Redis, same pending file ---
        live = RedisAlertStateStore(redis_url, namespace=ns)
        b = WebhookAlerter(["http://127.0.0.1:1/h"], warn_threshold=1,
                           critical_threshold=2, state_store=live,
                           deferred_state_path=path, drain_lock=RedisDrainLock(redis_url))
        # state() triggers auto-flush; repeat flushes must not double count.
        s1 = b.state()
        f1 = b.flush_pending_metrics()
        f2 = b.flush_pending_metrics()
        shared = live.metrics()
        result["backfill_on_recovery"] = {
            "first_state_cross": s1["cross_node_metrics"],
            "explicit_flush_1": f1, "explicit_flush_2": f2,
            "redis_metrics": shared,
            "pending_after": b.state()["pending_metrics"],
            "pass": (shared.get("drain_lock_skipped") == 5
                     and shared.get("degrade:claim") == 3
                     and shared.get("degraded_alerts") == 2
                     and f1 == {} and f2 == {}
                     and b.state()["pending_metrics"] == {}),
        }
        result["pass"] = (result["staged_during_outage"]["pass"]
                          and result["backfill_on_recovery"]["pass"])
        return 0 if result["pass"] else 2
    except Exception as ex:
        import traceback
        result["error"] = traceback.format_exc()[-2500:]
        result["pass"] = False
        return 2
    finally:
        for name in containers:
            docker("rm", "-f", name)
        import shutil
        shutil.rmtree(d, ignore_errors=True)
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
