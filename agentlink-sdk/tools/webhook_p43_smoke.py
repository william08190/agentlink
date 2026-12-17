#!/usr/bin/env python3
"""P43 isolated smoke: idempotent metric backfill (crash-window restart and
multi-process concurrent flush) with real Redis. Throwaway Redis only.
"""
from __future__ import annotations

import argparse
import json
import multiprocessing as mp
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
from agentlink.compat import RedisAlertStateStore  # noqa: E402
from multinode_prototype import docker, redis_ready, start_container, wait_for  # noqa: E402


def flush_worker(redis_url: str, ns: str, path: str, q) -> None:
    store = RedisAlertStateStore(redis_url, namespace=ns)
    a = WebhookAlerter(["http://127.0.0.1:1/h"], warn_threshold=1,
                       critical_threshold=2, state_store=store,
                       deferred_state_path=path)
    q.put(a.flush_pending_metrics())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    suffix = uuid.uuid4().hex[:8]
    redis_name = f"agentlink-p43-redis-{suffix}"
    containers: list[str] = []
    result: dict[str, Any] = {"schema": "agentlink-p43-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
    d = tempfile.mkdtemp(prefix="p43-idem-")
    try:
        redis_name, redis_port = start_container(redis_name, "redis:7-alpine", 6379)
        containers.append(redis_name)
        if not wait_for(lambda: redis_ready(redis_name)):
            raise RuntimeError("redis not ready")
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        ns = f"p43:{suffix}"

        applied_batches: list[str] = []

        class _DownStore(RedisAlertStateStore):
            def incr(self, metric, amount=1):
                raise ConnectionError("simulated outage")

            def incr_idempotent(self, metric, amount, batch_id, ttl_ms=604800000):
                applied_batches.append(batch_id)
                return super().incr_idempotent(metric, amount, batch_id, ttl_ms)

        # --- crash window: apply to Redis, then simulate file not cleared ---
        path1 = os.path.join(d, "crash.json")
        a = WebhookAlerter(["http://127.0.0.1:1/h"], warn_threshold=1,
                           critical_threshold=2,
                           state_store=_DownStore(redis_url, namespace=ns),
                           deferred_state_path=path1)
        a._incr_shared("degraded_alerts", 6)
        f1 = a.flush_pending_metrics()
        live = RedisAlertStateStore(redis_url, namespace=ns)
        after_first = live.metrics().get("degraded_alerts")
        mp_path = path1 + ".metrics"
        # Re-stage the same amount with the EXACT batch id Redis recorded,
        # simulating a crash after Redis applied but before local removal.
        original_batch = applied_batches[0].rsplit(":", 1)[0]
        with open(mp_path, "w", encoding="utf-8") as f:
            json.dump({"version": 0, "batch": original_batch,
                       "metrics": {"degraded_alerts": 6}}, f)
        b = WebhookAlerter(["http://127.0.0.1:1/h"], warn_threshold=1,
                           critical_threshold=2, state_store=live,
                           deferred_state_path=path1)
        b.flush_pending_metrics()
        after_second = live.metrics().get("degraded_alerts")
        result["crash_window"] = {
            "first_flush": f1, "after_first": after_first,
            "after_restart_flush": after_second,
            "pass": after_first == 6 and after_second == 6,
        }

        # --- multi-process concurrent flush of the same staged file ---
        path2 = os.path.join(d, "conc.json")
        c = WebhookAlerter(["http://127.0.0.1:1/h"], warn_threshold=1,
                           critical_threshold=2,
                           state_store=_DownStore(redis_url, namespace=ns + "c"),
                           deferred_state_path=path2)
        c._incr_shared("drain_lock_skipped", 9)
        ctx = mp.get_context("fork")
        q = ctx.Queue()
        procs = [ctx.Process(target=flush_worker,
                             args=(redis_url, ns + "c", path2, q)) for _ in range(2)]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=30)
        flushes = [q.get(timeout=5) for _ in procs]
        live_c = RedisAlertStateStore(redis_url, namespace=ns + "c")
        final = live_c.metrics().get("drain_lock_skipped")
        result["concurrent_flush"] = {
            "flushes": flushes, "redis_value": final,
            "pass": final == 9,
        }

        result["pass"] = (result["crash_window"]["pass"]
                          and result["concurrent_flush"]["pass"])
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
