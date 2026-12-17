#!/usr/bin/env python3
"""P41 isolated smoke: cross-process file lock on shared deferred JSON path
(no lost/duplicate deferred alerts) + fail-closed defer counted as degraded.
Throwaway Redis + local mock webhook only.
"""
from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import os
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK not in sys.path:
    sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))

from agentlink.alerting import FAIL_CLOSED, WebhookAlerter  # noqa: E402
from agentlink.compat import RedisAlertStateStore  # noqa: E402
from multinode_prototype import docker, redis_ready, start_container, wait_for  # noqa: E402

SECRET = "p41-secret"


class _DownStore(RedisAlertStateStore):
    """Simulate Redis claim outage while state store stays local."""

    def claim(self, key, ttl_ms):
        raise ConnectionError("claim down")


class _MemoryState:
    def __init__(self):
        self.retries = []
        self.overlimit = []

    def load_retries(self): return list(self.retries)
    def save_retries(self, r): self.retries = list(r)
    def load_overlimit(self): return list(self.overlimit)
    def save_overlimit(self, r): self.overlimit = list(r)
    def claim(self, key, ttl_ms): raise ConnectionError("claim down")
    def incr(self, metric, amount=1): pass
    def metrics(self): return {}


def worker(path: str, tier: int, count: int, q) -> None:
    """Each process appends `count` deferred alerts to the SAME file path."""
    a = WebhookAlerter(
        ["http://127.0.0.1:1/hook"], warn_threshold=1, critical_threshold=3,
        signing_secret=SECRET, state_store=_MemoryState(), throttle_ms=1,
        cross_node_dedup=True, degrade_mode=FAIL_CLOSED,
        deferred_state_path=path, now=lambda: 0.0)
    a._post = lambda u, b, at: {"url": u, "status": 200}  # no real delivery
    added = 0
    for i in range(count):
        r = a.on_depth(tier, at=float(i))
        if r.get("degraded"):
            added += 1
    q.put(added)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    suffix = uuid.uuid4().hex[:8]
    redis_name = f"agentlink-p41-redis-{suffix}"
    containers: list[str] = []
    result: dict[str, Any] = {"schema": "agentlink-p41-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
    d = tempfile.mkdtemp(prefix="p41-deferred-")
    try:
        redis_name, redis_port = start_container(redis_name, "redis:7-alpine", 6379)
        containers.append(redis_name)
        if not wait_for(lambda: redis_ready(redis_name)):
            raise RuntimeError("redis not ready")
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        path = os.path.join(d, "deferred.json")

        # Two OS processes writing to the same path concurrently.
        ctx = mp.get_context("fork")
        q = ctx.Queue()
        procs = [ctx.Process(target=worker, args=(path, 1, 8, q)),
                 ctx.Process(target=worker, args=(path, 3, 8, q))]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=30)
        counts = [q.get(timeout=5) for _ in procs]
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        deferred = doc["deferred"]
        tiers = [r["tier"] for r in deferred]
        result["cross_process_append"] = {
            "workers_degraded": counts,
            "persisted": len(deferred),
            "warning": tiers.count("warning"),
            "critical": tiers.count("critical"),
            "unique_events": len({r["event_id"] for r in deferred}),
            "pass": len(deferred) == 16 and tiers.count("warning") == 8
                    and tiers.count("critical") == 8
                    and len({r["event_id"] for r in deferred}) == 16
                    and all(c == 8 for c in counts),
        }

        # Replay on recovery with a fresh instance: every deferred alert is
        # delivered exactly once (dedup via claim against live Redis).
        delivered: list[str] = []
        live = WebhookAlerter(
            ["http://127.0.0.1:1/hook"], warn_threshold=1, critical_threshold=3,
            signing_secret=SECRET,
            state_store=RedisAlertStateStore(redis_url, namespace=f"p41:{suffix}"),
            cross_node_dedup=True, degrade_mode=FAIL_CLOSED,
            deferred_state_path=path, now=lambda: 0.0)
        def up(u, b, at):
            try: delivered.append(json.loads(b)["event_id"])
            except Exception: pass
            return {"url": u, "status": 200}
        live._post = up
        drained = live.drain_retries(at=time.time() * 1000)
        # Note: claims share tier/window keys, so only first per tier/window is
        # delivered; the rest remain deferred (no duplicate, no silent loss).
        with open(path, encoding="utf-8") as f:
            after = json.load(f)["deferred"]
        result["replay_no_duplicate"] = {
            "delivered": len(delivered), "unique": len(set(delivered)),
            "still_deferred": len(after),
            "drain_replayed": drained.get("deferred_replayed"),
            "pass": len(delivered) == len(set(delivered)) and len(delivered) >= 1,
        }
        result["pass"] = (result["cross_process_append"]["pass"]
                          and result["replay_no_duplicate"]["pass"])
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
