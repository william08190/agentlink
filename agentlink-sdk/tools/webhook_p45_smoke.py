#!/usr/bin/env python3
"""P45 isolated smoke: idempotent backfill past inflight TTL (tombstone),
legacy store fallback idempotence, and non-blocking file lock during slow
Redis I/O. Throwaway Redis only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
import time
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    suffix = uuid.uuid4().hex[:8]
    redis_name = f"agentlink-p45-redis-{suffix}"
    containers: list[str] = []
    result: dict[str, Any] = {"schema": "agentlink-p45-v1",
                              "created_at": datetime.now(timezone.utc).isoformat()}
    d = tempfile.mkdtemp(prefix="p45-")
    try:
        redis_name, redis_port = start_container(redis_name, "redis:7-alpine", 6379)
        containers.append(redis_name)
        if not wait_for(lambda: redis_ready(redis_name)):
            raise RuntimeError("redis not ready")
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        ns = f"p45:{suffix}"

        class _Down(RedisAlertStateStore):
            def incr(self, metric, amount=1):
                raise ConnectionError("outage -> stage")

        # 1) TTL-expiry replay: apply with tiny inflight TTL, then re-apply the
        #    same staged batch after the inflight key has expired.
        path1 = os.path.join(d, "ttl.json")
        store = RedisAlertStateStore(redis_url, namespace=ns)
        a = WebhookAlerter(["http://127.0.0.1:1/h"], warn_threshold=1,
                           critical_threshold=2,
                           state_store=_Down(redis_url, namespace=ns),
                           deferred_state_path=path1)
        a._incr_shared("degraded_alerts", 7)
        # Patch store used by alerter to a tiny-TTL variant for the first flush.
        class _TinyTTL(RedisAlertStateStore):
            def incr_idempotent(self, metric, amount, batch_id, ttl_ms=604800000):
                return super().incr_idempotent(metric, amount, batch_id, ttl_ms=50)
        a.state_store = _TinyTTL(redis_url, namespace=ns)
        a.flush_pending_metrics()
        first = store.metrics().get("degraded_alerts")
        time.sleep(0.15)  # inflight key (50ms) expired; tombstone must persist
        mp = path1 + ".metrics"
        with open(mp, encoding="utf-8") as f:
            saved = json.load(f)
        # Re-stage same batch id with live store (tombstone check).
        with open(mp, "w", encoding="utf-8") as f:
            json.dump({"version": saved["version"], "batch": "",
                       "metrics": {"degraded_alerts": 7},
                       "applied_batches": {}}, f)
        # Use a fresh batch id distinct from the first -> should apply again is
        # expected (new batch). To test tombstone, reuse the recorded batch:
        client = store.client_factory()
        applied_keys = client.hkeys(f"{ns}:applied") or []
        client.close()
        raw_key = applied_keys[0] if applied_keys else ""
        raw_key = raw_key.decode() if isinstance(raw_key, bytes) else str(raw_key)
        batch_id = raw_key.rsplit(":", 1)[0]   # strip ":<metric>" suffix
        with open(mp, "w", encoding="utf-8") as f:
            json.dump({"version": 0, "batch": batch_id,
                       "metrics": {"degraded_alerts": 7},
                       "applied_batches": {}}, f)
        b = WebhookAlerter(["http://127.0.0.1:1/h"], warn_threshold=1,
                           critical_threshold=2, state_store=store,
                           deferred_state_path=path1)
        b.flush_pending_metrics()
        second = store.metrics().get("degraded_alerts")
        result["ttl_expiry_tombstone"] = {
            "after_first": first, "after_replay": second,
            "pass": first == 7 and second == 7,
        }

        # 2) legacy store fallback (no incr_idempotent) stays idempotent.
        path2 = os.path.join(d, "legacy.json")
        class _Legacy:
            def __init__(self):
                self.calls = 0
            def incr(self, metric, amount=1): self.calls += 1
            def metrics(self): return {}
        legacy = _Legacy()
        c = WebhookAlerter(["http://127.0.0.1:1/h"], warn_threshold=1,
                           critical_threshold=2, state_store=legacy,
                           deferred_state_path=path2)
        c._incr_shared("degraded_alerts", 4)
        c.flush_pending_metrics()
        # Simulate restart: ledger file persists so fallback path is idempotent.
        d2 = WebhookAlerter(["http://127.0.0.1:1/h"], warn_threshold=1,
                            critical_threshold=2, state_store=legacy,
                            deferred_state_path=path2)
        d2.flush_pending_metrics()
        result["legacy_fallback"] = {
            "incr_calls": legacy.calls,
            "pass": legacy.calls == 1,
        }

        # 3) non-blocking file lock during slow Redis I/O.
        path3 = os.path.join(d, "noblock.json")
        entered = threading.Event(); release = threading.Event()
        class _Slow(RedisAlertStateStore):
            def incr(self, metric, amount=1): raise ConnectionError("stage")
            def incr_idempotent(self, metric, amount, batch_id, ttl_ms=604800000):
                entered.set(); release.wait(timeout=5)
                return super().incr_idempotent(metric, amount, batch_id, ttl_ms)
        slow = _Slow(redis_url, namespace=ns + "slow")
        e = WebhookAlerter(["http://127.0.0.1:1/h"], warn_threshold=1,
                           critical_threshold=2, state_store=slow,
                           deferred_state_path=path3)
        e._incr_shared("degraded_alerts", 3)
        th = threading.Thread(target=e.flush_pending_metrics)
        th.start()
        entered.wait(timeout=5)
        f = WebhookAlerter(["http://127.0.0.1:1/h"], warn_threshold=1,
                           critical_threshold=2, state_store=slow,
                           deferred_state_path=path3)
        got = [False]
        def probe():
            with f._deferred_lock():
                got[0] = True
        p = threading.Thread(target=probe); p.start(); p.join(timeout=2)
        release.set(); th.join(timeout=5)
        result["non_blocking_lock"] = {
            "other_process_acquired_during_redis_io": got[0],
            "pass": got[0] is True,
        }

        result["pass"] = all(result[k]["pass"] for k in (
            "ttl_expiry_tombstone", "legacy_fallback", "non_blocking_lock"))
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
