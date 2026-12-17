"""P37/P38: distributed drain lock + Redis-unavailable degrade policy."""
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)

from agentlink.alerting import (  # noqa: E402
    FAIL_CLOSED, FAIL_OPEN, InMemoryDrainLock, WebhookAlerter,
)

SECRET = "p37-p38-secret"


class _FailingStore:
    """State store that can simulate a Redis outage on claim/save."""

    def __init__(self):
        self.retries = []
        self.overlimit = []
        self.down = False

    def load_retries(self):
        if self.down:
            raise ConnectionError("redis down")
        return list(self.retries)

    def save_retries(self, records):
        if self.down:
            raise ConnectionError("redis down")
        self.retries = list(records)

    def load_overlimit(self):
        return list(self.overlimit)

    def save_overlimit(self, records):
        if self.down:
            raise ConnectionError("redis down")
        self.overlimit = list(records)

    def claim(self, key, ttl_ms):
        if self.down:
            raise ConnectionError("redis down")
        return True


class _Capture:
    """Minimal http mock via monkeypatch of _post."""

    def __init__(self, alerter, fail=False):
        self.calls = []
        self.fail = fail
        alerter._post = self.post

    def post(self, url, body, at):
        self.calls.append({"url": url, "body": body, "at": at})
        if self.fail:
            return {"url": url, "error": "mock failure"}
        return {"url": url, "status": 200}


def _alerter(store, **kw):
    defaults = dict(warn_threshold=1, critical_threshold=2,
                    signing_secret=SECRET, max_retries=2,
                    retry_base_ms=100, state_store=store,
                    cross_node_dedup=True, now=lambda: 0.0)
    defaults.update(kw)
    return WebhookAlerter(["http://127.0.0.1:1/h"], **defaults)


# --- P37 lock ---

def test_drain_lock_only_one_owner_and_safe_release():
    lock = InMemoryDrainLock()
    assert lock.acquire("k", "node-1", 1000) is True
    assert lock.acquire("k", "node-2", 1000) is False
    assert lock.release("k", "node-2") is False   # non-owner cannot release
    assert lock.release("k", "node-1") is True
    assert lock.acquire("k", "node-2", 1000) is True


def test_drain_lock_expiry_allows_takeover():
    clock = [0.0]
    lock = InMemoryDrainLock()
    lock._now = lambda: clock[0]
    assert lock.acquire("k", "node-1", 100) is True
    clock[0] = 150
    assert lock.acquire("k", "node-2", 100) is True  # expired -> takeover
    assert lock.release("k", "node-1") is False      # old owner cannot delete new lock


def test_two_alerters_concurrent_drain_one_succeeds():
    shared = _FailingStore()
    lock = InMemoryDrainLock()
    a = _alerter(shared, drain_lock=lock, drain_owner="node-a",
                 drain_lock_key="drain", now=lambda: 0.0)
    b = _alerter(shared, drain_lock=lock, drain_owner="node-b",
                 drain_lock_key="drain", now=lambda: 0.0)
    ca, cb = _Capture(a, fail=True), _Capture(b)
    # enqueue one retry via a failed send on node-a
    a.send({"send": True, "tier": "warning", "event_id": "e1", "_at": 0.0})
    assert a.state()["retry_pending"] == 1
    ca.fail = False  # retry succeeds on drain
    # Simulate concurrency: node-a holds the lease while node-b tries to drain.
    assert lock.acquire("drain", "node-a", 1000) is True
    rb = b.drain_retries(at=100.0)
    assert rb.get("skipped") is True and rb["reason"] == "lock busy"
    assert len(cb.calls) == 0
    assert b.state()["drain_lock_skipped"] == 1
    lock.release("drain", "node-a")
    ra = a.drain_retries(at=100.0)   # next_at = 0 + base(100)
    assert ra.get("skipped") is not True and len(ra["delivered"]) == 1
    assert a.state()["drain_lock_skipped"] == 0


# --- P38 degrade ---

def test_fail_open_sends_even_when_claim_down():
    store = _FailingStore()
    store.down = True
    a = _alerter(store, degrade_mode=FAIL_OPEN)
    cap = _Capture(a)
    result = a.on_depth(1, at=0.0)
    assert result["send"] is True
    assert len(cap.calls) == 1
    assert result.get("degraded") is True
    st = a.state()
    assert st["degrade_mode"] == FAIL_OPEN
    assert st["degrade_failures"].get("claim", 0) == 1
    assert st["degraded_alerts"] == 1


def test_fail_closed_defers_alert_and_replays_on_recovery():
    store = _FailingStore()
    store.down = True
    a = _alerter(store, degrade_mode=FAIL_CLOSED)
    cap = _Capture(a)
    result = a.on_depth(1, at=0.0)
    assert result["send"] is False
    assert result["delivery"].get("deferred") is True
    assert len(cap.calls) == 0
    assert a.state()["deferred_pending"] == 1

    # Redis recovers; drain replays the deferred alert.
    store.down = False
    drained = a.drain_retries(at=1000.0)
    assert drained["deferred_replayed"] == 1
    assert len(cap.calls) == 1
    assert a.state()["deferred_pending"] == 0


def test_overlimit_ttl_prune():
    store = _FailingStore()
    a = _alerter(store, overlimit_ttl_ms=1000, max_retries=0)
    a._overlimit = [{"exhausted_at": 0.0, "id": "old"},
                    {"exhausted_at": 900.0, "id": "new"}]
    a._prune_overlimit(1000.0)
    assert [r["id"] for r in a._overlimit] == ["new"]


def test_invalid_degrade_mode_rejected():
    with pytest.raises(ValueError):
        WebhookAlerter([], warn_threshold=1, critical_threshold=2,
                       degrade_mode="bogus")


# --- P39 deferred persistence ---

def test_deferred_queue_survives_restart():
    import tempfile
    d = tempfile.mkdtemp(prefix="agentlink-deferred-")
    try:
        path = os.path.join(d, "deferred.json")
        store = _FailingStore()
        store.down = True                        # claim store down
        a = _alerter(store, degrade_mode=FAIL_CLOSED, deferred_state_path=path)
        _Capture(a)                              # no delivery
        r = a.on_depth(1, at=0.0)
        assert r["delivery"].get("deferred") is True
        assert os.path.exists(path)
        assert a.state()["deferred_persisted"] is True

        # Simulate process restart: fresh alerter, same path, Redis still down.
        store2 = _FailingStore()
        store2.down = True
        b = _alerter(store2, degrade_mode=FAIL_CLOSED, deferred_state_path=path)
        assert b.state()["deferred_pending"] == 1
        cap = _Capture(b)
        store2.down = False                      # Redis recovers
        drained = b.drain_retries(at=1000.0)
        assert drained["deferred_replayed"] == 1
        assert len(cap.calls) == 1
        assert b.state()["deferred_pending"] == 0
        # Queue file rewritten empty; another restart must not resurrect it.
        c = _alerter(_FailingStore(), degrade_mode=FAIL_CLOSED, deferred_state_path=path)
        assert c.state()["deferred_pending"] == 0
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_concurrent_deferred_append_shared_path_no_loss():
    """Multiple processes/threads appending to one deferred file keep all."""
    import tempfile
    d = tempfile.mkdtemp(prefix="agentlink-deferred-lock-")
    try:
        path = os.path.join(d, "deferred.json")
        store = _FailingStore()
        store.down = True
        common = dict(warn_threshold=1, critical_threshold=2,
                      signing_secret=SECRET, state_store=store,
                      degrade_mode=FAIL_CLOSED, deferred_state_path=path)
        a = _alerter(store, **common)
        b = _alerter(_FailingStore(), **common)
        b.state_store.down = True
        _Capture(a); _Capture(b)
        a.on_depth(1, at=0.0)   # warning tier
        b.on_depth(2, at=0.0)   # critical tier

        # Both instances see every deferred record from the shared file.
        import json as _json
        with open(path, encoding="utf-8") as f:
            persisted = _json.load(f)["deferred"]
        assert len(persisted) == 2
        assert {r["tier"] for r in persisted} == {"warning", "critical"}
        revived = _alerter(_FailingStore(), **common)
        assert revived.state()["deferred_pending"] == 2
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_fail_closed_defer_counts_degraded_alert():
    store = _FailingStore()
    store.down = True
    a = _alerter(store, degrade_mode=FAIL_CLOSED)
    _Capture(a)
    r = a.on_depth(1, at=0.0)
    assert r["degraded"] is True
    assert a.state()["degraded_alerts"] == 1


def test_atomic_enqueue_under_lock_reloads_shared_state():
    """Two alerters sharing a store must both keep their enqueued records."""
    store = _FailingStore()
    lock = InMemoryDrainLock()
    common = dict(warn_threshold=1, critical_threshold=2,
                  signing_secret=SECRET, max_retries=2, state_store=store,
                  drain_lock=lock, drain_lock_key="enqueue", now=lambda: 0.0)
    a = WebhookAlerter(["http://x"], **common)
    b = WebhookAlerter(["http://x"], **common)
    a._post = lambda u, body, at: {"url": u, "error": "down"}
    b._post = lambda u, body, at: {"url": u, "error": "down"}
    a.send({"send": True, "tier": "warning", "event_id": "a1", "_at": 0.0})
    b.send({"send": True, "tier": "warning", "event_id": "b1", "_at": 0.0})
    ids = {r.get("event_id") for r in store.load_retries()}
    assert len(store.load_retries()) == 2
    assert ids == {"a1", "b1"}


def test_deferred_replay_delivers_across_windows_no_duplicates():
    """Same-tier deferred alerts suppressed in one window are delivered in
    later windows as the dedup bucket advances (P44)."""
    class _DedupStore(_FailingStore):
        def __init__(self):
            super().__init__()
            self.applied = {}

        def claim(self, key, ttl_ms):
            if key in self.applied:
                return False
            self.applied[key] = 1
            return True

        def incr(self, metric, amount=1): pass
        def metrics(self): return {}

    store = _DedupStore()
    clock = [0.0]
    a = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                       state_store=store, cross_node_dedup=True,
                       degrade_mode=FAIL_CLOSED, dedup_ttl_ms=100,
                       now=lambda: clock[0])
    delivered: list[str] = []
    def up(u, b, at):
        try: delivered.append(json.loads(b)["event_id"])
        except Exception: pass
        return {"url": u, "status": 200}
    a._post = up
    # 4 deferred alerts, all same tier (warning), unique event ids.
    for i in range(4):
        a._append_deferred({"tier": "warning", "event_id": f"e{i}",
                            "send": True, "_at": 0.0})
    assert a.pending_deferred() == 4
    # Advance windows and replay each time; one per window bucket.
    for window in range(1, 6):
        clock[0] = window * 100.0
        store.now_ms = clock[0]
        a.drain_retries(at=clock[0])
        if a.pending_deferred() == 0:
            break
    assert a.pending_deferred() == 0
    assert len(delivered) == 4
    assert len(set(delivered)) == 4


def test_cleanup_lock_files_only_when_unlocked():
    import tempfile
    import fcntl
    d = tempfile.mkdtemp(prefix="agentlink-cleanlock-")
    try:
        path = os.path.join(d, "deferred.json")
        a = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                           deferred_state_path=path)
        lock_file = path + ".lock"
        with open(lock_file, "a+") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            # Held by this process (different fd) -> must NOT be removed.
            assert a.cleanup_lock_files() == []
            assert os.path.exists(lock_file)
        # Released -> safe to remove, no error.
        removed = a.cleanup_lock_files()
        assert lock_file in removed
        assert not os.path.exists(lock_file)
        assert a.cleanup_lock_files() == []  # idempotent
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_per_tier_quota_independent():
    """P47: quotas configured per tier are independent; default tier still 1."""
    class _QuotaStore(_FailingStore):
        def __init__(self):
            super().__init__()
            self.counts = {}
        def claim(self, key, ttl_ms):
            n = self.counts.get(key, 0) + 1
            self.counts[key] = n
            return n == 1
        def claim_event(self, key, ttl_ms, quota, event_id):
            # event marker per window+id; count per window key
            marker = f"{key}:{event_id}"
            if marker in self.counts:
                return 2
            n = self.counts.get(key + ":n", 0) + 1
            self.counts[key + ":n"] = n
            self.counts[marker] = 1
            return 1 if n <= quota else 0
        def incr(self, metric, amount=1): pass
        def metrics(self): return {}

    store = _QuotaStore()
    a = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=3,
                       state_store=store, cross_node_dedup=True,
                       replay_batch_quota={"warning": 3, "critical": 2})
    assert a.quota_for_tier("warning") == 3
    assert a.quota_for_tier("critical") == 2
    assert a.quota_for_tier("info") == 1        # default
    delivered = []
    a._post = lambda u, b, at: (
        delivered.append(json.loads(b)["event_id"]) or {"url": u, "status": 200})
    for tier, n in (("warning", 3), ("critical", 2)):
        for i in range(n):
            a._append_deferred({"tier": tier, "send": True,
                                "event_id": f"{tier}-{i}", "_at": 0.0})
    a.drain_retries(at=0.0)
    assert sorted(delivered) == ["critical-0", "critical-1",
                                 "warning-0", "warning-1", "warning-2"]
    assert a.pending_deferred() == 0


def test_duplicate_replay_no_quota_no_redelivery():
    """P47: re-replaying the same event in the same window is a duplicate:
    it consumes no quota and is not delivered again."""
    class _EvStore(_FailingStore):
        def __init__(self):
            super().__init__()
            self.counts = {}
            self.markers = set()
        def claim(self, key, ttl_ms):
            n = self.counts.get(key, 0) + 1
            self.counts[key] = n
            return n == 1
        def claim_event(self, key, ttl_ms, quota, event_id):
            marker = f"{key}:{event_id}"
            if marker in self.markers:
                return 2
            n = self.counts.get(key, 0) + 1
            self.counts[key] = n
            if n <= quota:
                self.markers.add(marker)
                return 1
            return 0
        def incr(self, metric, amount=1): pass
        def metrics(self): return {}

    store = _EvStore()
    a = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                       state_store=store, cross_node_dedup=True,
                       replay_batch_quota={"warning": 1})
    delivered = []
    a._post = lambda u, b, at: (
        delivered.append(json.loads(b)["event_id"]) or {"url": u, "status": 200})
    decision = {"tier": "warning", "send": True, "event_id": "dup-1", "_at": 0.0}
    # First replay: allow + deliver.
    a._append_deferred(dict(decision))
    a.drain_retries(at=0.0)
    assert delivered == ["dup-1"]
    # Re-replay same decision in the SAME window: duplicate -> no deliver.
    a._append_deferred(dict(decision))
    a.drain_retries(at=0.0)
    assert delivered == ["dup-1"]
    assert a.pending_deferred() == 0
    # A different event in the same window is denied (quota=1) -> stays queued.
    a._append_deferred({"tier": "warning", "send": True,
                        "event_id": "dup-2", "_at": 0.0})
    a.drain_retries(at=0.0)
    assert delivered == ["dup-1"]
    assert a.pending_deferred() == 1


def test_replay_batch_quota_releases_multiple_per_window():
    """P46: configured quota releases several same-tier deferred alerts in one
    window; default quota=1 keeps the original single-send semantics."""
    class _QuotaStore(_FailingStore):
        def __init__(self):
            super().__init__()
            self.counts = {}
        def claim(self, key, ttl_ms):
            n = self.counts.get(key, 0) + 1
            self.counts[key] = n
            return n == 1
        def claim_many(self, key, ttl_ms, quota):
            n = self.counts.get(key, 0) + 1
            self.counts[key] = n
            return n <= quota
        def incr(self, metric, amount=1): pass
        def metrics(self): return {}

    delivered = []
    def make(quota):
        s = _QuotaStore()
        a = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                           state_store=s, cross_node_dedup=True,
                           replay_batch_quota=quota, now=lambda: 0.0)
        def up(u, b, at):
            delivered.append(json.loads(b)["event_id"])
            return {"url": u, "status": 200}
        a._post = up
        for i in range(5):
            a._append_deferred({"tier": "warning", "send": True,
                                "event_id": f"q{quota}-{i}", "_at": 0.0})
        a.drain_retries(at=0.0)
        return a

    a1 = make(1)
    assert len([d for d in delivered if d.startswith("q1-")]) == 1
    assert a1.pending_deferred() == 4
    a5 = make(5)
    assert len([d for d in delivered if d.startswith("q5-")]) == 5
    assert a5.pending_deferred() == 0


def test_cleanup_lock_held_file_not_removed_even_with_retries():
    import tempfile
    import fcntl
    d = tempfile.mkdtemp(prefix="agentlink-lockrace-")
    try:
        path = os.path.join(d, "deferred.json")
        a = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                           deferred_state_path=path)
        lf_path = path + ".lock"
        with open(lf_path, "a+") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            removed = a.cleanup_lock_files(retries=3)
            assert lf_path not in removed
            assert os.path.exists(lf_path)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_tombstone_prevents_double_count_after_inflight_ttl():
    """P45: even after the short-lived inflight key expires, the permanent
    tombstone hash rejects re-applying the same batch."""
    class _TombStore(_FailingStore):
        def __init__(self):
            super().__init__()
            self.counters = {}
            self.tombstones = {}
            self.inflight = {}

        def incr(self, metric, amount=1): raise ConnectionError("stage")
        def metrics(self): return dict(self.counters)

        def incr_idempotent(self, metric, amount, batch_id, ttl_ms=604800000):
            # Simulate inflight key expiring between calls.
            if batch_id in self.tombstones:
                return False
            self.inflight.clear()           # TTL expiry
            self.tombstones[batch_id] = 1   # permanent tombstone
            self.counters[metric] = self.counters.get(metric, 0) + amount
            return True

    store = _TombStore()
    a = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                       state_store=store)
    a._incr_shared("degraded_alerts", 5)
    a.flush_pending_metrics()
    a.flush_pending_metrics()
    assert store.counters["degraded_alerts"] == 5
    assert len(store.tombstones) == 1


def test_legacy_store_fallback_stays_idempotent():
    """Store without incr_idempotent: client-side ledger prevents re-apply."""
    import tempfile
    d = tempfile.mkdtemp(prefix="agentlink-legacy-")
    try:
        path = os.path.join(d, "deferred.json")
        class _Legacy(_FailingStore):
            def __init__(self):
                super().__init__()
                self.calls = 0
            def incr(self, metric, amount=1):
                self.calls += 1
            def metrics(self): return {}
        store = _Legacy()
        a = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                           state_store=store, deferred_state_path=path)
        a._incr_shared("degraded_alerts", 3)
        a.flush_pending_metrics()
        assert store.calls == 1
        # Simulate crash restart with staged batch still on disk.
        b = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                           state_store=store, deferred_state_path=path)
        b.flush_pending_metrics()
        assert store.calls == 1, "legacy fallback must not re-apply"
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_flush_does_not_hold_file_lock_during_slow_redis():
    """P45: with an idempotent store, a slow incr must not block another
    process reading/writing the staged file (lock held only briefly)."""
    import tempfile
    import threading
    d = tempfile.mkdtemp(prefix="agentlink-noblock-")
    try:
        path = os.path.join(d, "deferred.json")
        class _Slow(_FailingStore):
            def __init__(self):
                super().__init__()
                self.counters = {}
                self.entered = threading.Event()
                self.release = threading.Event()
            def incr(self, metric, amount=1): raise ConnectionError("stage")
            def metrics(self): return dict(self.counters)
            def incr_idempotent(self, metric, amount, batch_id, ttl_ms=604800000):
                self.entered.set()
                self.release.wait(timeout=5)   # simulate slow Redis call
                self.counters[metric] = self.counters.get(metric, 0) + amount
                return True
        store = _Slow()
        a = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                           state_store=store, deferred_state_path=path)
        a._incr_shared("degraded_alerts", 2)
        t = threading.Thread(target=a.flush_pending_metrics)
        t.start()
        assert store.entered.wait(timeout=3)
        # While Redis I/O is in flight, another instance must acquire the
        # staged-file lock promptly (no long hold).
        b = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                           state_store=store, deferred_state_path=path)
        acquired = [False]
        def probe():
            with b._deferred_lock():
                acquired[0] = True
        p = threading.Thread(target=probe)
        p.start()
        p.join(timeout=2)
        assert acquired[0] is True, "file lock must be free during Redis I/O"
        store.release.set()
        t.join(timeout=5)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_idempotent_backfill_crash_window_no_double_count():
    """Simulate: Redis applied the increment but local removal was lost (crash).
    Reloading the same staged batch must not add to Redis a second time."""
    class _IdemStore(_FailingStore):
        def __init__(self):
            super().__init__()
            self.counters = {}
            self.applied = set()
            self.last_batch = ""

        def incr_idempotent(self, metric, amount, batch_id, ttl_ms=1000):
            self.last_batch = batch_id.split(":")[0]
            if batch_id in self.applied:
                return False
            self.applied.add(batch_id)
            self.counters[metric] = self.counters.get(metric, 0) + amount
            return True

        def incr(self, metric, amount=1):
            raise ConnectionError("redis down -> stage locally")

        def metrics(self):
            return dict(self.counters)

    import tempfile
    d = tempfile.mkdtemp(prefix="agentlink-idem-")
    try:
        path = os.path.join(d, "deferred.json")
        store = _IdemStore()
        a = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                           state_store=store, deferred_state_path=path)
        a._incr_shared("degraded_alerts", 4)
        metrics_path = path + ".metrics"
        # Batch id generated and persisted before Redis was touched.
        with open(metrics_path, encoding="utf-8") as f:
            staged_before = json.load(f)
        batch_id = staged_before["batch"]
        flushed = a.flush_pending_metrics()
        assert flushed == {"degraded_alerts": 4}
        assert store.counters["degraded_alerts"] == 4
        # Simulate crash before local removal: rewrite staged file with the
        # SAME batch id Redis recorded as applied (removal never persisted).
        applied_batch = next(iter(store.applied))
        with open(metrics_path, "w", encoding="utf-8") as f:
            json.dump({"version": 0, "batch": applied_batch.rsplit(":", 1)[0],
                       "metrics": {"degraded_alerts": 4}}, f)
        # Fresh process instance reloads the staged batch.
        b = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                           state_store=store, deferred_state_path=path)
        b.flush_pending_metrics()
        assert store.counters["degraded_alerts"] == 4  # no double count
        assert b.state()["pending_metrics"] == {}
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_concurrent_flush_shared_file_no_double_count():
    """Two processes flushing the same staged file apply each metric once."""
    import tempfile
    d = tempfile.mkdtemp(prefix="agentlink-idem-conc-")
    try:
        path = os.path.join(d, "deferred.json")
        class _Shared:
            def __init__(self):
                self.lock = __import__("threading").Lock()
                self.counters = {}
                self.applied = set()
            def incr_idempotent(self, metric, amount, batch_id, ttl_ms=1000):
                with self.lock:
                    if batch_id in self.applied:
                        return False
                    self.applied.add(batch_id)
                    self.counters[metric] = self.counters.get(metric, 0) + amount
                    return True
            def incr(self, metric, amount=1):
                raise ConnectionError("down -> stage")
            def metrics(self):
                with self.lock:
                    return dict(self.counters)
        shared = _Shared()
        seed = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                              state_store=shared, deferred_state_path=path)
        seed._incr_shared("drain_lock_skipped", 7)
        results = []
        def run():
            a = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                               state_store=shared, deferred_state_path=path)
            results.append(a.flush_pending_metrics())
        ts = [__import__("threading").Thread(target=run) for _ in range(2)]
        for t in ts: t.start()
        for t in ts: t.join(timeout=10)
        # Legacy fallback relies on the client-side ledger under the file lock;
        # the shared counter must be applied exactly once even if both calls
        # report a flush result.
        assert shared.counters["drain_lock_skipped"] == 7
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_pending_metrics_backfill_on_recovery_no_double_count():
    """Counters incremented during a Redis outage are staged and backfilled
    once, without loss or duplication."""
    class _FlakyStore(_FailingStore):
        def __init__(self):
            super().__init__()
            self.down = False
            self.counters = {}

        def incr(self, metric, amount=1):
            if self.down:
                raise ConnectionError("redis down")
            self.counters[metric] = self.counters.get(metric, 0) + amount

        def metrics(self):
            if self.down:
                raise ConnectionError("redis down")
            return dict(self.counters)

        def claim(self, key, ttl_ms):
            if self.down:
                raise ConnectionError("redis down")
            return True

    store = _FlakyStore()
    store.down = True
    a = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                       state_store=store, now=lambda: 0.0)
    a._incr_shared("degraded_alerts", 3)
    a._incr_shared("degraded_alerts", 2)
    a._incr_shared("degrade:claim", 1)
    assert store.counters == {}                       # nothing reached Redis
    assert a.state()["pending_metrics"]["degraded_alerts"] == 5
    # Visible view still shows the staged count during outage.
    assert a.state()["degraded_alerts"] == 5

    # Redis recovers: two flushes must backfill exactly once.
    store.down = False
    first = a.flush_pending_metrics()
    second = a.flush_pending_metrics()
    assert first == {"degraded_alerts": 5, "degrade:claim": 1}
    assert second == {}
    assert store.counters["degraded_alerts"] == 5
    assert store.counters["degrade:claim"] == 1
    assert a.state()["pending_metrics"] == {}
    assert a.state()["degraded_alerts"] == 5          # no double count


def test_pending_metrics_survive_restart(tmp_path=None):
    import tempfile
    d = tempfile.mkdtemp(prefix="agentlink-metrics-")
    try:
        path = os.path.join(d, "deferred.json")
        class _Down(_FailingStore):
            def incr(self, metric, amount=1):
                raise ConnectionError("down")
            def metrics(self): return {}
        s1 = _Down()
        a = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                           state_store=s1, deferred_state_path=path)
        a._incr_shared("drain_lock_skipped", 4)
        assert os.path.exists(path + ".metrics")
        # Fresh instance after restart, Redis recovered.
        class _Up(_FailingStore):
            def __init__(self):
                super().__init__()
                self.counters = {}
            def incr(self, metric, amount=1):
                self.counters[metric] = self.counters.get(metric, 0) + amount
            def metrics(self): return dict(self.counters)
        s2 = _Up()
        b = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                           state_store=s2, deferred_state_path=path)
        # state() auto-flushes recovered counters to Redis (no double count).
        st = b.state()
        assert st["pending_metrics"] == {}
        assert st["cross_node_metrics"].get("drain_lock_skipped") == 4
        assert s2.counters.get("drain_lock_skipped") == 4
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_cross_node_metrics_aggregate_via_store():
    class _MetricStore(_FailingStore):
        def __init__(self):
            super().__init__()
            self.counters = {}

        def incr(self, metric, amount=1):
            self.counters[metric] = self.counters.get(metric, 0) + amount

        def metrics(self):
            return dict(self.counters)

    store = _MetricStore()
    lock = InMemoryDrainLock()
    a = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                       signing_secret=SECRET, state_store=store,
                       drain_lock=lock, drain_lock_key="m", now=lambda: 0.0)
    b = WebhookAlerter(["http://x"], warn_threshold=1, critical_threshold=2,
                       signing_secret=SECRET, state_store=store,
                       drain_lock=lock, drain_lock_key="m", now=lambda: 0.0)
    lock.acquire("m", "holder", 1000)
    b.drain_retries(at=0.0)        # lock busy -> shared counter
    lock.release("m", "holder")
    assert store.counters.get("drain_lock_skipped") == 1
    assert a.state()["drain_lock_skipped"] == 1
    assert b.state()["drain_lock_skipped"] == 1
    assert a.state()["cross_node_metrics"]["drain_lock_skipped"] == 1


def test_deferred_file_is_atomic_json():
    import json as _json
    import tempfile
    d = tempfile.mkdtemp(prefix="agentlink-deferred-")
    try:
        path = os.path.join(d, "d.json")
        store = _FailingStore()
        store.down = True
        a = _alerter(store, degrade_mode=FAIL_CLOSED, deferred_state_path=path)
        a.on_depth(1, at=0.0)
        with open(path, encoding="utf-8") as f:
            doc = _json.load(f)
        assert isinstance(doc.get("deferred"), list) and len(doc["deferred"]) == 1
        assert not list(Path(d).glob(".alert-deferred-*.json"))  # no temp files left
    finally:
        shutil.rmtree(d, ignore_errors=True)
