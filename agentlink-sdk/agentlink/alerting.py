"""DLQ webhook alerting: tiered thresholds, dedup/throttle, HMAC signing and
a failure retry queue (stdlib only).

Deliberately dependency-free so it can be unit-tested with a loopback mock
server and a fake clock. No alert is sent unless at least one webhook URL is
configured, so existing stderr-only behaviour is preserved by default.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from typing import Any, Callable, Optional, Protocol, runtime_checkable
from urllib.parse import urlparse

DEFAULT_WARN_THRESHOLD = 10
DEFAULT_CRITICAL_THRESHOLD = 50
DEFAULT_ALERT_THROTTLE_MS = 60_000
DEFAULT_ALERT_TIMEOUT_S = 2.0
DEFAULT_WEBHOOK_MAX_RETRIES = 3
DEFAULT_WEBHOOK_RETRY_BASE_MS = 500
DEFAULT_WEBHOOK_RETRY_MAX_MS = 30_000

TIER_WARNING = "warning"
TIER_CRITICAL = "critical"
SIGNATURE_HEADER = "X-AgentLink-Signature"
TIMESTAMP_HEADER = "X-AgentLink-Timestamp"
EVENT_ID_HEADER = "X-AgentLink-Event-Id"
DEFAULT_MAX_AGE_MS = 300_000          # 5 min freshness window (P36)
DEFAULT_DEDUP_TTL_MS = 300_000


@runtime_checkable
class AlertStateStore(Protocol):
    """Optional persistence for the retry queue / overlimit records (P35).

    Implemented by Redis in ``compat.py``; in-memory fallback keeps the
    dependency-free default behaviour unchanged.
    """
    def load_retries(self) -> list[dict]: ...
    def save_retries(self, records: list[dict]) -> None: ...
    def load_overlimit(self) -> list[dict]: ...
    def save_overlimit(self, records: list[dict]) -> None: ...


@runtime_checkable
class NonceStore(Protocol):
    """Replay/nonce dedup store for P36 verification."""
    def claim(self, key: str, ttl_ms: int) -> bool: ...


@runtime_checkable
class MetricStore(Protocol):
    """Cross-node counter aggregation (P40); optional on AlertStateStore."""
    def incr(self, metric: str, amount: int = 1) -> None: ...
    def metrics(self) -> dict: ...


@runtime_checkable
class DrainLock(Protocol):
    """Lease-based distributed lock for the retry drain (P37).

    ``acquire`` must be atomic (SET NX PX); ``release`` must only delete the
    key if ``token`` still matches (compare-and-delete via Lua), so a node
    whose lease expired cannot delete a new owner's lock.
    """
    def acquire(self, key: str, token: str, ttl_ms: int) -> bool: ...
    def renew(self, key: str, token: str, ttl_ms: int) -> bool: ...
    def release(self, key: str, token: str) -> bool: ...


FAIL_OPEN = "fail-open"
FAIL_CLOSED = "fail-closed"


class InMemoryDrainLock:
    """Process-local DrainLock for tests / single-node default."""

    def __init__(self) -> None:
        self._locks: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()
        self._now = lambda: time.time() * 1000

    def acquire(self, key: str, token: str, ttl_ms: int) -> bool:
        now = self._now()
        with self._lock:
            current = self._locks.get(key)
            if current and current[1] > now:
                return False
            self._locks[key] = (token, now + ttl_ms)
            return True

    def renew(self, key: str, token: str, ttl_ms: int) -> bool:
        now = self._now()
        with self._lock:
            current = self._locks.get(key)
            if not current or current[0] != token or current[1] <= now:
                return False
            self._locks[key] = (token, now + ttl_ms)
            return True

    def release(self, key: str, token: str) -> bool:
        with self._lock:
            current = self._locks.get(key)
            if not current or current[0] != token:
                return False
            self._locks.pop(key, None)
            return True


def signature_payload(timestamp: int, body: bytes) -> bytes:
    """Canonical bytes signed by the webhook HMAC (``<ts>.<body>``)."""
    return str(int(timestamp)).encode("ascii") + b"." + body


def sign_webhook(secret: str, timestamp: int, body: bytes) -> str:
    """Return the ``sha256=<hex>`` signature for a webhook payload."""
    digest = hmac.new(secret.encode("utf-8"), signature_payload(timestamp, body),
                      hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_signature(secret: str, timestamp: int, body: bytes,
                             header: str) -> bool:
    """Constant-time verification of a webhook signature header."""
    if not isinstance(header, str) or not header.startswith("sha256="):
        return False
    expected = sign_webhook(secret, timestamp, body)
    return hmac.compare_digest(expected, header)


class InMemoryNonceStore:
    """Process-local nonce dedup (used when no shared store is configured)."""

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def claim(self, key: str, ttl_ms: int) -> bool:
        now = time.time() * 1000
        with self._lock:
            for seen_key, expires in list(self._seen.items()):
                if expires <= now:
                    self._seen.pop(seen_key, None)
            if key in self._seen:
                return False
            self._seen[key] = now + ttl_ms
            return True


class WebhookVerifier:
    """Receiver-side verification: HMAC + timestamp freshness + event-id dedup.

    ``now`` is injectable so tests can simulate stale timestamps without
    sleeping. ``nonce_store`` defaults to an in-process store; a Redis-backed
    one can be supplied for cross-node replay protection (P36).
    """

    def __init__(self, secret: str, *, max_age_ms: int = DEFAULT_MAX_AGE_MS,
                 nonce_store: Optional[NonceStore] = None,
                 now: Optional[Callable[[], float]] = None) -> None:
        if not isinstance(secret, str) or not secret:
            raise ValueError("secret must be a non-empty string")
        if max_age_ms <= 0:
            raise ValueError("max_age_ms must be positive")
        self.secret = secret
        self.max_age_ms = int(max_age_ms)
        self.nonce_store: NonceStore = nonce_store or InMemoryNonceStore()
        self._now = now or (lambda: time.time() * 1000)

    def verify(self, headers: dict[str, str], body: bytes,
               *, now: Optional[float] = None) -> dict[str, Any]:
        """Return ``{ok, reason}``; never raises on malformed input."""
        at = self._now() if now is None else now
        ts_raw = headers.get(TIMESTAMP_HEADER, "")
        sig = headers.get(SIGNATURE_HEADER, "")
        event_id = headers.get(EVENT_ID_HEADER, "")
        try:
            ts = int(ts_raw)
        except (ValueError, TypeError):
            return {"ok": False, "reason": "missing or invalid timestamp"}
        if abs(at - ts) > self.max_age_ms:
            return {"ok": False, "reason": f"stale timestamp (age={int(abs(at - ts))}ms)"}
        if not verify_webhook_signature(self.secret, ts, body, sig):
            return {"ok": False, "reason": "invalid signature"}
        if not event_id:
            return {"ok": False, "reason": "missing event id"}
        if not self.nonce_store.claim(f"webhook:nonce:{event_id}", self.max_age_ms):
            return {"ok": False, "reason": "replayed event id"}
        return {"ok": True, "reason": "verified"}


class WebhookAlerter:
    """Evaluate DLQ depth into tiers and POST alerts to configured webhooks.

    - crossing into a different tier always fires (escalation or recovery);
    - repeated samples in the same tier are suppressed until ``throttle_ms``
      has elapsed since the last alert for that tier (dedup/throttle);
    - when ``signing_secret`` is set every POST carries a timestamp + HMAC;
    - failed deliveries enter a retry queue with exponential backoff; after
      ``max_retries`` attempts the record is moved to ``overlimit`` (dead
      record) and never retried again.
    """

    def __init__(self, urls: Optional[list[str]] = None, *,
                 warn_threshold: int = DEFAULT_WARN_THRESHOLD,
                 critical_threshold: int = DEFAULT_CRITICAL_THRESHOLD,
                 throttle_ms: float = DEFAULT_ALERT_THROTTLE_MS,
                 timeout_s: float = DEFAULT_ALERT_TIMEOUT_S,
                 signing_secret: Optional[str] = None,
                 max_retries: int = DEFAULT_WEBHOOK_MAX_RETRIES,
                 retry_base_ms: float = DEFAULT_WEBHOOK_RETRY_BASE_MS,
                 retry_max_ms: float = DEFAULT_WEBHOOK_RETRY_MAX_MS,
                 state_store: Optional[AlertStateStore] = None,
                 cross_node_dedup: bool = False,
                 nonce_store: Optional[NonceStore] = None,
                 dedup_ttl_ms: int = DEFAULT_DEDUP_TTL_MS,
                 replay_batch_quota: Any = 1,
                 drain_lock: Optional[DrainLock] = None,
                 drain_lock_key: str = "agentlink:webhook:drain",
                 drain_lock_ttl_ms: int = 30_000,
                 drain_owner: str = "",
                 degrade_mode: str = FAIL_OPEN,
                 overlimit_ttl_ms: int = 0,
                 deferred_state_path: Optional[str] = None,
                 enqueue_lock_attempts: int = 50,
                 now: Optional[Callable[[], float]] = None) -> None:
        warn = int(warn_threshold)
        critical = int(critical_threshold)
        if warn < 1 or critical < warn:
            raise ValueError("require 1 <= warn_threshold <= critical_threshold")
        if throttle_ms < 0:
            raise ValueError("throttle_ms must be >= 0")
        if not isinstance(max_retries, int) or isinstance(max_retries, bool) or max_retries < 0:
            raise ValueError("max_retries must be a non-negative integer")
        if retry_base_ms <= 0 or retry_max_ms < retry_base_ms:
            raise ValueError("require 0 < retry_base_ms <= retry_max_ms")
        if signing_secret is not None and (not isinstance(signing_secret, str)
                                           or not signing_secret):
            raise ValueError("signing_secret must be a non-empty string or None")
        if now is not None and not callable(now):
            raise ValueError("now must be a callable")
        if degrade_mode not in (FAIL_OPEN, FAIL_CLOSED):
            raise ValueError("degrade_mode must be fail-open or fail-closed")
        if overlimit_ttl_ms < 0:
            raise ValueError("overlimit_ttl_ms must be >= 0")
        self.urls = [str(u).strip() for u in (urls or []) if str(u).strip()]
        self.warn_threshold = warn
        self.critical_threshold = critical
        self.throttle_ms = float(throttle_ms)
        self.timeout_s = float(timeout_s)
        self.signing_secret = signing_secret
        self.max_retries = max_retries
        self.retry_base_ms = float(retry_base_ms)
        self.retry_max_ms = float(retry_max_ms)
        self._now = now or (lambda: time.time() * 1000)
        self._lock = threading.Lock()
        self._last_tier: Optional[str] = None
        self._last_sent: dict[str, float] = {}
        self.history: list[dict[str, Any]] = []
        self.state_store = state_store
        self.cross_node_dedup = bool(cross_node_dedup)
        self.dedup_ttl_ms = int(dedup_ttl_ms)
        if isinstance(replay_batch_quota, dict):
            self.replay_batch_quotas: dict[str, int] = {
                str(k): max(1, int(v)) for k, v in replay_batch_quota.items()
            }
            self.replay_quota_default = 1
        else:
            self.replay_batch_quotas = {}
            self.replay_quota_default = max(1, int(replay_batch_quota))
        self.event_nonce_store: NonceStore = nonce_store or InMemoryNonceStore()
        self._dedup_claimed: dict[str, float] = {}
        self._dedup_counts: dict[str, int] = {}
        self.drain_lock = drain_lock
        self.drain_lock_key = drain_lock_key
        self.drain_lock_ttl_ms = int(drain_lock_ttl_ms)
        self.drain_owner = drain_owner or f"owner-{id(self)}"
        self.degrade_mode = degrade_mode
        self.overlimit_ttl_ms = int(overlimit_ttl_ms)
        self.enqueue_lock_attempts = max(1, int(enqueue_lock_attempts))
        self.deferred_state_path = deferred_state_path or ""
        self._pending_metrics: dict[str, int] = {}
        self._pending_metrics_lock = threading.Lock()
        self._metrics_version = 0
        self._metrics_batch = ""
        self._applied_batches: dict[str, float] = {}
        if self.deferred_state_path:
            self._load_pending_metrics()
        self.degrade_failures: dict[str, int] = {}
        self.degraded_alerts = 0
        self.drain_lock_skipped = 0
        self._deferred: list[dict[str, Any]] = []
        self._last_claim_failed = False
        self._local = threading.local()
        self._load_deferred()
        # Load persisted retry/overlimit state so a restarted process recovers.
        self._retries: list[dict[str, Any]] = []
        self._overlimit: list[dict[str, Any]] = []
        if self.state_store is not None:
            try:
                loaded = self.state_store.load_retries()
                self._retries = [self._decode_record(r) for r in loaded]
                self._overlimit = list(self.state_store.load_overlimit())
            except Exception as ex:
                self._record_internal(f"load state: {type(ex).__name__}: {str(ex)[:120]}")

    @staticmethod
    def _record_internal(message: str) -> None:
        print("webhook-alerter error:", message, file=__import__("sys").stderr)

    @staticmethod
    def _encode_record(record: dict[str, Any]) -> dict[str, Any]:
        out = dict(record)
        if isinstance(out.get("body"), bytes):
            out["body"] = base64.b64encode(out["body"]).decode("ascii")
            out["_body_encoding"] = "base64"
        return out

    @staticmethod
    def _decode_record(record: dict[str, Any]) -> dict[str, Any]:
        out = dict(record)
        if out.get("_body_encoding") == "base64":
            try:
                out["body"] = base64.b64decode(out["body"])
            except Exception:
                out["body"] = b""
        return out

    @contextmanager
    def _deferred_lock(self):
        """Cross-process exclusive lock on the deferred queue file (P41).

        Uses stdlib ``fcntl.flock`` on a sibling ``.lock`` file. On platforms
        without fcntl (Windows) it degrades to the in-process lock only.
        """
        path = self.deferred_state_path
        if not path or getattr(self._local, "deferred_lock_held", False):
            yield  # reentrant (e.g. flush -> save_pending_metrics)
            return
        parent = os.path.dirname(os.path.abspath(path)) or "."
        try:
            os.makedirs(parent, exist_ok=True)
            lock_path = path + ".lock"
            with open(lock_path, "a+") as lf:
                try:
                    import fcntl
                    fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
                except (ImportError, OSError):
                    pass
                self._local.deferred_lock_held = True
                try:
                    yield
                finally:
                    self._local.deferred_lock_held = False
        except OSError as ex:
            self._record_internal(f"deferred lock: {type(ex).__name__}: {str(ex)[:120]}")
            yield

    def _read_deferred_file(self) -> list[dict[str, Any]]:
        path = self.deferred_state_path
        if not path or not os.path.exists(path):
            return []
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            items = (data or {}).get("deferred") or []
            return [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []
        except (OSError, ValueError, TypeError):
            return []

    def _write_deferred_file(self, records: list[dict[str, Any]]) -> None:
        path = self.deferred_state_path
        if not path:
            return
        parent = os.path.dirname(os.path.abspath(path)) or "."
        fd, tmp = tempfile.mkstemp(prefix=".alert-deferred-", suffix=".json", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"deferred": records}, f, ensure_ascii=False)
            os.replace(tmp, path)
        except OSError as ex:
            self._record_failure("deferred_persist")
            self._record_internal(f"save deferred: {type(ex).__name__}: {str(ex)[:120]}")
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def _load_deferred(self) -> None:
        """Restore fail-closed deferred alerts from a local JSON queue (P39)."""
        if not self.deferred_state_path:
            return
        with self._deferred_lock():
            self._deferred = self._read_deferred_file()

    def _save_deferred(self) -> None:
        """Write the current in-memory queue under the cross-process lock."""
        if not self.deferred_state_path:
            return
        with self._deferred_lock():
            self._write_deferred_file(list(self._deferred))

    def _append_deferred(self, decision: dict[str, Any]) -> None:
        """Read-modify-write under the file lock: append without clobbering
        another process's deferred alerts sharing the same path (P41)."""
        with self._lock:
            self._deferred.append(dict(decision))
        if not self.deferred_state_path:
            return
        with self._deferred_lock():
            records = self._read_deferred_file()
            records.append(dict(decision))
            self._write_deferred_file(records)
            with self._lock:
                self._deferred = records

    def _claim_all_deferred(self) -> list[dict[str, Any]]:
        """Atomically detach the whole queue under the file lock (P41)."""
        if not self.deferred_state_path:
            with self._lock:
                claimed, self._deferred = list(self._deferred), []
            return claimed
        with self._deferred_lock():
            records = self._read_deferred_file()
            self._write_deferred_file([])
            with self._lock:
                self._deferred = []
            return records

    def _readd_deferred(self, records: list[dict[str, Any]]) -> None:
        """Merge records back under the file lock after a failed replay."""
        if not records:
            return
        with self._deferred_lock():
            current = self._read_deferred_file()
            current.extend(records)
            self._write_deferred_file(current)
            with self._lock:
                self._deferred = current

    @property
    def _pending_metrics_path(self) -> str:
        return self.deferred_state_path + ".metrics" if self.deferred_state_path else ""

    def _load_pending_metrics(self) -> None:
        path = self._pending_metrics_path
        if not path or not os.path.exists(path):
            return
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                # New format: {"version": N, "batch": id, "metrics": {...}}
                # Legacy flat format {"metric": amount} is still accepted.
                metrics = data.get("metrics") if "metrics" in data else data
                with self._pending_metrics_lock:
                    self._pending_metrics = {
                        str(k): int(v) for k, v in metrics.items()
                        if k not in ("version", "batch")
                    }
                    self._metrics_version = int(data.get("version") or 0)
                    self._metrics_batch = data.get("batch") or ""
                    applied = data.get("applied_batches") or {}
                    self._applied_batches = {
                        str(k): float(v) for k, v in applied.items()
                    } if isinstance(applied, dict) else {}
        except (OSError, ValueError, TypeError) as ex:
            self._record_internal(f"load pending metrics: {type(ex).__name__}")

    def _save_pending_metrics(self, *, batch: str | None = None,
                              bump: bool = False) -> None:
        path = self._pending_metrics_path
        if not path:
            return
        with self._deferred_lock():
            with self._pending_metrics_lock:
                if bump:
                    self._metrics_version += 1
                if batch is not None:
                    self._metrics_batch = batch
                payload = {
                    "version": self._metrics_version,
                    "batch": self._metrics_batch,
                    "metrics": dict(self._pending_metrics),
                    "applied_batches": dict(self._applied_batches),
                }
            parent = os.path.dirname(os.path.abspath(path)) or "."
            try:
                fd, tmp = tempfile.mkstemp(prefix=".alert-metrics-", suffix=".json", dir=parent)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(payload, f, ensure_ascii=False)
                os.replace(tmp, path)
            except OSError as ex:
                self._record_internal(f"save pending metrics: {type(ex).__name__}")

    def _incr_shared(self, metric: str, amount: int = 1) -> None:
        store = self.state_store
        if store is not None and hasattr(store, "incr"):
            try:
                store.incr(metric, amount)  # type: ignore[attr-defined]
                return
            except Exception as ex:
                self._record_internal(
                    f"shared incr deferred: {type(ex).__name__}")
        # Redis unavailable: stage locally so recovery can backfill (P42).
        with self._pending_metrics_lock:
            self._pending_metrics[metric] = self._pending_metrics.get(metric, 0) + int(amount)
        self._save_pending_metrics()

    def flush_pending_metrics(self) -> dict[str, int]:
        """Idempotently backfill staged counters to Redis once it recovers.

        P43: each flush claims a persisted batch id; the store applies the
        increment at most once for that batch (Redis Lua SET NX + HINCRBY).
        The whole read-batch-apply-remove cycle is serialized by the cross-
        process file lock, with a version check so a stale in-memory copy
        cannot overwrite a sibling process's staged metrics. A crash after
        Redis applied but before local removal is safe: the same batch id is
        reloaded from disk and the store refuses to apply it twice.

        Returns the metrics newly applied in this call.
        """
        store = self.state_store
        if store is None or not hasattr(store, "incr") or not self._pending_metrics:
            return {}
        idempotent = hasattr(store, "incr_idempotent")

        # --- Phase 1 (short lock): refresh + snapshot + persist batch id ---
        with self._deferred_lock():
            self._load_pending_metrics()
            with self._pending_metrics_lock:
                snapshot = dict(self._pending_metrics)
                batch = self._metrics_batch or uuid.uuid4().hex
            if not snapshot:
                return {}
            # Persist batch id BEFORE any Redis I/O (crash-window safety).
            self._save_pending_metrics(batch=batch)

        # --- Phase 2: Redis I/O ---
        # Idempotent store: no file lock held (Redis Lua tombstone dedups by
        # batch id, so concurrent flushers cannot double count) -> other
        # processes never block on slow Redis I/O (P45).
        # Legacy store (no Lua): hold the file lock so the client-side ledger
        # check + incr + ledger write is atomic across processes.
        flushed: dict[str, int] = {}
        fallback_keys: list[str] = []

        def apply_metrics() -> None:
            for metric, amount in snapshot.items():
                key = f"{batch}:{metric}"
                with self._pending_metrics_lock:
                    already = key in self._applied_batches
                if already:
                    flushed[metric] = amount   # ledger: already applied
                    continue
                try:
                    if idempotent:
                        store.incr_idempotent(metric, amount, key)  # type: ignore[attr-defined]
                        # Redis tombstone makes repeats safe past inflight TTL.
                    else:
                        # Legacy fallback: local ledger guarantees idempotence
                        # instead of degrading to P42 non-idempotent incr.
                        store.incr(metric, amount)  # type: ignore[attr-defined]
                        fallback_keys.append(key)
                    flushed[metric] = amount
                except Exception:
                    continue

        if idempotent:
            apply_metrics()
        else:
            with self._deferred_lock():
                self._load_pending_metrics()
                apply_metrics()
                with self._pending_metrics_lock:
                    for key in fallback_keys:
                        self._applied_batches[key] = time.time() * 1000
                self._save_pending_metrics(batch=batch)

        # --- Phase 3 (short lock): remove flushed + update ledger + version ---
        with self._deferred_lock():
            self._load_pending_metrics()  # merge any sibling writes from phase 2
            with self._pending_metrics_lock:
                for metric in flushed:
                    self._pending_metrics.pop(metric, None)
                for key in fallback_keys:
                    self._applied_batches[key] = time.time() * 1000
                # Bound the local ledger (7d) to avoid unbounded growth.
                cutoff = time.time() * 1000 - 604_800_000
                self._applied_batches = {
                    k: v for k, v in self._applied_batches.items() if v > cutoff
                }
            self._save_pending_metrics(batch="", bump=True)
        return flushed

    def _record_failure(self, operation: str) -> None:
        with self._lock:
            self.degrade_failures[operation] = self.degrade_failures.get(operation, 0) + 1
        self._incr_shared(f"degrade:{operation}")

    def _reload_from_store(self) -> None:
        """Refresh shared retry/overlimit state from the store under the drain lock."""
        if self.state_store is None:
            return
        try:
            loaded_retries = [self._decode_record(r)
                              for r in self.state_store.load_retries()]
            loaded_overlimit = list(self.state_store.load_overlimit())
            with self._lock:
                self._retries = loaded_retries
                self._overlimit = loaded_overlimit
        except Exception as ex:
            self._record_failure("load")
            self._record_internal(f"reload state: {type(ex).__name__}: {str(ex)[:120]}")

    def _persist(self) -> bool:
        """Persist state; on Redis failure apply the configured degrade policy.

        Returns True on success or when fail-open decided to continue.
        """
        if self.state_store is None:
            return True
        try:
            self.state_store.save_retries([self._encode_record(r) for r in self._retries])
            self.state_store.save_overlimit(list(self._overlimit))
            return True
        except Exception as ex:
            self._record_failure("persist")
            self._record_internal(f"persist state: {type(ex).__name__}: {str(ex)[:120]}")
            # In-memory retry queue is authoritative and retained; no alert is
            # lost. Fail-closed additionally defers *new* sends in on_depth.
            return self.degrade_mode == FAIL_OPEN

    def quota_for_tier(self, tier: Optional[str]) -> int:
        """Per-tier replay quota; default 1 (preserves dedup semantics)."""
        if tier is None:
            return self.replay_quota_default
        return self.replay_batch_quotas.get(tier, self.replay_quota_default)

    def _claim_event(self, tier: Optional[str], at: float, *, quota: int = 1) -> bool:
        """Cross-node dedup for a tier/window.

        ``quota=1`` (default) keeps the original single-send semantics;
        replay passes ``replay_batch_quota>1`` to release several same-tier
        deferred alerts per window (P46 throughput). On Redis failure:
        fail-open allows the send; fail-closed blocks it and defers.
        """
        if not self.cross_node_dedup or tier is None:
            return True
        key = f"webhook:alert:{tier}:{int(at // max(1, self.dedup_ttl_ms))}"
        store = self.state_store
        if store is not None and hasattr(store, "claim"):
            try:
                if quota > 1 and hasattr(store, "claim_many"):
                    result = bool(store.claim_many(key, self.dedup_ttl_ms, quota))  # type: ignore[attr-defined]
                else:
                    result = bool(store.claim(key, self.dedup_ttl_ms))  # type: ignore[attr-defined]
                self._last_claim_failed = False
                return result
            except Exception as ex:
                self._last_claim_failed = True
                self._record_failure("claim")
                self._record_internal(f"claim: {type(ex).__name__}: {str(ex)[:120]}")
                return self.degrade_mode == FAIL_OPEN
        now = at
        with self._lock:
            for k, expiry in list(self._dedup_claimed.items()):
                if expiry <= now:
                    self._dedup_claimed.pop(k, None)
                    self._dedup_counts.pop(k, None)
            count = int(self._dedup_counts.get(key, 0))
            if count >= quota:
                return False
            self._dedup_counts[key] = count + 1
            self._dedup_claimed[key] = now + self.dedup_ttl_ms
            return True

    def _claim_replay(self, tier: Optional[str], at: float,
                      event_id: str) -> str:
        """Claim a deferred replay slot: returns 'allow' / 'duplicate' / 'deny'.

        Uses the store's event-id idempotent claim (P47) so re-replaying the
        same decision in the same window neither consumes quota nor delivers
        twice. Falls back to ``claim_many``/``claim`` when unavailable.
        """
        quota = self.quota_for_tier(tier)
        if not self.cross_node_dedup or tier is None:
            return "allow"
        key = f"webhook:alert:{tier}:{int(at // max(1, self.dedup_ttl_ms))}"
        store = self.state_store
        if store is not None and hasattr(store, "claim_event"):
            try:
                status = int(store.claim_event(  # type: ignore[attr-defined]
                    key, self.dedup_ttl_ms, quota, event_id))
                self._last_claim_failed = False
                return {1: "allow", 2: "duplicate", 0: "deny"}.get(status, "deny")
            except Exception as ex:
                self._last_claim_failed = True
                self._record_failure("claim")
                self._record_internal(f"claim_event: {type(ex).__name__}: {str(ex)[:120]}")
                return "allow" if self.degrade_mode == FAIL_OPEN else "deny"
        # Fallback: per-process event marker + quota counter.
        with self._lock:
            marker = f"{key}:event:{event_id}"
            if marker in self._dedup_claimed:
                return "duplicate"
            count = int(self._dedup_counts.get(key, 0))
            if count >= quota:
                return "deny"
            self._dedup_counts[key] = count + 1
            self._dedup_claimed[key] = at + self.dedup_ttl_ms
            self._dedup_claimed[marker] = at + self.dedup_ttl_ms
            return "allow"

    def tier_for(self, depth: int) -> Optional[str]:
        depth = int(depth)
        if depth >= self.critical_threshold:
            return TIER_CRITICAL
        if depth >= self.warn_threshold:
            return TIER_WARNING
        return None

    def _decide(self, depth: int, at: float) -> dict[str, Any]:
        tier = self.tier_for(depth)
        if tier is None:
            return {"tier": None, "depth": int(depth), "send": False,
                    "reason": "below warning threshold"}
        if tier != self._last_tier:
            return {"tier": tier, "depth": int(depth), "send": True,
                    "reason": f"tier changed to {tier}"}
        last = self._last_sent.get(tier)
        if last is None or at - last >= self.throttle_ms:
            return {"tier": tier, "depth": int(depth), "send": True,
                    "reason": "throttle window elapsed"}
        return {"tier": tier, "depth": int(depth), "send": False,
                "reason": f"dedup: {tier} alert within {int(self.throttle_ms)}ms"}

    def check(self, depth: int, *, at: Optional[float] = None) -> dict[str, Any]:
        """Evaluate depth and commit dedup state. Does not perform I/O."""
        now = self._now() if at is None else at
        with self._lock:
            decision = self._decide(depth, now)
            if decision["send"]:
                self._last_tier = decision["tier"]
                self._last_sent[decision["tier"]] = now
                self.history.append({**decision, "at": now})
            return decision

    @staticmethod
    def _redact(url: str) -> str:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        port = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme}://{host}{port}{parsed.path or '/'}"

    def _headers(self, body: bytes, at: float) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "AgentLink-DLQ-Alerter/1.0",
            "Content-Length": str(len(body)),
        }
        if self.signing_secret:
            timestamp = int(at)
            headers[TIMESTAMP_HEADER] = str(timestamp)
            headers[SIGNATURE_HEADER] = sign_webhook(self.signing_secret, timestamp, body)
            try:
                meta = json.loads(body.decode("utf-8"))
                if isinstance(meta, dict) and meta.get("event_id"):
                    headers[EVENT_ID_HEADER] = str(meta["event_id"])
            except Exception:
                pass
        return headers

    def _post(self, url: str, body: bytes, at: float) -> dict[str, Any]:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return {"url": self._redact(url), "error": "unsupported scheme"}
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        conn = None
        try:
            conn = (http.client.HTTPSConnection(parsed.hostname, port,
                                                timeout=self.timeout_s)
                    if parsed.scheme == "https"
                    else http.client.HTTPConnection(parsed.hostname, port,
                                                   timeout=self.timeout_s))
            conn.request("POST", path, body=body, headers=self._headers(body, at))
            resp = conn.getresponse()
            status = resp.status
            resp.read()
            if 200 <= status < 300:
                return {"url": self._redact(url), "status": status}
            return {"url": self._redact(url), "status": status,
                    "error": f"HTTP {status}"}
        except Exception as ex:
            return {"url": self._redact(url),
                    "error": f"{type(ex).__name__}: {str(ex)[:120]}"}
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _retry_delay(self, attempt: int) -> float:
        """Exponential backoff: base*2^(attempt-1), capped at max."""
        return min(self.retry_base_ms * (2 ** max(0, attempt - 1)), self.retry_max_ms)

    def _enqueue(self, url: str, body: bytes, at: float, error: Any,
                 meta: dict[str, Any]) -> None:
        """Atomically append a failed delivery to the shared retry queue.

        With a drain lock configured, enqueue uses the same lease as drain and
        performs reload-modify-save under it, so two nodes appending
        concurrently cannot lose either record. If called re-entrantly from
        inside a drain (already holding the lease), it skips re-acquisition.
        """
        if not self.max_retries:
            return
        record = {
            "url": url, "body": body, "attempt": 1,
            "next_at": at + self._retry_delay(1),
            "error": error, "created_at": at,
            "tier": meta.get("tier"), "depth": meta.get("depth"),
            "event_id": meta.get("event_id"),
        }
        lock = self.drain_lock
        held = getattr(self._local, "lock_held", False)
        lock_token: Optional[str] = None
        if lock is not None and not held:
            # Spin briefly for the lease: concurrent enqueues must all land in
            # the shared queue (giving up would lose siblings when the later
            # drain reloads from the store and overwrites local-only records).
            acquired = False
            for attempt in range(self.enqueue_lock_attempts):
                try:
                    if lock.acquire(self.drain_lock_key, self.drain_owner,
                                    self.drain_lock_ttl_ms):
                        acquired = True
                        break
                except Exception as ex:
                    self._record_failure("enqueue_lock")
                    self._record_internal(
                        f"enqueue lock: {type(ex).__name__}: {str(ex)[:120]}")
                    break
                time.sleep(min(0.05, 0.005 * (attempt + 1)))
            if not acquired:
                self._record_failure("enqueue_lock_busy")
                # Fail-safe: keep the record locally and flag degradation. A
                # later drain reloads the store, so also try a best-effort
                # persist to surface it even without the lease.
                with self._lock:
                    self._retries.append(record)
                self._persist()
                return
            lock_token = self.drain_owner
        try:
            # Reload shared state under the lease before appending so we don't
            # overwrite a sibling node's concurrent enqueue.
            if self.state_store is not None and self.drain_lock is not None:
                self._reload_from_store()
            with self._lock:
                self._retries.append(record)
            self._persist()
        finally:
            if lock_token is not None and lock is not None:
                try:
                    lock.release(self.drain_lock_key, lock_token)
                except Exception as ex:
                    self._record_failure("enqueue_lock_release")
                    self._record_internal(
                        f"enqueue release: {type(ex).__name__}: {str(ex)[:120]}")

    def send(self, decision: dict[str, Any]) -> dict[str, Any]:
        """POST the alert to every configured URL; failures enter the retry queue."""
        if not decision.get("send") or not self.urls:
            return {"skipped": True, "delivered": [], "failed": [], "queued": 0}
        at = decision.get("_at", self._now())
        body = json.dumps({
            "type": "agentlink.dlq.alert",
            "event_id": decision.get("event_id") or uuid.uuid4().hex,
            "tier": decision.get("tier"),
            "depth": decision.get("depth"),
            "reason": decision.get("reason"),
            "thresholds": {"warning": self.warn_threshold,
                           "critical": self.critical_threshold},
            "occurred_at": time.time(),
        }, ensure_ascii=False).encode("utf-8")
        delivered: list[dict] = []
        failed: list[dict] = []
        queued = 0
        for url in self.urls:
            outcome = self._post(url, body, at)
            if "error" in outcome:
                failed.append(outcome)
                if self.max_retries:
                    self._enqueue(url, body, at, outcome.get("error"), decision)
                    queued += 1
            else:
                delivered.append(outcome)
        return {"skipped": False, "delivered": delivered,
                "failed": failed, "queued": queued}

    def _prune_overlimit(self, now: float) -> None:
        """Drop overlimit records past TTL (0 keeps forever)."""
        if not self.overlimit_ttl_ms or not self._overlimit:
            return
        cutoff = now - self.overlimit_ttl_ms
        with self._lock:
            self._overlimit = [r for r in self._overlimit
                               if float(r.get("exhausted_at", 0)) > cutoff]

    def _replay_deferred(self, now: float) -> int:
        """Re-attempt alerts deferred during a fail-closed Redis outage.

        Only alerts whose dedup claim succeeds are replayed (avoids duplicates
        once Redis is back); the local queue is rewritten atomically after the
        sweep so a restart cannot resurrect already-delivered alerts.
        """
        deferred = self._claim_all_deferred()
        count = 0
        retry_back: list[dict[str, Any]] = []
        for decision in deferred:
            tier = decision.get("tier")
            event_id = str(decision.get("event_id") or "")
            # P44: claim against the CURRENT window. P47: event-id idempotent
            # claim -> a repeated replay is a 'duplicate' (already delivered,
            # no quota consumed) and is dropped instead of re-sent.
            claim = self._claim_replay(tier, now, event_id)
            if claim == "deny":
                retry_back.append(decision)
                continue
            if claim == "duplicate":
                continue  # already delivered this window; drop silently
            result = self.send(decision)
            if result.get("skipped") and not self._persist():
                retry_back.append(decision)
            else:
                count += 1
        self._readd_deferred(retry_back)
        return count

    def pending_deferred(self) -> int:
        """Number of deferred alerts awaiting a future replay window."""
        if self.deferred_state_path:
            with self._deferred_lock():
                return len(self._read_deferred_file())
        with self._lock:
            return len(self._deferred)

    def cleanup_lock_files(self, *, retries: int = 3) -> list[str]:
        """Remove stale ``.lock`` files only when provably unlocked (P44/P46).

        Race hardening: acquire a non-blocking exclusive flock and compare the
        file identity (dev+inode) before and after a short settle; only if the
        inode is unchanged (nobody replaced the file) do we unlink. Failed
        unlinks are retried with small backoff; held or still-failing locks are
        silently skipped and left for a later cleanup tick (never raises).
        """
        path = self.deferred_state_path
        if not path:
            return []
        removed: list[str] = []
        candidates = [path + ".lock", (path + ".metrics") + ".lock"]
        for lock_path in candidates:
            for attempt in range(max(1, int(retries))):
                try:
                    st_before = os.stat(lock_path)
                    with open(lock_path, "a+") as lf:
                        import fcntl
                        try:
                            fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        except OSError:
                            break  # held by another process -> leave it
                        # Settle briefly; if another process replaced the file,
                        # the lock we hold is on a stale inode -> don't delete.
                        time.sleep(0.01)
                        st_after = os.stat(lock_path)
                        if (st_before.st_dev, st_before.st_ino) != \
                                (st_after.st_dev, st_after.st_ino):
                            break
                        try:
                            os.unlink(lock_path)
                            removed.append(lock_path)
                        except OSError:
                            if attempt + 1 >= retries:
                                break
                            time.sleep(0.02 * (attempt + 1))
                            continue
                    break
                except (ImportError, OSError):
                    if attempt + 1 >= retries:
                        break
                    time.sleep(0.02 * (attempt + 1))
        return removed

    def drain_retries(self, *, at: Optional[float] = None) -> dict[str, Any]:
        """Retry due deliveries; move exhausted records to ``overlimit``.

        With a ``drain_lock`` configured, only the lease holder performs the
        drain; other nodes get ``skipped=True, reason='lock busy'`` and do not
        touch the shared queue. The lease is renewed between records and
        released with compare-and-delete so an expired holder cannot delete a
        new owner's lock.
        """
        now = self._now() if at is None else at
        lock = self.drain_lock
        if lock is not None:
            try:
                if not lock.acquire(self.drain_lock_key, self.drain_owner,
                                    self.drain_lock_ttl_ms):
                    with self._lock:
                        self.drain_lock_skipped += 1
                    self._incr_shared("drain_lock_skipped")
                    return {"skipped": True, "reason": "lock busy",
                            "delivered": [], "failed": [], "exhausted": [],
                            "pending": len(self._retries)}
            except Exception as ex:
                self._record_failure("lock_acquire")
                self._record_internal(
                    f"lock acquire: {type(ex).__name__}: {str(ex)[:120]}")
                if self.degrade_mode == FAIL_CLOSED:
                    return {"skipped": True, "reason": "lock unavailable",
                            "delivered": [], "failed": [], "exhausted": [],
                            "pending": len(self._retries)}
        self._local.lock_held = True
        try:
            # Redis may have recovered since an outage: backfill staged counters.
            self.flush_pending_metrics()
            # Reload shared state under the lock so stale local copies do not
            # cause duplicate delivery across nodes.
            self._reload_from_store()
            self._prune_overlimit(now)
            replayed = self._replay_deferred(now)
            delivered: list[dict] = []
            failed: list[dict] = []
            exhausted: list[dict] = []
            with self._lock:
                due = [r for r in self._retries if r["next_at"] <= now]
                self._retries = [r for r in self._retries if r["next_at"] > now]
            for record in due:
                if lock is not None:
                    try:
                        lock.renew(self.drain_lock_key, self.drain_owner,
                                   self.drain_lock_ttl_ms)
                    except Exception:
                        pass
                outcome = self._post(record["url"], record["body"], now)
                if "error" not in outcome:
                    delivered.append(outcome)
                    continue
                attempt = int(record["attempt"]) + 1
                failed.append({**outcome, "attempt": attempt})
                record["attempt"] = attempt
                record["error"] = outcome.get("error")
                if attempt > self.max_retries:
                    dead = {k: v for k, v in record.items() if k != "body"}
                    dead["body"] = record["body"].decode("utf-8", "replace")
                    dead["exhausted_at"] = now
                    with self._lock:
                        self._overlimit.append(dead)
                    exhausted.append(dead)
                else:
                    record["next_at"] = now + self._retry_delay(attempt)
                    with self._lock:
                        self._retries.append(record)
            if due or exhausted or replayed:
                self._persist()
            return {"delivered": delivered, "failed": failed,
                    "exhausted": exhausted, "pending": len(self._retries),
                    "deferred_replayed": replayed, "lock_owner": self.drain_owner}
        finally:
            self._local.lock_held = False
            if lock is not None:
                try:
                    lock.release(self.drain_lock_key, self.drain_owner)
                except Exception as ex:
                    self._record_failure("lock_release")
                    self._record_internal(
                        f"lock release: {type(ex).__name__}: {str(ex)[:120]}")

    def on_depth(self, depth: int, *, at: Optional[float] = None) -> dict[str, Any]:
        """Check + deliver in one call; result is fully serialisable."""
        now = self._now() if at is None else at
        decision = self.check(depth, at=now)
        result = dict(decision)
        decision["_at"] = now
        decision["event_id"] = uuid.uuid4().hex
        result["event_id"] = decision["event_id"]
        if decision["send"] and not self._claim_event(decision.get("tier"), now):
            if self.degrade_mode == FAIL_CLOSED and self._last_claim_failed:
                # Store unavailable: do not drop the alert; defer until recovery.
                self._append_deferred(decision)
                # A deferred alert is a degraded outcome (P41): count it even
                # though no delivery was attempted.
                with self._lock:
                    self.degraded_alerts += 1
                self._incr_shared("degraded_alerts")
                result["send"] = False
                result["reason"] = "deferred: dedup store unavailable (fail-closed)"
                result["delivery"] = {"skipped": True, "deferred": True,
                                      "delivered": [], "failed": [], "queued": 0}
                result["degraded"] = True
                return result
            result["send"] = False
            result["reason"] = "suppressed by cross-node dedup"
            result["delivery"] = {"skipped": True, "delivered": [], "failed": [], "queued": 0,
                                  "cross_node_dedup": True}
            return result
        result["delivery"] = self.send(decision)
        if self._last_claim_failed or (result["delivery"].get("queued", 0)
                                       and not self._persist()):
            with self._lock:
                self.degraded_alerts += 1
            self._incr_shared("degraded_alerts")
            result["degraded"] = True
        return result

    def state(self) -> dict[str, Any]:
        # Try to backfill staged counters on every observability read (P42).
        self.flush_pending_metrics()
        shared: dict[str, int] = {}
        if self.state_store is not None and hasattr(self.state_store, "metrics"):
            try:
                shared = self.state_store.metrics() or {}  # type: ignore[attr-defined]
            except Exception:
                shared = {}
        with self._pending_metrics_lock:
            pending = dict(self._pending_metrics)
        # Merge staged values into the visible view so an outage never hides
        # counters (they are removed from `pending` once backfilled).
        shared = {**shared, **{k: shared.get(k, 0) + v for k, v in pending.items()}}
        has_shared = bool(shared) or bool(pending)
        shared_failures: dict[str, int] = {}
        for key, value in shared.items():
            if key.startswith("degrade:"):
                shared_failures[key.split(":", 1)[1]] = int(value)
        with self._lock:
            # When a shared store exists its counters are the cross-node source
            # of truth (local copies already incremented them there); otherwise
            # use process-local counters.
            local_failures = shared_failures if has_shared else dict(self.degrade_failures)
            return {
                "enabled": bool(self.urls),
                "urls": [self._redact(url) for url in self.urls],
                "warn_threshold": self.warn_threshold,
                "critical_threshold": self.critical_threshold,
                "throttle_ms": int(self.throttle_ms),
                "signing_enabled": bool(self.signing_secret),
                "max_retries": self.max_retries,
                "persisted": self.state_store is not None,
                "cross_node_dedup": self.cross_node_dedup,
                "replay_batch_quota": {**self.replay_batch_quotas,
                                       "default": self.replay_quota_default},
                "event_id_enabled": bool(self.signing_secret),
                "degrade_mode": self.degrade_mode,
                "degrade_failures": local_failures,
                "degraded_alerts": (int(shared.get("degraded_alerts", 0)) if has_shared
                                    else self.degraded_alerts),
                "deferred_pending": len(self._deferred),
                "deferred_persisted": bool(self.deferred_state_path),
                "drain_lock_enabled": self.drain_lock is not None,
                "drain_lock_skipped": (int(shared.get("drain_lock_skipped", 0)) if has_shared
                                       else self.drain_lock_skipped),
                "cross_node_metrics": dict(shared),
                "pending_metrics": pending,
                "overlimit_ttl_ms": self.overlimit_ttl_ms,
                "last_tier": self._last_tier,
                "sent_count": len(self.history),
                "history": list(self.history),
                "retry_pending": len(self._retries),
                "retry_queue": [
                    {k: v for k, v in r.items() if k != "body"} for r in self._retries
                ],
                "overlimit": list(self._overlimit),
            }
