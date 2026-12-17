"""P35/P36: webhook state persistence, internal drain and anti-replay verify."""
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)

from agentlink.alerting import (  # noqa: E402
    EVENT_ID_HEADER, SIGNATURE_HEADER, TIMESTAMP_HEADER,
    InMemoryNonceStore, WebhookAlerter, WebhookVerifier, sign_webhook,
)
from agentlink.compat import RedisAlertStateStore  # noqa: E402

SECRET = "p35-p36-secret"


class _MemoryStateStore:
    """Dict-backed AlertStateStore with a `claim()` for dedup tests."""

    def __init__(self):
        self.data = {}
        self.seen = {}
        self.lock = threading.Lock()

    def load_retries(self):
        return json.loads(self.data.get("retries", "[]"))

    def save_retries(self, records):
        self.data["retries"] = json.dumps(records)

    def load_overlimit(self):
        return json.loads(self.data.get("overlimit", "[]"))

    def save_overlimit(self, records):
        self.data["overlimit"] = json.dumps(records)

    def claim(self, key, ttl_ms):
        with self.lock:
            now = time.time() * 1000
            if key in self.seen and self.seen[key] > now:
                return False
            self.seen[key] = now + ttl_ms
            return True


def test_retry_and_overlimit_survive_new_alerter_instance():
    store = _MemoryStateStore()
    clock = [0.0]
    first = WebhookAlerter(["http://127.0.0.1:1/hook"], warn_threshold=1,
                           critical_threshold=2, signing_secret=SECRET,
                           max_retries=1, retry_base_ms=100,
                           state_store=store, now=lambda: clock[0])
    first.on_depth(1, at=0.0)                      # fails -> enqueued + persisted
    assert first.state()["retry_pending"] == 1
    assert len(store.load_retries()) == 1

    # Simulate process restart: brand-new alerter with the same store.
    second = WebhookAlerter(["http://127.0.0.1:1/hook"], warn_threshold=1,
                            critical_threshold=2, signing_secret=SECRET,
                            max_retries=1, retry_base_ms=100,
                            state_store=store, now=lambda: clock[0])
    assert second.state()["retry_pending"] == 1
    # max_retries=1: attempt 2 on drain exceeds the budget -> exhausted now.
    exhausted = second.drain_retries(at=100.0)
    assert len(exhausted["exhausted"]) == 1
    assert len(store.load_overlimit()) == 1

    third = WebhookAlerter(["http://127.0.0.1:1/hook"], warn_threshold=1,
                           critical_threshold=2, max_retries=1,
                           state_store=store, now=lambda: clock[0])
    assert len(third.state()["overlimit"]) == 1
    assert third.state()["retry_pending"] == 0


def test_base64_body_roundtrip_in_persistence():
    store = _MemoryStateStore()
    alerter = WebhookAlerter(["http://127.0.0.1:1/h"], warn_threshold=1,
                             critical_threshold=2, max_retries=1,
                             state_store=store)
    alerter.on_depth(1)
    encoded = store.load_retries()[0]
    assert encoded["_body_encoding"] == "base64"
    assert isinstance(encoded["body"], str)
    restored = alerter._decode_record(encoded)
    assert isinstance(restored["body"], bytes)


def test_verifier_freshness_signature_nonce():
    verifier = WebhookVerifier(SECRET, max_age_ms=1000, now=lambda: 1000.0)
    body = b'{"event_id":"evt-1","tier":"warning"}'
    headers = {
        TIMESTAMP_HEADER: "1000",
        SIGNATURE_HEADER: sign_webhook(SECRET, 1000, body),
        EVENT_ID_HEADER: "evt-1",
    }
    assert verifier.verify(headers, body)["ok"] is True
    # replay same event id -> rejected
    assert verifier.verify(headers, body)["reason"] == "replayed event id"
    # stale timestamp -> rejected (fresh verifier so nonce is not the cause)
    v2 = WebhookVerifier(SECRET, max_age_ms=1000, now=lambda: 5000.0)
    assert "stale" in v2.verify(headers, body)["reason"]
    # bad signature -> rejected
    v3 = WebhookVerifier(SECRET, max_age_ms=1000, now=lambda: 1000.0)
    bad = dict(headers, **{SIGNATURE_HEADER: "sha256=deadbeef"})
    assert v3.verify(bad, body)["reason"] == "invalid signature"
    # missing event id -> rejected
    v4 = WebhookVerifier(SECRET, max_age_ms=1000, now=lambda: 1000.0)
    no_id = {k: v for k, v in headers.items() if k != EVENT_ID_HEADER}
    assert v4.verify(no_id, body)["reason"] == "missing event id"
    # malformed timestamp -> rejected
    v5 = WebhookVerifier(SECRET, max_age_ms=1000, now=lambda: 1000.0)
    assert "timestamp" in v5.verify(dict(headers, **{TIMESTAMP_HEADER: "x"}), body)["reason"]


def test_in_memory_nonce_store_claim_once():
    store = InMemoryNonceStore()
    assert store.claim("k", 1000) is True
    assert store.claim("k", 1000) is False


def test_cross_node_dedup_single_send():
    store = _MemoryStateStore()
    clock = [0.0]
    settings = dict(warn_threshold=1, critical_threshold=2,
                    signing_secret=SECRET, state_store=store,
                    cross_node_dedup=True, dedup_ttl_ms=60_000,
                    now=lambda: clock[0])
    node_a = WebhookAlerter(["http://127.0.0.1:1/h"], **settings)
    node_b = WebhookAlerter(["http://127.0.0.1:1/h"], **settings)
    ra = node_a.on_depth(1, at=0.0)
    rb = node_b.on_depth(1, at=0.0)
    assert ra["send"] is True
    assert rb["send"] is False
    assert rb["delivery"].get("cross_node_dedup") is True


def test_redis_state_store_shape():
    store = RedisAlertStateStore("redis://127.0.0.1:6379/0", namespace="test-p35")
    assert store.retries_key == "test-p35:retries"
    assert store.overlimit_key == "test-p35:overlimit"


def test_alerter_payload_accepted_then_replay_rejected_by_verifier():
    """End-to-end: signed event-id payload via loopback mock, verified locally."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Hook(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            self.server.calls.append({
                "body": self.rfile.read(n),
                "ts": self.headers.get(TIMESTAMP_HEADER),
                "sig": self.headers.get(SIGNATURE_HEADER),
                "event_id": self.headers.get(EVENT_ID_HEADER),
            })
            self.send_response(200)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Hook)
    srv.calls = []
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        clock = [1_000_000.0]
        alerter = WebhookAlerter(
            [f"http://127.0.0.1:{srv.server_address[1]}/hook"],
            warn_threshold=1, critical_threshold=2, signing_secret=SECRET,
            now=lambda: clock[0])
        alerter.on_depth(1)
        assert len(srv.calls) == 1
        call = srv.calls[0]
        verifier = WebhookVerifier(SECRET, max_age_ms=1000, now=lambda: clock[0])
        headers = {TIMESTAMP_HEADER: call["ts"], SIGNATURE_HEADER: call["sig"],
                   EVENT_ID_HEADER: call["event_id"]}
        assert verifier.verify(headers, call["body"])["ok"] is True
        # Replay the exact same request -> rejected by event-id dedup.
        assert verifier.verify(headers, call["body"])["reason"] == "replayed event id"
        # Expired (well beyond window) -> rejected on a fresh verifier.
        stale = WebhookVerifier(SECRET, max_age_ms=1000, now=lambda: clock[0] + 5000)
        assert "stale" in stale.verify(headers, call["body"])["reason"]
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=3)
