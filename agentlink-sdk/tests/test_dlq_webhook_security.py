"""P34: DLQ webhook HMAC signing + failure retry queue (loopback only)."""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)

from agentlink.alerting import (  # noqa: E402
    SIGNATURE_HEADER, TIMESTAMP_HEADER, WebhookAlerter,
    verify_webhook_signature,
)

SECRET = "p34-test-secret"


class _Hook(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        self.server.calls.append({
            "body": raw,
            "json": json.loads(raw or b"{}"),
            "sig": self.headers.get(SIGNATURE_HEADER),
            "ts": self.headers.get(TIMESTAMP_HEADER),
        })
        # Fail the first `fail_times` requests, succeed afterwards.
        if len(self.server.calls) <= self.server.fail_times:
            self.send_response(503)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()


@pytest.fixture
def webhook():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Hook)
    srv.calls = []
    srv.fail_times = 0
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv, f"http://127.0.0.1:{srv.server_address[1]}/hook"
    srv.shutdown()
    srv.server_close()
    thread.join(timeout=3)


def _alerter(url, clock, **kw):
    defaults = dict(warn_threshold=1, critical_threshold=3,
                    throttle_ms=10_000, now=lambda: clock[0],
                    signing_secret=SECRET, max_retries=2,
                    retry_base_ms=100, retry_max_ms=400)
    defaults.update(kw)
    return WebhookAlerter([url], **defaults)


def test_hmac_signature_present_and_verifiable(webhook):
    srv, url = webhook
    clock = [0.0]
    alerter = _alerter(url, clock)
    result = alerter.on_depth(1)
    assert result["delivery"]["delivered"]
    call = srv.calls[0]
    assert call["ts"] == "0"
    assert call["sig"].startswith("sha256=")
    assert verify_webhook_signature(SECRET, int(call["ts"]), call["body"], call["sig"])
    assert not verify_webhook_signature("wrong-secret", int(call["ts"]),
                                        call["body"], call["sig"])
    assert not verify_webhook_signature(SECRET, int(call["ts"]), b"tampered", call["sig"])
    assert not verify_webhook_signature(SECRET, int(call["ts"]), call["body"], "bad")


def test_no_signature_when_secret_absent(webhook):
    srv, url = webhook
    clock = [0.0]
    alerter = _alerter(url, clock, signing_secret=None)
    alerter.on_depth(1)
    assert srv.calls[0]["sig"] is None
    assert srv.calls[0]["ts"] is None


def test_retry_exponential_backoff_and_success(webhook):
    srv, url = webhook
    srv.fail_times = 2                  # first two attempts fail
    clock = [0.0]
    alerter = _alerter(url, clock, retry_base_ms=100, retry_max_ms=400)
    first = alerter.on_depth(1)
    assert first["delivery"]["queued"] == 1
    assert alerter.state()["retry_pending"] == 1

    # attempt 1 at t=0, next_at = 0 + 100
    clock[0] = 99
    assert alerter.drain_retries()["delivered"] == []
    clock[0] = 100
    drained = alerter.drain_retries()
    assert len(drained["failed"]) == 1 and drained["pending"] == 1
    # attempt 2 at t=100, next_at = 100 + 200
    clock[0] = 299
    assert alerter.drain_retries()["delivered"] == []
    clock[0] = 300
    drained = alerter.drain_retries()
    assert len(drained["delivered"]) == 1 and drained["pending"] == 0
    assert len(srv.calls) == 3          # initial + 2 retries
    assert alerter.state()["retry_pending"] == 0


def test_retry_exhaustion_records_overlimit(webhook):
    srv, url = webhook
    srv.fail_times = 999                # always fail
    clock = [0.0]
    alerter = _alerter(url, clock, max_retries=2, retry_base_ms=100)
    alerter.on_depth(1)
    alerter.drain_retries(at=100)       # attempt 2 fails
    exhausted = alerter.drain_retries(at=300)  # attempt 3 > max_retries
    assert len(exhausted["exhausted"]) == 1
    assert exhausted["pending"] == 0
    state = alerter.state()
    assert state["retry_pending"] == 0
    assert len(state["overlimit"]) == 1
    assert state["overlimit"][0]["attempt"] == 3
    assert state["overlimit"][0]["tier"] == "warning"


def test_zero_max_retries_no_queue(webhook):
    srv, url = webhook
    srv.fail_times = 999
    clock = [0.0]
    alerter = _alerter(url, clock, max_retries=0)
    result = alerter.on_depth(1)
    assert result["delivery"]["queued"] == 0
    assert alerter.state()["retry_pending"] == 0


def test_invalid_security_config_rejected():
    with pytest.raises(ValueError):
        WebhookAlerter([], warn_threshold=1, critical_threshold=2, signing_secret="")
    with pytest.raises(ValueError):
        WebhookAlerter([], warn_threshold=1, critical_threshold=2, max_retries=-1)
    with pytest.raises(ValueError):
        WebhookAlerter([], warn_threshold=1, critical_threshold=2,
                       retry_base_ms=1000, retry_max_ms=100)
