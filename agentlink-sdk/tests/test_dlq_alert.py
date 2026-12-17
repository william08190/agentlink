"""DLQ webhook alerter: tiered thresholds + dedup/throttle (loopback only)."""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)

from agentlink.alerting import (  # noqa: E402
    TIER_CRITICAL, TIER_WARNING, WebhookAlerter,
)


class _Capture(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        self.server.calls.append({
            "body": json.loads(raw or b"{}"),
            "path": self.path,
            "content_type": self.headers.get("Content-Type"),
        })
        self.send_response(204)
        self.end_headers()


@pytest.fixture
def webhook():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Capture)
    srv.calls = []
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv, f"http://127.0.0.1:{srv.server_address[1]}/hook"
    srv.shutdown()
    srv.server_close()
    thread.join(timeout=3)


def _alerter(url, clock, *, warn=2, critical=4, throttle=1000):
    return WebhookAlerter([url], warn_threshold=warn,
                          critical_threshold=critical,
                          throttle_ms=throttle, now=lambda: clock[0])


def test_tier_thresholds_and_delivery(webhook):
    srv, url = webhook
    clock = [0.0]
    alerter = _alerter(url, clock)
    assert alerter.tier_for(1) is None
    assert alerter.tier_for(2) == TIER_WARNING
    assert alerter.tier_for(4) == TIER_CRITICAL

    r = alerter.on_depth(2)
    assert r["send"] is True and r["tier"] == TIER_WARNING
    assert len(srv.calls) == 1
    body = srv.calls[0]["body"]
    assert body["type"] == "agentlink.dlq.alert"
    assert body["tier"] == TIER_WARNING and body["depth"] == 2
    assert body["thresholds"] == {"warning": 2, "critical": 4}
    assert srv.calls[0]["path"] == "/hook"


def test_dedup_throttle_and_escalation(webhook):
    srv, url = webhook
    clock = [0.0]
    alerter = _alerter(url, clock)

    alerter.on_depth(2)                       # warning fires at t=0
    clock[0] = 100
    dedup = alerter.on_depth(3)               # same tier within throttle
    assert dedup["send"] is False and "dedup" in dedup["reason"]
    assert len(srv.calls) == 1

    clock[0] = 200
    escalation = alerter.on_depth(4)          # critical fires immediately
    assert escalation["send"] is True and escalation["tier"] == TIER_CRITICAL
    assert len(srv.calls) == 2

    clock[0] = 300
    dedup2 = alerter.on_depth(5)              # same critical tier -> dedup
    assert dedup2["send"] is False
    assert len(srv.calls) == 2

    clock[0] = 1300                           # throttle window elapsed
    refire = alerter.on_depth(6)
    assert refire["send"] is True and "throttle" in refire["reason"]
    assert len(srv.calls) == 3
    assert alerter.state()["sent_count"] == 3


def test_below_threshold_and_no_url_noop(webhook):
    srv, url = webhook
    clock = [0.0]
    alerter = _alerter(url, clock)
    low = alerter.on_depth(1)
    assert low["send"] is False and len(srv.calls) == 0

    silent = WebhookAlerter([], warn_threshold=2, critical_threshold=4,
                            now=lambda: clock[0])
    assert silent.state()["enabled"] is False
    assert silent.on_depth(9)["delivery"]["skipped"] is True
    assert len(srv.calls) == 0


def test_delivery_failure_never_raises():
    alerter = WebhookAlerter(["http://127.0.0.1:1/hook"],
                             warn_threshold=1, critical_threshold=2,
                             timeout_s=0.2)
    result = alerter.on_depth(1)
    assert result["send"] is True
    assert len(result["delivery"]["failed"]) == 1
    assert "error" in result["delivery"]["failed"][0]


def test_invalid_thresholds_rejected():
    with pytest.raises(ValueError):
        WebhookAlerter([], warn_threshold=5, critical_threshold=2)
    with pytest.raises(ValueError):
        WebhookAlerter([], warn_threshold=0)
