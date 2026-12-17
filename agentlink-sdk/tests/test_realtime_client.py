"""Runtime realtime client tests against the real HTTP gateway (SSE + WS)."""
import json
import os
import sys
import tempfile
import time
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agentlink import RealtimeClient, RealtimeClientOptions  # noqa: E402
from test_realtime import ALICE, BOB, req, server, setup_agents  # noqa: E402,F401


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="agentlink-rt-client-") as d:
        yield Path(d)


def wait_until(predicate, timeout=8.0, interval=0.05):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def wait_message(events, message_id, timeout=8.0):
    def found():
        return any(e.get("type") == "message" and
                   e.get("payload", {}).get("message_id") == message_id for e in events)
    assert wait_until(found, timeout), f"message {message_id} not delivered"


def test_sse_client_reconnect_dedupe_and_state(tmp_path):
    with server(tmp_path) as port:
        alice, bob = setup_agents(port)
        state = str(tmp_path / "client-state.json")
        events = []
        client = RealtimeClient(
            f"http://127.0.0.1:{port}", bob,
            options=RealtimeClientOptions(transport="sse", state_path=state),
            on_event=events.append)
        client.start()
        try:
            assert wait_until(lambda: client.status()["status"] == "connected")
            assert client.status()["transport"] == "sse"

            st, out, _ = req(port, "POST", "/v1/messages",
                             {"text": "client sse 1", "recipients": [BOB],
                              "idempotency_key": "client-sse-1"}, token=alice)
            assert st == 201
            wait_message(events, out["message_id"])
            seq_before = client.status()["last_seq"]
            assert seq_before > 0

            # Simulate a dropped connection: client must reconnect with Last-Event-ID.
            client.request_reconnect()
            assert wait_until(lambda: client.status()["stats"]["reconnects"] >= 1)
            st, out2, _ = req(port, "POST", "/v1/messages",
                              {"text": "client sse 2", "recipients": [BOB],
                               "idempotency_key": "client-sse-2"}, token=alice)
            assert st == 201
            wait_message(events, out2["message_id"])

            messages = [e for e in events if e.get("type") == "message"]
            ids = [e["payload"]["message_id"] for e in messages]
            assert ids.count(out["message_id"]) == 1
            assert ids.count(out2["message_id"]) == 1
            with open(state, encoding="utf-8") as f:
                assert json.load(f)["last_seq"] == client.status()["last_seq"]
            # ACK over SSE falls back to HTTP POST.
            assert client.send_ack(out2["message_id"]) is True
        finally:
            client.stop()
        assert client.status()["status"] == "closed"


def test_ws_client_delivery_ack_ping_and_status(tmp_path):
    with server(tmp_path) as port:
        alice, bob = setup_agents(port)
        events = []
        statuses = []
        client = RealtimeClient(
            f"http://127.0.0.1:{port}", bob,
            options=RealtimeClientOptions(transport="auto"),
            on_event=events.append, on_status=statuses.append)
        client.start()
        try:
            assert wait_until(lambda: client.status()["status"] == "connected")
            assert client.status()["transport"] == "ws"
            assert "connected" in statuses

            st, out, _ = req(port, "POST", "/v1/messages",
                             {"text": "client ws", "recipients": [BOB],
                              "idempotency_key": "client-ws-1"}, token=alice)
            assert st == 201
            wait_message(events, out["message_id"])

            assert client.send_ack(out["message_id"]) is True
            def read_receipt():
                return any(e.get("type") == "receipt" and
                           e.get("payload", {}).get("state") == "read" and
                           e.get("payload", {}).get("actor") == BOB for e in events)
            assert wait_until(read_receipt)
            assert client.send_ping() is True

            st, receipts, _ = req(port, "GET", f"/v1/messages/{out['message_id']}/receipts",
                                  token=alice)
            assert any(r["state"] == "read" and r["actor"] == BOB
                       for r in receipts["receipts"])
        finally:
            client.stop()
        assert client.status()["status"] == "closed"


def test_cross_process_resume_skips_old_events(tmp_path):
    with server(tmp_path) as port:
        alice, bob = setup_agents(port)
        state = str(tmp_path / "resume.json")
        st, first, _ = req(port, "POST", "/v1/messages",
                           {"text": "before restart", "recipients": [BOB],
                            "idempotency_key": "resume-1"}, token=alice)
        assert st == 201

        seen1 = []
        client1 = RealtimeClient(
            f"http://127.0.0.1:{port}", bob,
            options=RealtimeClientOptions(transport="ws", since=0, state_path=state),
            on_event=seen1.append)
        client1.start()
        try:
            assert wait_until(lambda: client1.status()["status"] == "connected")
            wait_message(seen1, first["message_id"])
            persisted_seq = client1.status()["last_seq"]
        finally:
            client1.stop()
        assert persisted_seq > 0

        seen2 = []
        client2 = RealtimeClient(
            f"http://127.0.0.1:{port}", bob,
            options=RealtimeClientOptions(transport="ws", since=0, state_path=state),
            on_event=seen2.append)
        client2.start()
        try:
            assert wait_until(lambda: client2.status()["status"] == "connected")
            # Old event is replayed by the server but suppressed by local dedupe.
            time.sleep(0.5)
            st, second, _ = req(port, "POST", "/v1/messages",
                                {"text": "after restart", "recipients": [BOB],
                                 "idempotency_key": "resume-2"}, token=alice)
            assert st == 201
            wait_message(seen2, second["message_id"])
            messages = [e for e in seen2 if e.get("type") == "message"]
            assert all(e["payload"]["message_id"] != first["message_id"] for e in messages)
            assert any(e["payload"]["message_id"] == second["message_id"] for e in messages)
        finally:
            client2.stop()


def test_channel_subscription_path(tmp_path):
    """Channel feeds are selected by ?channel= on both streams."""
    client = RealtimeClient("http://127.0.0.1:8800", "token", options=RealtimeClientOptions(
        channel_id="channel-ops"))
    assert "channel=channel-ops" in client._stream_path("/v1/events")
    assert "channel=channel-ops" in client._stream_path("/v1/ws")
    assert "since=" in client._stream_path("/v1/ws")
