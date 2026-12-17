"""SSE + WebSocket realtime delivery tests (stdlib client, no external deps)."""
import base64
import contextlib
import http.client
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))

from agentlink.realtime import RealtimeHub  # noqa: E402
from agentlink.service import GatewayService  # noqa: E402
from gateway_server import make_server  # noqa: E402

ALICE = "agentlink://local/alice"
BOB = "agentlink://local/bob"


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="agentlink-realtime-") as d:
        yield Path(d)


@contextlib.contextmanager
def server(tmp_path):
    srv = make_server("127.0.0.1", 0, db_path=str(tmp_path / "gateway.db"))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)


def req(port, method, path, body=None, token=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    if token:
        h["Authorization"] = f"Bearer {token}"
    conn.request(method, path, body=data, headers=h)
    resp = conn.getresponse()
    out = resp.read().decode()
    st = resp.status
    rh = dict(resp.getheaders())
    conn.close()
    try:
        out = json.loads(out)
    except ValueError:
        pass
    return st, out, rh


def setup_agents(port):
    _, a, _ = req(port, "POST", "/v1/agents", {"agent_id": ALICE, "display_name": "Alice"})
    _, b, _ = req(port, "POST", "/v1/agents", {"agent_id": BOB, "display_name": "Bob"})
    return a["token"], b["token"]


def sse_open(port, token, *, last_event_id=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    headers = {"Accept": "text/event-stream"}
    if last_event_id is not None:
        headers["Last-Event-ID"] = str(last_event_id)
    conn.request("GET", f"/v1/events?token={token}", headers=headers)
    resp = conn.getresponse()
    assert resp.status == 200
    return conn, resp


def sse_event(resp, timeout=10):
    """Read one SSE data frame; ignore comments."""
    deadline = time.time() + timeout
    event = {"id": None, "event": None, "data": None}
    while time.time() < deadline:
        line = resp.fp.readline()
        if not line:
            return None
        text = line.decode("utf-8", "replace").rstrip("\r\n")
        if text == "":
            if event["data"] is not None:
                return event
            event = {"id": None, "event": None, "data": None}
        elif text.startswith("id: "):
            event["id"] = int(text[4:]) if text[4:].isdigit() else text[4:]
        elif text.startswith("event: "):
            event["event"] = text[7:]
        elif text.startswith("data: "):
            event["data"] = json.loads(text[6:])
    return None


def ws_connect(port, token, *, since=0):
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    key = base64.b64encode(os.urandom(16)).decode()
    handshake = (
        f"GET /v1/ws?token={token}&since={since} HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
    sock.sendall(handshake.encode())
    raw = b""
    while b"\r\n\r\n" not in raw:
        chunk = sock.recv(4096)
        if not chunk:
            raise AssertionError("websocket handshake closed")
        raw += chunk
    head, rest = raw.split(b"\r\n\r\n", 1)
    assert b" 101 " in head.split(b"\r\n")[0], head[:200]
    return sock, rest


def ws_send_text(sock, obj):
    payload = json.dumps(obj).encode()
    mask = os.urandom(4)
    size = len(payload)
    if size < 126:
        head = bytes([0x81, 0x80 | size])
    elif size < 65536:
        head = bytes([0x81, 0xFE]) + struct.pack(">H", size)
    else:
        head = bytes([0x81, 0xFF]) + struct.pack(">Q", size)
    masked = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
    sock.sendall(head + mask + masked)


def ws_read_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError("closed")
        out.extend(chunk)
    return bytes(out)


def ws_recv(sock, timeout=10):
    sock.settimeout(timeout)
    b0, b1 = ws_read_exact(sock, 2)
    length = b1 & 0x7F
    if length == 126:
        length = struct.unpack(">H", ws_read_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack(">Q", ws_read_exact(sock, 8))[0]
    payload = ws_read_exact(sock, length)
    return b0 & 0x0F, payload


def ws_recv_json(sock, timeout=10):
    opcode, payload = ws_recv(sock, timeout)
    assert opcode == 1, (opcode, payload[:100])
    return json.loads(payload.decode())


def test_event_store_and_hub_replay(tmp_path):
    hub = RealtimeHub()
    svc = GatewayService(str(tmp_path / "db.sqlite"), hub=hub)
    svc.register_agent(ALICE)
    svc.register_agent(BOB)
    q = hub.subscribe(BOB)
    online = q.get(timeout=2)
    assert online.type == "presence" and online.payload["status"] == "online"
    sent = svc.send_message(ALICE, {"text": "hello", "recipients": [BOB]})
    event = q.get(timeout=2)
    assert event.type == "message"
    assert event.payload["message_id"] == sent["message_id"]
    replay = svc.events_since(BOB, after_seq=event.seq - 1)
    assert len(replay) == 1 and replay[0].seq == event.seq

    svc.add_receipt(sent["message_id"], "read", BOB)
    receipt_events = []
    while not q.empty():
        receipt_events.append(q.get_nowait())
    assert any(e.type == "receipt" and e.payload["state"] == "read" for e in receipt_events)
    hub.unsubscribe(BOB, q)


def test_sse_live_delivery_and_replay(tmp_path):
    with server(tmp_path) as port:
        alice, bob = setup_agents(port)
        conn, resp = sse_open(port, bob)
        try:
            st, out, _ = req(port, "POST", "/v1/messages",
                             {"text": "sse hello", "recipients": [BOB],
                              "idempotency_key": "sse-1"}, token=alice)
            assert st == 201
            event = sse_event(resp)
            while event and event["event"] == "presence":
                event = sse_event(resp)
            assert event["event"] == "message"
            assert event["data"]["payload"]["message_id"] == out["message_id"]
            seq = int(event["id"])
        finally:
            conn.close()

        # Reconnect with Last-Event-ID: the persisted event is replayed.
        conn2, resp2 = sse_open(port, bob, last_event_id=seq - 1)
        try:
            replay = sse_event(resp2)
            assert replay["event"] == "message"
            assert replay["data"]["payload"]["message_id"] == out["message_id"]
        finally:
            conn2.close()


def test_websocket_delivery_ack_and_presence(tmp_path):
    with server(tmp_path) as port:
        alice, bob = setup_agents(port)
        st, presence, _ = req(port, "GET", f"/v1/presence?agent_id={BOB}")
        assert st == 200 and presence["presence"]["online"] is False

        sock, tail = ws_connect(port, bob)
        try:
            # First unsolicited event: presence online broadcast.
            first = ws_recv_json(sock)
            assert first["type"] == "presence" and first["payload"]["status"] == "online"
            st, presence, _ = req(port, "GET", f"/v1/presence?agent_id={BOB}")
            assert presence["presence"]["online"] is True
            assert presence["presence"]["connections"] == 1

            st, out, _ = req(port, "POST", "/v1/messages",
                             {"text": "ws hello", "recipients": [BOB],
                              "idempotency_key": "ws-1"}, token=alice)
            assert st == 201
            delivered = ws_recv_json(sock)
            assert delivered["type"] == "message"
            assert delivered["payload"]["message_id"] == out["message_id"]

            # Client ACK -> service writes a read receipt -> receipt event back.
            ws_send_text(sock, {"type": "ack", "message_id": out["message_id"]})
            got = ws_recv_json(sock)
            assert got["type"] == "ack" and got["ok"] is True
            receipt_evt = ws_recv_json(sock)
            assert receipt_evt["type"] == "receipt"
            assert receipt_evt["payload"]["state"] == "read"
            assert receipt_evt["payload"]["actor"] == BOB

            st, receipts, _ = req(port, "GET", f"/v1/messages/{out['message_id']}/receipts",
                                  token=alice)
            assert any(r["state"] == "read" and r["actor"] == BOB for r in receipts["receipts"])

            ws_send_text(sock, {"type": "ping"})
            pong = ws_recv_json(sock)
            assert pong["type"] == "pong"
        finally:
            ws_send_text(sock, {"type": "bye"})  # unknown type -> error, then close
            with contextlib.suppress(Exception):
                ws_recv_json(sock, timeout=2)
            sock.close()

        deadline = time.time() + 3
        online = True
        while time.time() < deadline:
            _, presence, _ = req(port, "GET", f"/v1/presence?agent_id={BOB}")
            online = presence["presence"]["online"]
            if not online:
                break
            time.sleep(0.2)
        assert online is False


def test_websocket_replay_since(tmp_path):
    with server(tmp_path) as port:
        alice, bob = setup_agents(port)
        st, out, _ = req(port, "POST", "/v1/messages",
                         {"text": "before connect", "recipients": [BOB],
                          "idempotency_key": "replay-1"}, token=alice)
        sock, _ = ws_connect(port, bob, since=0)
        try:
            first = ws_recv_json(sock)
            assert first["type"] == "message"
            assert first["payload"]["message_id"] == out["message_id"]
        finally:
            sock.close()
