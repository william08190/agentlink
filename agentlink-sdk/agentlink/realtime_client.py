"""Runtime realtime client for the AgentLink gateway (SSE / WebSocket).

Zero third-party dependencies. Provides one API for both transports:
  - automatic reconnect with exponential backoff;
  - `seq` de-duplication and durable resume point (optional state file);
  - ACK via WebSocket frame or HTTP POST fallback;
  - callbacks for events, status changes and transport errors.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import secrets
import socket
import struct
import tempfile
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional
from urllib.parse import quote, urlsplit

STATUS_CONNECTING = "connecting"
STATUS_CONNECTED = "connected"
STATUS_RECONNECTING = "reconnecting"
STATUS_CLOSED = "closed"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


@dataclass
class RealtimeClientOptions:
    transport: str = "auto"          # "auto" | "sse" | "ws"
    reconnect: bool = True
    initial_backoff: float = 0.5
    max_backoff: float = 10.0
    timeout: float = 15.0
    since: int = 0
    state_path: Optional[str] = None
    channel_id: Optional[str] = None
    """Optional channel feed filter; requires membership on the gateway side."""
    """Optional JSON file holding {"last_seq": N}; enables cross-process resume."""


EventCallback = Callable[[dict[str, Any]], None]
StatusCallback = Callable[[str], None]
ErrorCallback = Callable[[Exception], None]


def _masked_text_frame(text: str) -> bytes:
    payload = text.encode("utf-8")
    mask = secrets.token_bytes(4)
    size = len(payload)
    if size < 126:
        head = bytes([0x81, 0x80 | size])
    elif size < 65536:
        head = bytes([0x81, 0xFE]) + struct.pack(">H", size)
    else:
        head = bytes([0x81, 0xFF]) + struct.pack(">Q", size)
    masked = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
    return head + mask + masked


def _parse_server_frames(buf: bytes) -> tuple[list[tuple[int, bytes]], bytes]:
    frames: list[tuple[int, bytes]] = []
    while len(buf) >= 2:
        opcode = buf[0] & 0x0F
        masked = bool(buf[1] & 0x80)
        length = buf[1] & 0x7F
        offset = 2
        if length == 126:
            if len(buf) < offset + 2:
                break
            length = struct.unpack(">H", buf[offset:offset + 2])[0]
            offset += 2
        elif length == 127:
            if len(buf) < offset + 8:
                break
            length = struct.unpack(">Q", buf[offset:offset + 8])[0]
            offset += 8
        if masked:
            offset += 4  # defensive: server frames must be unmasked
        if len(buf) < offset + length:
            break
        frames.append((opcode, buf[offset:offset + length]))
        buf = buf[offset + length:]
    return frames, buf


def _read_exact(sock: socket.socket, size: int) -> bytes:
    out = bytearray()
    while len(out) < size:
        chunk = sock.recv(size - len(out))
        if not chunk:
            raise EOFError("websocket closed")
        out.extend(chunk)
    return bytes(out)


class RealtimeClient:
    """Unified SSE/WebSocket client with reconnect, dedupe and ACK support."""

    def __init__(self, base_url: str, token: str, *,
                 options: Optional[RealtimeClientOptions] = None,
                 on_event: Optional[EventCallback] = None,
                 on_status: Optional[StatusCallback] = None,
                 on_error: Optional[ErrorCallback] = None) -> None:
        if not isinstance(base_url, str) or not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must be http:// or https://")
        if not isinstance(token, str) or not token:
            raise ValueError("token is required")
        parsed = urlsplit(base_url)
        if parsed.scheme != "http":
            raise ValueError("only http:// gateway is supported by the stdlib client")
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 80
        self.token = token
        self.options = options or RealtimeClientOptions()
        if self.options.transport not in ("auto", "sse", "ws"):
            raise ValueError("transport must be auto, sse or ws")
        if self.options.initial_backoff <= 0 or self.options.max_backoff < self.options.initial_backoff:
            raise ValueError("invalid backoff settings")
        self.on_event = on_event
        self.on_status = on_status
        self.on_error = on_error

        self._status = STATUS_CLOSED
        self._active_transport: Optional[str] = None
        self._last_seq = int(self.options.since or 0)
        self._stats = {"events": 0, "duplicates": 0, "reconnects": 0,
                       "errors": 0, "acks": 0}
        self._lock = threading.RLock()
        self._send_lock = threading.Lock()
        self._stop = threading.Event()
        self._reconnect_now = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._sock: Optional[socket.socket] = None
        self._conn: Optional[http.client.HTTPConnection] = None
        self._load_state()

    # ---- public API ----
    def _stream_path(self, path: str) -> str:
        query = f"token={quote(self.token)}"
        if path.endswith("ws"):
            query += f"&since={self._last_seq}"
        if self.options.channel_id:
            query += f"&channel={quote(str(self.options.channel_id))}"
        return f"{path}?{query}"

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(
                target=self.run_forever, name="agentlink-realtime", daemon=True)
            self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        self._close_streams()
        thread = self._thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        self._set_status(STATUS_CLOSED)

    def request_reconnect(self) -> None:
        """Drop the current stream immediately and reconnect with resume state."""
        self._reconnect_now.set()
        self._close_streams()

    def run_forever(self) -> None:
        """Block until stop(); reconnect automatically unless disabled."""
        delay = self.options.initial_backoff
        while not self._stop.is_set():
            self._reconnect_now.clear()
            self._set_status(STATUS_CONNECTING)
            try:
                transport = self.options.transport
                if transport == "auto" and not self._try_ws_once():
                    transport = "sse"
                elif transport == "ws":
                    self._try_ws_once()
                elif transport == "sse":
                    self._sse_loop()
                else:
                    self._sse_loop()
                # A clean return means the stream ended.
            except Exception as ex:
                self._record_error(ex)
            if self._stop.is_set() or not self.options.reconnect:
                break
            with self._lock:
                self._stats["reconnects"] += 1
            self._set_status(STATUS_RECONNECTING)
            self._stop.wait(delay)
            delay = min(delay * 2, self.options.max_backoff)

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "status": self._status, "transport": self._active_transport,
                "last_seq": self._last_seq, "stats": dict(self._stats),
            }

    def send_ack(self, message_id: str) -> bool:
        """Ack a received message: WS frame when online, HTTP POST otherwise."""
        if not isinstance(message_id, str) or not message_id:
            raise ValueError("message_id is required")
        if self._sock is not None and self._active_transport == "ws":
            try:
                with self._send_lock:
                    self._sock.sendall(_masked_text_frame(json.dumps(
                        {"type": "ack", "message_id": message_id})))
                with self._lock:
                    self._stats["acks"] += 1
                return True
            except OSError as ex:
                self._record_error(ex)
        # SSE (or disconnected WS): fall back to the HTTP receipt API.
        try:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.options.timeout)
            body = json.dumps({"message_id": message_id, "state": "read"}).encode()
            conn.request("POST", "/v1/receipts", body=body, headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.token}",
            })
            resp = conn.getresponse()
            resp.read()
            conn.close()
            ok = resp.status in (200, 201)
            if ok:
                with self._lock:
                    self._stats["acks"] += 1
            return ok
        except Exception as ex:
            self._record_error(ex)
            return False

    def send_ping(self) -> bool:
        """Application-level ping (WS only). Returns False for SSE."""
        if self._sock is None or self._active_transport != "ws":
            return False
        try:
            with self._send_lock:
                self._sock.sendall(_masked_text_frame(json.dumps({"type": "ping"})))
            return True
        except OSError as ex:
            self._record_error(ex)
            return False

    # ---- state / callbacks ----
    def _load_state(self) -> None:
        path = self.options.state_path
        if not path or not os.path.exists(path):
            return
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            seq = int((data or {}).get("last_seq") or 0)
            self._last_seq = max(self._last_seq, seq)
        except (OSError, ValueError, TypeError):
            pass

    def _save_state(self) -> None:
        path = self.options.state_path
        if not path:
            return
        try:
            parent = os.path.dirname(os.path.abspath(path)) or "."
            os.makedirs(parent, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".rt-state-", suffix=".json", dir=parent)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"last_seq": self._last_seq}, f)
            os.replace(tmp, path)
        except OSError as ex:
            self._record_error(ex)

    def _set_status(self, status: str) -> None:
        with self._lock:
            changed = self._status != status
            self._status = status
        if changed and self.on_status is not None:
            try:
                self.on_status(status)
            except Exception as ex:
                self._record_error(ex)

    def _record_error(self, ex: Exception) -> None:
        with self._lock:
            self._stats["errors"] += 1
        if self.on_error is not None:
            try:
                self.on_error(ex)
            except Exception:
                pass

    def _dispatch(self, event: dict[str, Any]) -> None:
        if not isinstance(event, dict):
            return
        seq = event.get("seq")
        seq = int(seq) if isinstance(seq, int) and seq > 0 else 0
        with self._lock:
            if seq and seq <= self._last_seq:
                self._stats["duplicates"] += 1
                return
            if seq:
                self._last_seq = seq
            self._stats["events"] += 1
        if seq:
            self._save_state()
        if self.on_event is not None:
            try:
                self.on_event(event)
            except Exception as ex:
                self._record_error(ex)

    def _close_streams(self) -> None:
        with self._lock:
            sock, conn = self._sock, self._conn
            self._sock = None
            self._conn = None
            self._active_transport = None
        for stream in (conn, sock):
            if stream is None:
                continue
            try:
                stream.close()
            except OSError:
                pass

    # ---- WebSocket ----
    def _try_ws_once(self) -> bool:
        """Return True if a WS stream was established (and ran to completion)."""
        sock = None
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.options.timeout)
            key = base64.b64encode(secrets.token_bytes(16)).decode()
            handshake = (
                f"GET /v1/ws?token={quote(self.token)}&since={self._last_seq} HTTP/1.1\r\n"
                f"Host: {self.host}:{self.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
            sock.sendall(handshake.encode())
            raw = b""
            while b"\r\n\r\n" not in raw:
                chunk = sock.recv(4096)
                if not chunk:
                    raise EOFError("handshake closed")
                raw += chunk
            head, rest = raw.split(b"\r\n\r\n", 1)
            if b" 101 " not in head.split(b"\r\n")[0]:
                raise RuntimeError("websocket upgrade refused")
            with self._lock:
                self._sock = sock
                self._active_transport = "ws"
            self._set_status(STATUS_CONNECTED)
            self._ws_read_loop(sock, rest)
            return True
        except (OSError, EOFError, RuntimeError) as ex:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            with self._lock:
                if self._sock is sock:
                    self._sock = None
                    self._active_transport = None
            if self.options.transport == "ws":
                raise
            return False  # auto mode -> fall back to SSE

    def _ws_read_loop(self, sock: socket.socket, initial: bytes) -> None:
        buf = initial
        sock.settimeout(0.5)
        while not self._stop.is_set():
            if self._reconnect_now.is_set():
                self._reconnect_now.clear()
                return
            try:
                chunk = sock.recv(8192)
                if not chunk:
                    return
                buf += chunk
            except socket.timeout:
                pass
            frames, buf = _parse_server_frames(buf)
            for opcode, payload in frames:
                if opcode == 8:
                    return
                if opcode == 9:  # server ping -> pong
                    with self._send_lock:
                        sock.sendall(bytes([0x8A, len(payload)]) + payload)
                    continue
                if opcode != 1:
                    continue
                try:
                    obj = json.loads(payload.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    continue
                if isinstance(obj, dict) and "type" in obj:
                    self._dispatch(obj)

    # ---- SSE ----
    def _sse_loop(self) -> None:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.options.timeout)
        with self._lock:
            self._conn = conn
            self._active_transport = "sse"
        try:
            headers = {
                "Accept": "text/event-stream",
                "Authorization": f"Bearer {self.token}",
            }
            if self._last_seq:
                headers["Last-Event-ID"] = str(self._last_seq)
            conn.connect()
            sock = conn.sock  # keep the ref; http.client may clear it after getresponse()
            if sock is None:
                raise RuntimeError("SSE stream has no socket")
            conn.request("GET", self._stream_path("/v1/events"), headers=headers)
            resp = conn.getresponse()
            if resp.status != 200:
                raise RuntimeError(f"SSE stream refused: HTTP {resp.status}")
            self._set_status(STATUS_CONNECTED)
            sock.settimeout(0.5)
            buf = b""
            event_id: Optional[int] = None
            event_type: Optional[str] = None
            data: Optional[str] = None
            while not self._stop.is_set():
                if self._reconnect_now.is_set():
                    self._reconnect_now.clear()
                    return
                try:
                    chunk = sock.recv(8192)
                    if not chunk:
                        return
                    buf += chunk
                except socket.timeout:
                    pass
                while b"\n" in buf:
                    raw_line, buf = buf.split(b"\n", 1)
                    text = raw_line.rstrip(b"\r").decode("utf-8", "replace")
                    if text == "":
                        if data is not None:
                            try:
                                obj = json.loads(data)
                            except ValueError:
                                obj = None
                            if isinstance(obj, dict):
                                obj.setdefault("type", event_type or "message")
                                if event_id is not None:
                                    obj.setdefault("seq", event_id)
                                self._dispatch(obj)
                        event_id, event_type, data = None, None, None
                    elif text.startswith("id: "):
                        try:
                            event_id = int(text[4:])
                        except ValueError:
                            event_id = None
                    elif text.startswith("event: "):
                        event_type = text[7:]
                    elif text.startswith("data: "):
                        data = text[6:]
        finally:
            with self._lock:
                if self._conn is conn:
                    self._conn = None
                    self._active_transport = None
            try:
                conn.close()
            except OSError:
                pass
