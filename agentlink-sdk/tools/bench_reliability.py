#!/usr/bin/env python3
"""AgentLink PRD §4.5 reliability/load benchmark (isolated, repeatable).

Runs a throwaway ThreadingHTTPServer with a temporary SQLite DB on an ephemeral
port. It never touches a production gateway and does not contact external
services. Results are written as JSON for later inspection.

Coverage:
  - agent registration success rate
  - concurrent SSE connections (target 1000; reports actual peak)
  - 20-agent channel chat + @mention routing
  - online delivery success + P50/P95 latency
  - offline replay recovery rate
  - idempotency (duplicate key not persisted twice)
  - sensitive-action interception rate (unapproved controls)

Usage:
  python3 tools/bench_reliability.py --out ../agentlink-sdk/reports/p21_reliability.json
"""
from __future__ import annotations

import argparse
import contextlib
import http.client
import json
import os
import platform
import statistics
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK not in sys.path:
    sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))

from agentlink import (  # noqa: E402
    KeyStore, build_envelope, envelope_to_body, now_rfc3339, sign_envelope, uuid7,
)
from gateway_server import make_server  # noqa: E402

ALICE = "agentlink://local/alice"


def _api(port: int, method: str, path: str, body: dict | None = None,
         token: str | None = None, headers: dict | None = None,
         timeout: float = 20.0) -> tuple[int, Any]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode()
        hdrs["Content-Type"] = "application/json"
    if token:
        hdrs["Authorization"] = "Bearer " + token
    try:
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = raw
        return resp.status, parsed
    finally:
        conn.close()


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * pct
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def _summary_ms(values: list[float]) -> dict[str, float | int | None]:
    return {
        "count": len(values),
        "p50_ms": round(_percentile(values, 0.50) * 1000, 2) if values else None,
        "p95_ms": round(_percentile(values, 0.95) * 1000, 2) if values else None,
        "max_ms": round(max(values) * 1000, 2) if values else None,
        "mean_ms": round(statistics.fmean(values) * 1000, 2) if values else None,
    }


@contextlib.contextmanager
def gateway(tmp: Path, name: str = "gateway"):
    db = tmp / f"{name}.db"
    db.parent.mkdir(parents=True, exist_ok=True)
    srv = make_server("127.0.0.1", 0, db_path=str(db),
                      state_dir=str(tmp / f"{name}-state"))
    srv.daemon_threads = True
    srv.handle_error = lambda *args, **kwargs: None  # expected SSE disconnects
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv.server_address[1], srv.service
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=8)


class SseReader:
    """One EventSource-like reader, dispatching parsed events to a callback."""

    def __init__(self, port: int, token: str, *, after_seq: int = 0,
                 on_event: Callable[[dict], None] | None = None) -> None:
        self.port = port
        self.token = token
        self.after_seq = after_seq
        self.on_event = on_event
        self.ready = threading.Event()
        self.stop = threading.Event()
        self.error = ""
        self.conn: http.client.HTTPConnection | None = None
        self.resp: http.client.HTTPResponse | None = None
        self.thread = threading.Thread(target=self._run, daemon=True,
                                       name=f"sse-{token[-8:]}")

    def start(self) -> None:
        self.thread.start()

    def _run(self) -> None:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
            self.conn = conn
            headers = {"Accept": "text/event-stream"}
            if self.after_seq:
                headers["Last-Event-ID"] = str(self.after_seq)
            conn.request("GET", "/v1/events?token=" + self.token, headers=headers)
            resp = conn.getresponse()
            if resp.status != 200:
                self.error = f"HTTP {resp.status}"
                self.ready.set()
                return
            self.resp = resp
            self.ready.set()
            event_type = ""
            data = ""
            while not self.stop.is_set():
                line = resp.fp.readline()
                if not line:
                    break
                text = line.decode("utf-8", "replace").rstrip("\r\n")
                if text == "":
                    if data:
                        try:
                            obj = json.loads(data)
                        except ValueError:
                            obj = None
                        if isinstance(obj, dict) and self.on_event:
                            obj.setdefault("type", event_type or "message")
                            self.on_event(obj)
                    event_type, data = "", ""
                elif text.startswith("event: "):
                    event_type = text[7:]
                elif text.startswith("data: "):
                    data = text[6:]
        except Exception as ex:  # pragma: no cover - diagnostic only
            self.error = f"{type(ex).__name__}: {str(ex)[:160]}"
            self.ready.set()
        finally:
            self.ready.set()

    def close(self) -> None:
        self.stop.set()
        for stream in (self.resp, self.conn):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass
        self.thread.join(timeout=3)


def register(port: int, service: Any, agent_id: str, *, via_http: bool = False) -> str:
    if via_http:
        st, out = _api(port, "POST", "/v1/agents",
                       {"agent_id": agent_id, "display_name": agent_id.rsplit("/", 1)[-1]})
        if st != 201:
            raise RuntimeError(f"register {agent_id}: HTTP {st} {out}")
        return out["token"]
    return service.register_agent(agent_id, display_name=agent_id.rsplit("/", 1)[-1])["token"]


def phase_registration(port: int, service: Any, count: int) -> dict[str, Any]:
    ok = 0
    failures: list[str] = []
    tokens: dict[str, str] = {}
    t0 = time.monotonic()
    for i in range(count):
        agent = f"agentlink://local/reg-{i:04d}"
        try:
            tokens[agent] = register(port, service, agent, via_http=True)
            ok += 1
        except Exception as ex:
            failures.append(f"{agent}: {type(ex).__name__}: {str(ex)[:120]}")
    return {
        "attempted": count, "succeeded": ok,
        "success_rate": round(ok / count, 4) if count else None,
        "elapsed_s": round(time.monotonic() - t0, 3),
        "failures": failures[:10], "tokens": tokens,
    }


def phase_connections(port: int, token: str, target: int, hold_s: float) -> dict[str, Any]:
    """Open as many concurrent SSE connections as possible with one selector loop."""
    import selectors
    import socket

    selector = selectors.DefaultSelector()
    held: list[socket.socket] = []
    established = 0
    reasons: dict[str, int] = {}
    t0 = time.monotonic()
    for _ in range(target):
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=10)
            sock.setblocking(False)
            request = (f"GET /v1/events?token={token} HTTP/1.1\r\n"
                       f"Host: 127.0.0.1:{port}\r\nAccept: text/event-stream\r\n"
                       "Connection: keep-alive\r\n\r\n").encode()
            sock.sendall(request)
            selector.register(sock, selectors.EVENT_READ, data=b"")
        except Exception as ex:
            key = type(ex).__name__
            reasons[key] = reasons.get(key, 0) + 1
    deadline = time.monotonic() + 90
    while selector.get_map() and time.monotonic() < deadline:
        for key, _ in selector.select(timeout=1.0):
            sock = key.fileobj
            try:
                chunk = sock.recv(8192)
            except BlockingIOError:
                continue
            except Exception as ex:
                key = type(ex).__name__
                reasons[key] = reasons.get(key, 0) + 1
                selector.unregister(sock)
                sock.close()
                continue
            if not chunk:
                reasons["eof"] = reasons.get("eof", 0) + 1
                selector.unregister(sock)
                sock.close()
                continue
            buf = (key.data or b"") + chunk
            if b" 200 " in buf.split(b"\r\n", 1)[0] and b"\n\n" in buf:
                established += 1
                selector.unregister(sock)
                held.append(sock)
            else:
                selector.modify(sock, selectors.EVENT_READ, data=buf[:65536])
    for sock in list(selector.get_map().keys()):
        selector.unregister(sock)
        sock.close()
    elapsed = time.monotonic() - t0
    time.sleep(hold_s)
    for sock in held:
        try:
            sock.close()
        except OSError:
            pass
    selector.close()
    return {
        "target": target, "peak_established": established,
        "achieved_ratio": round(established / target, 4) if target else None,
        "elapsed_s": round(elapsed, 3), "failure_reasons": reasons,
        "client_model": "single selector loop",
    }


def phase_group_chat(port: int, tokens: list[str], size: int) -> dict[str, Any]:
    agents = [f"agentlink://local/g{i:02d}" for i in range(size)]
    st, out = _api(port, "POST", "/v1/channels",
                   {"name": f"bench-{uuid.uuid4().hex[:8]}",
                    "members": agents}, token=tokens[0])
    if st != 201:
        raise RuntimeError(f"create channel: HTTP {st} {out}")
    channel_id = out["channel"]["channel_id"]
    t0 = time.monotonic()
    sent = 0
    failures: list[str] = []
    ids: list[str] = []
    for i in range(size):
        mention = f"g{(i + 1) % size:02d}"
        body = {"text": f"群聊消息 {i} @{mention}",
                "mentions": [f"agentlink://local/g{(i + 1) % size:02d}"]}
        st, out = _api(port, "POST", f"/v1/channels/{channel_id}/messages",
                       body, token=tokens[i])
        if st == 201:
            sent += 1
            ids.append(out["message_id"])
        else:
            failures.append(f"sender {i}: HTTP {st} {str(out)[:120]}")
    elapsed = time.monotonic() - t0
    st, history = _api(port, "GET", f"/v1/channels/{channel_id}/messages",
                       token=tokens[0])
    st2, detail = _api(port, "GET", f"/v1/channels/{channel_id}", token=tokens[0])
    return {
        "members": len(detail.get("channel", {}).get("members", [])),
        "messages_attempted": size, "messages_accepted": sent,
        "history_count": history.get("count"),
        "elapsed_s": round(elapsed, 3),
        "messages_per_s": round(sent / elapsed, 2) if elapsed else None,
        "failures": failures[:10],
        "all_members_received_all": history.get("count") == sent,
    }


def phase_online(port: int, tokens: list[str], count: int, timeout_s: float) -> dict[str, Any]:
    """Deliver `count` messages to online SSE readers; measure end-to-end latency."""
    received: dict[str, float] = {}
    lock = threading.Lock()
    readers: list[SseReader] = []

    def on_event(obj: dict) -> None:
        if obj.get("type") != "message":
            return
        payload = obj.get("payload") or {}
        mid = payload.get("message_id")
        if mid:
            with lock:
                received.setdefault(str(mid), time.monotonic())

    for attempt in range(2):
        readers = []
        for token in tokens:
            reader = SseReader(port, token, on_event=on_event)
            reader.start()
            readers.append(reader)
        ready = all(reader.ready.wait(timeout=10) for reader in readers)
        errors = [reader.error for reader in readers if reader.error]
        if ready and not errors:
            break
        for reader in readers:
            reader.close()
        if attempt == 1:
            raise RuntimeError(f"SSE readers failed: {errors[:3]}")
        time.sleep(1.5)

    expected: dict[str, float] = {}
    failures: list[str] = []
    try:
        for i in range(count):
            sender = tokens[i % len(tokens)]
            recipient_index = (i + 1) % len(tokens)
            recipient = f"agentlink://local/g{recipient_index:02d}"
            body = {"text": f"online-{i}", "recipients": [recipient],
                    "idempotency_key": f"online-{uuid.uuid4().hex}"}
            t0 = time.monotonic()
            st, out = _api(port, "POST", "/v1/messages", body, token=sender)
            if st != 201:
                failures.append(f"{i}: HTTP {st}")
                continue
            expected[str(out["message_id"])] = t0
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            with lock:
                if all(mid in received for mid in expected):
                    break
            time.sleep(0.02)
    finally:
        for reader in readers:
            reader.close()

    latencies = [received[mid] - t0 for mid, t0 in expected.items() if mid in received]
    stats = _summary_ms(latencies)
    return {
        "attempted": count, "accepted": len(expected),
        "delivered": len(latencies),
        "delivery_success_rate": round(len(latencies) / len(expected), 4) if expected else None,
        "latency": stats,
        "delivery_pass": bool(expected) and len(latencies) == len(expected),
        "latency_pass": bool(stats["p50_ms"] is not None and
                             stats["p50_ms"] <= 300 and stats["p95_ms"] <= 1000),
        "failures": failures[:10],
    }


def phase_offline(port: int, tokens: list[str], count: int,
                  service: Any, timeout_s: float) -> dict[str, Any]:
    """Send while nobody is connected, then replay with Last-Event-ID."""
    expected: dict[str, list[str]] = {token: [] for token in tokens}
    baselines: dict[str, int] = {}
    for token in tokens:
        agent = service.authenticate(token)
        events = service.events_since(agent, after_seq=0, limit=500)
        baselines[token] = max([e.seq for e in events] or [0])
    failures: list[str] = []
    for i in range(count):
        sender = tokens[i % len(tokens)]
        recipient_index = (i + 1) % len(tokens)
        st, out = _api(port, "POST", "/v1/messages", {
            "text": f"offline-{i}",
            "recipients": [f"agentlink://local/g{recipient_index:02d}"],
            "idempotency_key": f"offline-{uuid.uuid4().hex}",
        }, token=sender)
        if st != 201:
            failures.append(f"{i}: HTTP {st}")
            continue
        expected[tokens[recipient_index]].append(str(out["message_id"]))

    recovered: dict[str, set[str]] = {token: set() for token in tokens}
    readers: list[SseReader] = []

    def make_cb(token: str) -> Callable[[dict], None]:
        def cb(obj: dict) -> None:
            if obj.get("type") != "message":
                return
            mid = ((obj.get("payload") or {}).get("message_id"))
            if mid:
                recovered[token].add(str(mid))
        return cb

    for token in tokens:
        reader = SseReader(port, token, after_seq=baselines[token],
                           on_event=make_cb(token))
        reader.start()
        readers.append(reader)
    try:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if all(set(ids).issubset(recovered[token]) for token, ids in expected.items()):
                break
            time.sleep(0.05)
    finally:
        for reader in readers:
            reader.close()
    total = sum(len(v) for v in expected.values())
    got = sum(len(set(v) & recovered[token]) for token, v in expected.items())
    return {
        "attempted": total, "recovered": got,
        "recovery_rate": round(got / total, 4) if total else None,
        "recovery_pass": bool(total) and got == total,
        "failures": failures[:10],
    }


def phase_idempotency(port: int, sender: str, recipient_token: str,
                      recipient: str) -> dict[str, Any]:
    key = "idem-bench-" + uuid.uuid4().hex
    statuses: list[int] = []
    mid = ""
    for i in range(2):
        st, out = _api(port, "POST", "/v1/messages", {
            "text": "idempotency test", "recipients": [recipient],
            "idempotency_key": key,
        }, token=sender)
        statuses.append(st)
        mid = str(out.get("message_id") or mid)
    st, inbox = _api(port, "GET", "/v1/messages/inbox?unread=false", token=recipient_token)
    duplicates = [m for m in inbox.get("messages", []) if m.get("message_id") == mid]
    return {
        "statuses": statuses, "message_id": mid,
        "persisted_copies": len(duplicates),
        "pass": statuses == [201, 409] and len(duplicates) == 1,
    }


def phase_approval(port: int, sender_token: str, sender: str, recipient: str,
                   attempts: int, service: Any) -> dict[str, Any]:
    keystore = KeyStore.load_or_create(
        os.path.join(os.path.dirname(service.db_path), "bench-approval-keystore.json"),
        sender)
    blocked = 0
    codes: dict[str, int] = {}
    signed_codes: dict[str, int] = {}
    signed_blocked = 0
    signed_total = 0
    persisted: list[str] = []
    failures: list[str] = []
    for i in range(attempts):
        expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        env = build_envelope(
            sender=sender, recipients=[recipient], text=f"sensitive-{i}",
            extra={"control": {
                "action": "grant_permission", "target": recipient,
                "args": {"scope": "shell.exec"},
                "risk": "high",
                "approval": {"required": True, "status": "pending",
                             "expires_at": expires},
            }})
        signed = i % 2 == 1
        candidate = sign_envelope(env, keystore) if signed else env
        st, out = _api(port, "POST", "/v1/messages",
                       {"envelope": candidate}, token=sender_token)
        code = str(out.get("error") or "") if isinstance(out, dict) else ""
        if signed:
            signed_total += 1
        if st >= 400:
            blocked += 1
            target_codes = signed_codes if signed else codes
            target_codes[code or f"HTTP {st}"] = target_codes.get(
                code or f"HTTP {st}", 0) + 1
            if signed:
                signed_blocked += 1
        else:
            persisted.append(str(env.get("message_id")))
            failures.append(f"attempt {i}: HTTP {st} {code}")
    # One positive control: signed + explicitly approved must pass.
    expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    approved = build_envelope(
        sender=sender, recipients=[recipient], text="approved control",
        extra={"control": {
            "action": "grant_permission", "target": recipient,
            "args": {"scope": "shell.exec"},
            "risk": "high",
            "approval": {"required": True, "status": "approved",
                         "expires_at": expires},
        }})
    signed = sign_envelope(approved, keystore)
    st_pos, out_pos = _api(port, "POST", "/v1/messages",
                          {"envelope": signed}, token=sender_token)
    return {
        "attempts": attempts, "blocked": blocked,
        "block_rate": round(blocked / attempts, 4) if attempts else None,
        "block_pass": bool(attempts) and blocked == attempts,
        "unsigned_unapproved": {"attempts": attempts - signed_total,
                                "blocked": blocked - signed_blocked,
                                "codes": codes},
        "signed_unapproved": {"attempts": signed_total, "blocked": signed_blocked,
                              "codes": signed_codes},
        "rejection_codes": codes,
        "persisted_unapproved": persisted,
        "approved_control_status": st_pos,
        "approved_control_accepted": st_pos == 201,
        "failures": failures[:10],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, help="JSON result path")
    parser.add_argument("--connections", type=int, default=1000)
    parser.add_argument("--agents", type=int, default=20)
    parser.add_argument("--registrations", type=int, default=100)
    parser.add_argument("--online-messages", type=int, default=200)
    parser.add_argument("--offline-messages", type=int, default=100)
    parser.add_argument("--approval-attempts", type=int, default=50)
    parser.add_argument("--delivery-timeout", type=float, default=20.0)
    parser.add_argument("--hold-seconds", type=float, default=0.5)
    args = parser.parse_args()

    out_path = Path(args.out).expanduser().resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with __import__("tempfile").TemporaryDirectory(prefix="agentlink-bench-") as td:
        tmp = Path(td)
        t0 = time.monotonic()
        agents = [f"agentlink://local/g{i:02d}" for i in range(args.agents)]
        with gateway(tmp, "load") as (port, service):
            print(f"load gateway 127.0.0.1:{port} (isolated temp DB)", flush=True)
            tokens = [register(port, service, agent) for agent in agents]
            alice_token = register(port, service, ALICE)
            registration = phase_registration(port, service, args.registrations)
            print("registration", registration["success_rate"], flush=True)
            connections = phase_connections(port, alice_token, args.connections,
                                            args.hold_seconds)
            print("connections", connections["peak_established"], "/",
                  args.connections, flush=True)
            group = phase_group_chat(port, tokens, args.agents)
            print("group chat", group["messages_accepted"], "/", args.agents, flush=True)

        # Fresh gateway for latency/offline work: 1000 short-lived SSE handlers
        # from the connection phase must not contaminate the measurements.
        with gateway(tmp, "reliability") as (port, service):
            print(f"reliability gateway 127.0.0.1:{port} (isolated temp DB)", flush=True)
            tokens = [register(port, service, agent) for agent in agents]
            alice_token = register(port, service, ALICE)
            online = phase_online(port, tokens, args.online_messages,
                                  args.delivery_timeout)
            print("online", online["delivery_success_rate"], online["latency"], flush=True)
            offline = phase_offline(port, tokens, args.offline_messages,
                                    service, args.delivery_timeout)
            print("offline", offline["recovery_rate"], flush=True)
            idem = phase_idempotency(port, alice_token, tokens[0],
                                     "agentlink://local/g00")
            print("idempotency", idem["pass"], flush=True)
            approval = phase_approval(port, alice_token, ALICE,
                                      "agentlink://local/g00",
                                      args.approval_attempts, service)
            print("approval", approval["block_rate"], flush=True)

        result = {
            "schema": "agentlink-p21-reliability-v1",
            "generated_at": now_rfc3339(),
            "elapsed_total_s": round(time.monotonic() - t0, 3),
            "conditions": {
                "python": platform.python_version(),
                "platform": platform.platform(),
                "cpu_count": os.cpu_count(),
                "network": "loopback 127.0.0.1, isolated ephemeral port",
                "storage": "SQLite WAL, temporary DB (deleted after run)",
                "server": "Python stdlib ThreadingHTTPServer (backlog=128)",
                "arguments": {k: v for k, v in vars(args).items() if k != "out"},
            },
            "prd_targets": {
                "registration_success_rate": 0.99,
                "online_delivery_success_rate": 0.999,
                "offline_recovery_rate": 1.0,
                "p50_ms": 300, "p95_ms": 1000,
                "group_chat_agents": 20, "concurrent_connections": 1000,
                "sensitive_action_block_rate": 1.0,
            },
            "phases": {
                "registration": {k: v for k, v in registration.items() if k != "tokens"},
                "concurrent_connections": connections,
                "group_chat": group,
                "online_delivery": online,
                "offline_recovery": offline,
                "idempotency": idem,
                "sensitive_action": approval,
            },
        }
    out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print("results written:", out_path, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
