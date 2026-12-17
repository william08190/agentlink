#!/usr/bin/env python3
"""AgentLink standalone HTTP gateway (PRD MVP steps 1-3).

Usage:
  python3 tools/gateway_server.py serve --db state/gateway.db [--host 127.0.0.1] [--port 8800]

Endpoints:
  GET  /healthz
  GET  /beta                      Web Beta console (EventSource over /v1/events)
  GET  /v1/dead-letters           Redis Streams dead-letter queue (multi-node)
  GET  /v1/dead-letters/export    export DLQ entries
  POST /v1/dead-letters/replay    replay {ids|id, patch?}
  DELETE /v1/dead-letters/{id}    delete one DLQ entry
  GET  /v1/metrics                DLQ depth / threshold / alert metrics
  POST /v1/agents                 register an agent (returns one-time token)
  GET  /v1/agents?search=&limit=  agent capability directory
  GET  /v1/agents/{id}            agent detail
  POST /v1/messages               send (Bearer sender token)
  GET  /v1/messages/inbox         inbox (Bearer recipient token)
  GET  /v1/messages/{id}          message detail (participant token)
  POST /v1/receipts               append receipt (Bearer participant token)
  POST/GET /v1/channels           create / list channels (Bearer)
  GET/POST /v1/channels/{id}      channel detail / history / messages
  POST/DELETE /v1/channels/{id}/members  join / leave
  GET /v1/events?channel=...      channel-scoped SSE feed (members only)
  GET  /v1/messages/{id}/receipts list receipts (participant token)
  GET  /v1/events                 SSE stream (Bearer/?token, Last-Event-ID replay)
  GET  /v1/ws                     WebSocket (Bearer/?token, ?since=N replay, ACK frames)
  GET  /v1/presence               live connection presence snapshot
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import queue
import select
import socket
import struct
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

SDK_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK_ROOT not in sys.path:
    sys.path.insert(0, SDK_ROOT)

from agentlink.realtime import RealtimeHub  # noqa: E402
from agentlink.service import GatewayService, ServiceError, MAX_BODY  # noqa: E402
from agentlink.compat import build_sqlite_service, build_postgres_service  # noqa: E402

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _ws_accept(key: str) -> str:
    return base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")


def _ws_read_exact(rfile, size: int) -> bytes:
    out = bytearray()
    while len(out) < size:
        chunk = rfile.read(size - len(out))
        if not chunk:
            raise EOFError("websocket stream closed")
        out.extend(chunk)
    return bytes(out)


def _ws_send_frame(wfile, opcode: int, payload: bytes) -> None:
    head = bytes([0x80 | (opcode & 0x0F)])
    size = len(payload)
    if size < 126:
        head += bytes([size])
    elif size < 65536:
        head += bytes([126]) + struct.pack(">H", size)
    else:
        head += bytes([127]) + struct.pack(">Q", size)
    wfile.write(head + payload)
    wfile.flush()


def _ws_parse_frames(buf: bytes) -> tuple[list[tuple[int, bytes]], bytes]:
    """Parse masked client frames; returns (frames, unconsumed_tail)."""
    frames: list[tuple[int, bytes]] = []
    while len(buf) >= 2:
        b0, b1 = buf[0], buf[1]
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F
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
            offset += 4
        if len(buf) < offset + length:
            break
        payload = buf[offset:offset + length]
        if masked:
            mask = buf[offset - 4:offset]
            payload = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
        frames.append((opcode, payload))
        buf = buf[offset + length:]
    return frames, buf


BETA_HTML = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AgentLink Web Beta</title>
<style>
:root{color-scheme:light dark;--bg:#f6f7f9;--fg:#1c2026;--card:#fff;--line:#d9dde3;--accent:#2a6df4;--muted:#667}
@media(prefers-color-scheme:dark){:root{--bg:#141821;--fg:#e8ecf3;--card:#1d2330;--line:#394255;--accent:#7aa2ff;--muted:#9aa}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"PingFang SC",sans-serif}
header{padding:16px 20px;border-bottom:1px solid var(--line);display:flex;gap:12px;align-items:center;flex-wrap:wrap}
h1{font-size:17px;margin:0 12px 0 0}input,select,textarea,button{font:inherit;color:var(--fg);background:var(--card);border:1px solid var(--line);border-radius:6px;padding:7px 9px}
button{cursor:pointer;background:var(--accent);color:#fff;border-color:var(--accent)}button.ghost{background:var(--card);color:var(--fg);border-color:var(--line)}
main{display:grid;grid-template-columns:minmax(0,1.2fr) minmax(0,1fr);gap:14px;padding:14px;max-width:1280px;margin:auto}
@media(max-width:900px){main{grid-template-columns:1fr}}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px;min-height:180px}
h2{font-size:14px;margin:0 0 10px}#events{height:380px;overflow:auto;font:12px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre-wrap}
.ev{border-bottom:1px solid var(--line);padding:5px 0}.ev b{color:var(--accent)}.muted{color:var(--muted)}
.row{display:flex;gap:8px;margin:6px 0;flex-wrap:wrap}#log{max-height:120px;overflow:auto;font-size:12px;color:var(--muted)}
.msg{border:1px solid var(--line);border-radius:8px;padding:8px;margin:6px 0;white-space:pre-wrap;word-break:break-word}
code{font-size:12px}
</style></head><body>
<header><h1>AgentLink Web Beta</h1>
<label>Token <input id="token" type="password" size="42" placeholder="网关 Bearer token"></label>
<select id="channel"><option value="">全部频道</option></select>
<button id="connect">连接</button><button id="disconnect" class="ghost">断开</button>
<span id="status" class="muted">未连接</span></header>
<main>
<section><h2>实时事件流 <span class="muted">/v1/events</span></h2><div id="events"></div></section>
<section>
<h2>发消息</h2>
<div class="row"><input id="recipients" placeholder="agentlink://local/bob" size="34"></div>
<div class="row"><textarea id="text" rows="3" placeholder="消息内容；支持 @bob 提及" style="flex:1"></textarea></div>
<div class="row"><button id="send">发送</button><span id="sendResult" class="muted"></span></div>
<h2>收件箱</h2><div id="inbox" class="muted">连接后加载…</div>
<h2>日志</h2><div id="log"></div>
</section></main>
<script>
const $=id=>document.getElementById(id);
let es=null, currentToken='';
// Escape every untrusted value before any innerHTML insertion (XSS defense).
function esc(v){return String(v==null?'':v).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}
function log(s){$('log').insertAdjacentHTML('beforeend','<div>'+new Date().toLocaleTimeString()+' '+esc(s)+'</div>');$('log').scrollTop=$('log').scrollHeight;}
function save(){sessionStorage.setItem('agentlink-token',$('token').value);}
function showEvent(e){
  let p={};try{p=JSON.parse(e.data)}catch(_){}
  const box=document.createElement('div');box.className='ev';
  const env=p.payload&&p.payload.envelope||{};
  const parts=env.payload&&env.payload.parts||[];
  const text=parts.map(x=>x.text||'').join(' ').slice(0,160);
  box.innerHTML='<b>'+esc(e.lastEventId||p.seq||'-')+'</b> '+esc(p.type)+' · '+esc(p.channel_id||'')+' · '+esc(p.sender||p.agent_id||'')+'<br>'+esc(text);
  $('events').prepend(box);while($('events').childElementCount>200)$('events').lastChild.remove();
}
async function loadChannels(){
  try{const r=await fetch('/v1/channels',{headers:{Authorization:'Bearer '+currentToken}});const d=await r.json();
    if(!r.ok)throw new Error(d.detail||d.error||r.status);
    const sel=$('channel');sel.innerHTML='<option value="">全部频道</option>'+(d.channels||[]).map(c=>'<option value="'+esc(c.channel_id)+'">'+esc(c.name)+'</option>').join('');
  }catch(ex){log('频道加载失败: '+ex.message)}
}
async function loadInbox(){
  try{const r=await fetch('/v1/messages/inbox?unread=false',{headers:{Authorization:'Bearer '+currentToken}});const d=await r.json();
    if(!r.ok)throw new Error(d.detail||d.error||r.status);
    $('inbox').innerHTML='';
    (d.messages||[]).slice(0,20).forEach(m=>{
      const parts=((m.envelope||{}).payload||{}).parts||[];
      const text=parts.map(x=>x.text||'').join(' ').slice(0,140);
      const div=document.createElement('div');div.className='msg';
      div.innerHTML='<div class="muted">'+esc(String(m.message_id).slice(0,8))+' · '+esc((m.envelope||{}).sender||'')+'</div>'+esc(text)+
        '<div><button class="ghost" data-mid="'+esc(m.message_id)+'">ACK</button></div>';
      div.querySelector('button').onclick=async()=>{await fetch('/v1/receipts',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+currentToken},body:JSON.stringify({message_id:m.message_id,state:'read'})});loadInbox();};
      $('inbox').appendChild(div);
    });
    if(!(d.messages||[]).length)$('inbox').innerHTML='<span class="muted">暂无消息</span>';
  }catch(ex){log('收件箱加载失败: '+ex.message)}
}
function connect(){
  disconnect();currentToken=$('token').value.trim();if(!currentToken){$('status').textContent='请先填写 token';return;}
  save();loadChannels();loadInbox();
  const ch=$('channel').value;const url='/v1/events?token='+encodeURIComponent(currentToken)+(ch?'&channel='+encodeURIComponent(ch):'');
  es=new EventSource(url);
  es.onopen=()=>{$('status').textContent='已连接'+(ch?' · '+ch:' · 全部事件');log('SSE 已连接')};
  es.onmessage=showEvent;
  es.addEventListener('message',showEvent);
  es.onerror=()=>{$('status').textContent='连接中断，浏览器将自动重连';log('SSE 断开')};
}
function disconnect(){if(es){es.close();es=null}$('events').innerHTML='';$('status').textContent='未连接';}
$('connect').onclick=connect;$('disconnect').onclick=disconnect;
$('token').value=sessionStorage.getItem('agentlink-token')||'';
$('channel').onchange=()=>{if(es)connect()};
$('send').onclick=async()=>{
  if(!currentToken){$('sendResult').textContent='请先连接';return;}
  const text=$('text').value.trim();const ch=$('channel').value;
  const path=ch?'/v1/channels/'+encodeURIComponent(ch)+'/messages':'/v1/messages';
  const body=ch?{text}:{text,recipients:$('recipients').value.split(/[,，\\s]+/).filter(Boolean)};
  try{const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+currentToken},body:JSON.stringify(body)});
    const d=await r.json();if(!r.ok)throw new Error(d.detail||d.error||r.status);
    $('sendResult').textContent='已发送 '+d.message_id.slice(0,8);$('text').value='';loadInbox();
  }catch(ex){$('sendResult').textContent='发送失败: '+ex.message}
};
</script></body></html>"""

def make_server(host: str, port: int, *, db_path: str,
                state_dir: str | None = None,
                backlog: int = 128, backend: str = "sqlite",
                pg_dsn: str = "", redis_url: str = "",
                hub: object | None = None,
                enable_loop_guard: bool = False,
                guard_config: dict | None = None) -> ThreadingHTTPServer:
    guard_config = guard_config or {}
    if backend == "postgres":
        if not pg_dsn or not redis_url:
            raise ValueError("--pg-dsn and --redis-url are required for postgres backend")
        service = build_postgres_service(pg_dsn, redis_url, state_dir=state_dir,
                                         enable_loop_guard=enable_loop_guard,
                                         guard_config=guard_config)
        hub = service.bus
    elif backend == "sqlite":
        hub = hub if hub is not None else RealtimeHub()
        service = build_sqlite_service(db_path, state_dir=state_dir, hub=hub,
                                       enable_loop_guard=enable_loop_guard,
                                       guard_config=guard_config)
    else:
        raise ValueError("backend must be sqlite or postgres")

    class Handler(BaseHTTPRequestHandler):
        server_version = "AgentLinkGateway/0.1"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # keep stdout clean
            return

        def _send(self, status: int, obj: dict, *, headers: dict | None = None) -> None:
            data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _error(self, ex: ServiceError) -> None:
            self._send(ex.status, ex.to_dict())

        def _body(self) -> dict:
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype != "application/json":
                raise ServiceError(415, "ERR_INVALID_ENVELOPE", "Content-Type must be application/json")
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0 or length > MAX_BODY:
                raise ServiceError(413, "ERR_PAYLOAD_TOO_LARGE", "invalid body size")
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception as ex:
                raise ServiceError(400, "ERR_INVALID_ENVELOPE", f"invalid JSON: {ex}")
            if not isinstance(data, dict):
                raise ServiceError(400, "ERR_INVALID_ENVELOPE", "body must be a JSON object")
            return data

        def _actor(self) -> str:
            header = self.headers.get("Authorization") or ""
            if not header.lower().startswith("bearer "):
                raise ServiceError(401, "ERR_IDENTITY_UNVERIFIED", "Authorization: Bearer <token> required")
            return service.authenticate(header[7:].strip())

        def _actor_for_stream(self, qs: dict) -> str:
            """EventSource/WebSocket cannot always set headers; accept ?token=."""
            header = self.headers.get("Authorization") or ""
            token = header[7:].strip() if header.lower().startswith("bearer ") else ""
            if not token:
                token = (qs.get("token") or [""])[0]
            return service.authenticate(token)

        def _client_closed(self) -> bool:
            try:
                ready, _, _ = select.select([self.connection], [], [], 0)
                if not ready:
                    return False
                return self.connection.recv(1, 0x02) == b""  # MSG_PEEK
            except OSError:
                return True

        def _ack_event(self, event) -> None:
            ack = getattr(hub, "ack", None)
            if ack is None:
                return
            try:
                ack(event)
            except Exception:
                pass

        def _write_sse(self, event) -> None:
            data = json.dumps(event.to_dict(), ensure_ascii=False)
            prefix = f"id: {event.seq}\n" if event.seq else ""
            self.wfile.write(f"{prefix}event: {event.type}\ndata: {data}\n\n".encode("utf-8"))
            self.wfile.flush()

        def _sse(self, actor: str, after_seq: int,
                 channel_id: str | None = None) -> None:
            q = hub.subscribe(actor)
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.send_header("X-Accel-Buffering", "no")
                self.end_headers()
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                last = after_seq
                for event in service.events_since(
                        actor, after_seq=after_seq, limit=200, channel_id=channel_id):
                    self._write_sse(event)
                    self._ack_event(event)
                    last = max(last, event.seq)
                while True:
                    if self._client_closed():
                        return
                    try:
                        event = q.get(timeout=10)
                    except queue.Empty:
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                        continue
                    if event.seq and event.seq <= last:
                        continue
                    if channel_id and event.channel_id != channel_id:
                        continue
                    self._write_sse(event)
                    self._ack_event(event)
                    if event.seq:
                        last = event.seq
            except (BrokenPipeError, ConnectionResetError, OSError):
                return
            finally:
                hub.unsubscribe(actor, q)

        def _ws_send_json(self, obj: dict) -> None:
            _ws_send_frame(self.wfile, 1, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

        def _websocket(self, actor: str, since: int,
                       channel_id: str | None = None) -> None:
            key = self.headers.get("Sec-WebSocket-Key") or ""
            if not key:
                self._send(400, {"ok": False, "error": "missing Sec-WebSocket-Key"})
                return
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", _ws_accept(key))
            self.end_headers()
            self.wfile.flush()

            q = hub.subscribe(actor)
            self.connection.settimeout(0.2)
            buffer = b""
            try:
                for event in service.events_since(
                        actor, after_seq=since, limit=200, channel_id=channel_id):
                    self._ws_send_json(event.to_dict())
                    self._ack_event(event)
                while True:
                    try:
                        chunk = self.connection.recv(4096)
                        if not chunk:
                            return
                        buffer += chunk
                        frames, buffer = _ws_parse_frames(buffer)
                        for opcode, payload in frames:
                            if opcode == 8:  # close
                                _ws_send_frame(self.wfile, 8, b"")
                                return
                            if opcode == 9:  # ping -> pong
                                _ws_send_frame(self.wfile, 10, payload)
                                continue
                            if opcode != 1:
                                continue
                            try:
                                msg = json.loads(payload.decode("utf-8"))
                            except Exception:
                                self._ws_send_json({"type": "error", "error": "invalid JSON"})
                                continue
                            if not isinstance(msg, dict):
                                self._ws_send_json({"type": "error", "error": "object expected"})
                                continue
                            kind = str(msg.get("type") or "")
                            if kind == "ack":
                                try:
                                    result = service.add_receipt(
                                        str(msg.get("message_id") or ""), "read", actor, "ws ack")
                                    self._ws_send_json({"type": "ack", "ok": True, **result})
                                except ServiceError as ex:
                                    self._ws_send_json({"type": "ack", "ok": False,
                                                        "error": ex.code, "detail": ex.detail})
                            elif kind == "ping":
                                self._ws_send_json({"type": "pong", "ts": time.time()})
                            else:
                                self._ws_send_json({"type": "error", "error": "unknown frame type"})
                    except (socket.timeout, TimeoutError):
                        pass
                    while True:
                        try:
                            event = q.get_nowait()
                        except queue.Empty:
                            break
                        if channel_id and event.channel_id != channel_id:
                            continue
                        self._ws_send_json(event.to_dict())
                        self._ack_event(event)
            except (BrokenPipeError, ConnectionResetError, OSError, EOFError):
                return
            finally:
                hub.unsubscribe(actor, q)

        # ---- GET ----
        def do_GET(self):  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                if path == "/healthz":
                    self._send(200, {"ok": True, "service": "agentlink-gateway"})
                    return
                if path in ("/beta", "/beta/"):
                    data = BETA_HTML.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(data)
                    return
                if path == "/v1/events":
                    qs = parse_qs(parsed.query)
                    actor = self._actor_for_stream(qs)
                    channel_id = (qs.get("channel") or [None])[0]
                    if channel_id and not service.is_channel_member(channel_id, actor):
                        raise ServiceError(403, "ERR_FORBIDDEN", "not a channel member")
                    last = self.headers.get("Last-Event-ID") or (qs.get("last_event_id") or ["0"])[0]
                    self._sse(actor, int(last or 0), channel_id)
                    return
                if path == "/v1/ws":
                    qs = parse_qs(parsed.query)
                    actor = self._actor_for_stream(qs)
                    channel_id = (qs.get("channel") or [None])[0]
                    if channel_id and not service.is_channel_member(channel_id, actor):
                        raise ServiceError(403, "ERR_FORBIDDEN", "not a channel member")
                    self._websocket(actor, int((qs.get("since") or ["0"])[0] or 0), channel_id)
                    return
                if path == "/v1/dead-letters/export":
                    self._actor()
                    export = getattr(hub, "export_dlq", None)
                    items = export(limit=int((parse_qs(parsed.query).get("limit") or ["500"])[0])) \
                        if export else []
                    self._send(200, {"ok": True, "dead_letters": items, "count": len(items)})
                    return
                if path == "/v1/metrics":
                    self._actor()
                    metrics = getattr(hub, "metrics", None)
                    data = metrics() if metrics else {
                        "dlq_depth": 0, "dlq_warn_threshold": 0,
                        "dlq_critical_threshold": 0, "dlq_alert": False,
                        "dlq_replayed": 0, "dlq_webhook_enabled": False}
                    self._send(200, {"ok": True, **data})
                    return
                if path == "/v1/dlq/alerts":
                    self._actor()
                    alerter = getattr(hub, "alerter", None)
                    state = alerter.state() if alerter is not None else {
                        "enabled": False, "urls": [], "last_tier": None,
                        "sent_count": 0, "history": []}
                    self._send(200, {"ok": True, **state})
                    return
                if path == "/v1/dead-letters":
                    self._actor()
                    dlq = getattr(hub, "dead_letters", None)
                    items = dlq(limit=int((parse_qs(parsed.query).get("limit") or ["50"])[0])) \
                        if dlq else []
                    self._send(200, {"ok": True, "dead_letters": items, "count": len(items)})
                    return
                if path == "/v1/presence":
                    agent_id = (parse_qs(parsed.query).get("agent_id") or [None])[0]
                    presence = hub.presence(agent_id)
                    self._send(200, {"ok": True, "presence": presence})
                    return
                if path == "/v1/agents":
                    qs = parse_qs(parsed.query)
                    agents = service.list_agents(
                        search=(qs.get("search") or [""])[0],
                        limit=int((qs.get("limit") or ["100"])[0]))
                    self._send(200, {"ok": True, "agents": agents, "count": len(agents)})
                    return
                if path.startswith("/v1/agents/"):
                    agent_id = unquote(path[len("/v1/agents/"):])
                    self._send(200, {"ok": True, "agent": service.get_agent(agent_id)})
                    return
                if path == "/v1/channels":
                    actor = self._actor()
                    qs = parse_qs(parsed.query)
                    channels = service.list_channels(
                        agent_id=actor, search=(qs.get("search") or [""])[0],
                        limit=int((qs.get("limit") or ["100"])[0]))
                    self._send(200, {"ok": True, "channels": channels, "count": len(channels)})
                    return
                if path.endswith("/messages") and path.startswith("/v1/channels/"):
                    actor = self._actor()
                    cid = unquote(path[len("/v1/channels/"):-len("/messages")])
                    qs = parse_qs(parsed.query)
                    items = service.channel_history(
                        actor, cid, limit=int((qs.get("limit") or ["100"])[0]))
                    self._send(200, {"ok": True, "messages": items, "count": len(items)})
                    return
                if path.startswith("/v1/channels/"):
                    actor = self._actor()
                    cid = unquote(path[len("/v1/channels/"):])
                    self._send(200, {"ok": True, "channel": service.get_channel(actor, cid)})
                    return
                if path == "/v1/messages/inbox":
                    actor = self._actor()
                    qs = parse_qs(parsed.query)
                    limit = int((qs.get("limit") or ["100"])[0])
                    unread = (qs.get("unread") or ["true"])[0].lower() != "false"
                    items = service.inbox(actor, limit=limit, only_unread=unread)
                    self._send(200, {"ok": True, "messages": items, "count": len(items)})
                    return
                if path.endswith("/receipts") and path.startswith("/v1/messages/"):
                    actor = self._actor()
                    mid = unquote(path[len("/v1/messages/"):-len("/receipts")])
                    items = service.list_receipts(actor, mid)
                    self._send(200, {"ok": True, "receipts": items, "count": len(items)})
                    return
                if path.startswith("/v1/messages/"):
                    actor = self._actor()
                    mid = unquote(path[len("/v1/messages/"):])
                    self._send(200, {"ok": True, "message": service.get_message(actor, mid)})
                    return
                self._send(404, {"ok": False, "error": "not found"})
            except ServiceError as ex:
                self._error(ex)
            except (ValueError, TypeError) as ex:
                self._send(400, {"ok": False, "error": "ERR_INVALID_ENVELOPE", "detail": str(ex)[:200]})
            except Exception:
                self._send(500, {"ok": False, "error": "ERR_INTERNAL", "detail": "internal error"})

        # ---- POST ----
        def do_POST(self):  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                if path == "/v1/agents":
                    body = self._body()
                    result = service.register_agent(
                        str(body.get("agent_id") or ""),
                        display_name=str(body.get("display_name") or ""),
                        capabilities=body.get("capabilities"),
                        transport_address=body.get("transport_address"),
                        public_key=body.get("public_key"))
                    self._send(201, {"ok": True, **result})
                    return
                if path == "/v1/messages":
                    actor = self._actor()
                    result = service.send_message(actor, self._body())
                    self._send(201, result)
                    return
                if path == "/v1/channels":
                    actor = self._actor()
                    body = self._body()
                    result = service.create_channel(
                        actor, str(body.get("name") or ""),
                        members=body.get("members"), kind=str(body.get("kind") or "group"),
                        metadata=body.get("metadata"))
                    self._send(201, result)
                    return
                if path.endswith("/messages") and path.startswith("/v1/channels/"):
                    actor = self._actor()
                    cid = unquote(path[len("/v1/channels/"):-len("/messages")])
                    result = service.send_channel_message(actor, cid, self._body())
                    self._send(201, result)
                    return
                if path.endswith("/members") and path.startswith("/v1/channels/"):
                    actor = self._actor()
                    cid = unquote(path[len("/v1/channels/"):-len("/members")])
                    body = self._body()
                    result = service.add_channel_member(
                        actor, cid, str(body.get("agent_id") or ""),
                        role=str(body.get("role") or "member"))
                    self._send(201, result)
                    return
                if path == "/v1/dead-letters/replay":
                    self._actor()
                    replay = getattr(hub, "replay_dlq", None)
                    if replay is None:
                        self._send(400, {"ok": False, "error": "ERR_UNSUPPORTED_BACKEND"})
                        return
                    body = self._body()
                    ids = body.get("ids")
                    if isinstance(ids, str):
                        ids = [ids]
                    if not ids and body.get("id"):
                        ids = [str(body["id"])]
                    if not isinstance(ids, list) or not ids:
                        self._send(400, {"ok": False, "error": "ERR_INVALID_ENVELOPE",
                                         "detail": "ids or id is required"})
                        return
                    result = replay([str(i) for i in ids],
                                    body.get("patch") if isinstance(body.get("patch"), dict) else {})
                    self._send(200, {"ok": True, **result})
                    return
                if path == "/v1/receipts":
                    actor = self._actor()
                    body = self._body()
                    result = service.add_receipt(
                        str(body.get("message_id") or ""),
                        str(body.get("state") or ""), actor,
                        str(body.get("detail") or ""))
                    self._send(201, result)
                    return
                if path == "/v1/dlq/alerts/drain":
                    self._actor()
                    drain = getattr(hub, "drain_webhook_retries", None)
                    result = drain() if drain else {
                        "delivered": [], "failed": [], "exhausted": [], "pending": 0}
                    self._send(200, {"ok": True, **result})
                    return
                if path == "/v1/dlq/alerts/purge":
                    self._actor()
                    purge = getattr(hub, "purge_webhook_overlimit", None)
                    age = int((parse_qs(parsed.query).get("max_age_ms") or ["604800000"])[0])
                    removed = purge(age) if purge else 0
                    self._send(200, {"ok": True, "removed": removed, "max_age_ms": age})
                    return
                self._send(404, {"ok": False, "error": "not found"})
            except ServiceError as ex:
                self._error(ex)
            except (ValueError, TypeError) as ex:
                self._send(400, {"ok": False, "error": "ERR_INVALID_ENVELOPE", "detail": str(ex)[:200]})
            except Exception:
                self._send(500, {"ok": False, "error": "ERR_INTERNAL", "detail": "internal error"})

        def do_DELETE(self):  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                if path.startswith("/v1/dead-letters/"):
                    self._actor()
                    delete = getattr(hub, "delete_dlq", None)
                    if delete is None:
                        self._send(400, {"ok": False, "error": "ERR_UNSUPPORTED_BACKEND"})
                        return
                    dlq_id = unquote(path[len("/v1/dead-letters/"):])
                    removed = bool(delete(dlq_id))
                    self._send(200, {"ok": True, "deleted": removed, "id": dlq_id})
                    return
                prefix = "/v1/channels/"
                if path.startswith(prefix) and "/members/" in path:
                    actor = self._actor()
                    rest = path[len(prefix):]
                    cid, member = rest.split("/members/", 1)
                    result = service.remove_channel_member(
                        actor, unquote(cid), unquote(member))
                    self._send(200, {"ok": True, **result})
                    return
                self._send(404, {"ok": False, "error": "not found"})
            except ServiceError as ex:
                self._error(ex)
            except (ValueError, TypeError) as ex:
                self._send(400, {"ok": False, "error": "ERR_INVALID_ENVELOPE", "detail": str(ex)[:200]})
            except Exception:
                self._send(500, {"ok": False, "error": "ERR_INTERNAL", "detail": "internal error"})

    class Server(ThreadingHTTPServer):
        request_queue_size = max(5, int(backlog))
        daemon_threads = True

    srv = Server((host, port), Handler)
    srv.service = service  # type: ignore[attr-defined]
    srv.hub = hub  # type: ignore[attr-defined]
    return srv


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="agentlink-gateway",
                                     description="AgentLink standalone HTTP gateway")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("serve", help="start HTTP gateway")
    p.add_argument("--db", default=os.path.join(SDK_ROOT, "state", "gateway.db"))
    p.add_argument("--state-dir", default=None)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8800)
    p.add_argument("--backend", choices=["sqlite", "postgres"], default="sqlite")
    p.add_argument("--pg-dsn", default=os.environ.get("AGENTLINK_PG_DSN", ""),
                   help="PostgreSQL DSN for --backend postgres")
    p.add_argument("--redis-url", default=os.environ.get("AGENTLINK_REDIS_URL", ""),
                   help="Redis URL for --backend postgres")
    p.add_argument("--loop-guard", action="store_true",
                   help="enable auto-reply loop guard on the intake pipeline")
    p.add_argument("--loop-max-hops", type=int, default=4)
    p.add_argument("--loop-max-replies", type=int, default=4)
    p.add_argument("--loop-window-ms", type=int, default=600_000)
    p.add_argument("--guard-namespace", default="agentlink:loopguard")
    p.add_argument("--dlq-webhook-url", action="append", default=[],
                   help="DLQ alert webhook (repeatable, loopback recommended)")
    p.add_argument("--dlq-warn-threshold", type=int, default=None)
    p.add_argument("--dlq-critical-threshold", type=int, default=None)
    p.add_argument("--dlq-alert-throttle-ms", type=int, default=None)
    p.add_argument("--dlq-webhook-secret", default=None)
    p.add_argument("--dlq-webhook-max-retries", type=int, default=None)
    p.add_argument("--dlq-webhook-retry-base-ms", type=int, default=None)
    p.add_argument("--dlq-webhook-retry-max-ms", type=int, default=None)
    p.add_argument("--dlq-webhook-no-persist", action="store_true",
                   help="disable retry/overlimit Redis persistence")
    p.add_argument("--dlq-webhook-drain", action="store_true",
                   help="enable in-gateway scheduled webhook retry drain")
    p.add_argument("--dlq-webhook-drain-interval-ms", type=int, default=None)
    p.add_argument("--dlq-webhook-no-dedup", action="store_true",
                   help="disable cross-node alert dedup")
    p.add_argument("--dlq-webhook-no-drain-lock", action="store_true",
                   help="disable distributed drain lock")
    p.add_argument("--dlq-webhook-degrade", choices=["fail-open", "fail-closed"],
                   default=None, help="degrade policy when Redis is unavailable")
    p.add_argument("--dlq-webhook-overlimit-ttl-ms", type=int, default=None)
    p.add_argument("--dlq-webhook-deferred-state", default=None,
                   help="local JSON path for fail-closed deferred alerts")
    p.add_argument("--dlq-webhook-replay-batch-quota", type=str, default=None,
                   help="global int, JSON dict, or 'tier:n,tier:n' (default 1)")
    args = parser.parse_args(argv)
    webhook_urls = args.dlq_webhook_url
    if webhook_urls:
        os.environ["AGENTLINK_DLQ_WEBHOOK_URLS"] = ",".join(webhook_urls)
    if args.dlq_warn_threshold is not None:
        os.environ["AGENTLINK_DLQ_WARN_THRESHOLD"] = str(args.dlq_warn_threshold)
    if args.dlq_critical_threshold is not None:
        os.environ["AGENTLINK_DLQ_CRITICAL_THRESHOLD"] = str(args.dlq_critical_threshold)
    if args.dlq_alert_throttle_ms is not None:
        os.environ["AGENTLINK_DLQ_ALERT_THROTTLE_MS"] = str(args.dlq_alert_throttle_ms)
    if args.dlq_webhook_secret is not None:
        os.environ["AGENTLINK_DLQ_WEBHOOK_SECRET"] = args.dlq_webhook_secret
    if args.dlq_webhook_max_retries is not None:
        os.environ["AGENTLINK_DLQ_WEBHOOK_MAX_RETRIES"] = str(args.dlq_webhook_max_retries)
    if args.dlq_webhook_retry_base_ms is not None:
        os.environ["AGENTLINK_DLQ_WEBHOOK_RETRY_BASE_MS"] = str(args.dlq_webhook_retry_base_ms)
    if args.dlq_webhook_retry_max_ms is not None:
        os.environ["AGENTLINK_DLQ_WEBHOOK_RETRY_MAX_MS"] = str(args.dlq_webhook_retry_max_ms)
    if args.dlq_webhook_no_persist:
        os.environ["AGENTLINK_DLQ_WEBHOOK_PERSIST"] = "0"
    if args.dlq_webhook_drain:
        os.environ["AGENTLINK_DLQ_WEBHOOK_DRAIN"] = "1"
    if args.dlq_webhook_drain_interval_ms is not None:
        os.environ["AGENTLINK_DLQ_WEBHOOK_DRAIN_INTERVAL_MS"] = str(args.dlq_webhook_drain_interval_ms)
    if args.dlq_webhook_no_dedup:
        os.environ["AGENTLINK_DLQ_WEBHOOK_DEDUP"] = "0"
    if args.dlq_webhook_no_drain_lock:
        os.environ["AGENTLINK_DLQ_WEBHOOK_DRAIN_LOCK"] = "0"
    if args.dlq_webhook_degrade is not None:
        os.environ["AGENTLINK_DLQ_WEBHOOK_DEGRADE"] = args.dlq_webhook_degrade
    if args.dlq_webhook_overlimit_ttl_ms is not None:
        os.environ["AGENTLINK_DLQ_WEBHOOK_OVERLIMIT_TTL_MS"] = str(
            args.dlq_webhook_overlimit_ttl_ms)
    if args.dlq_webhook_deferred_state is not None:
        os.environ["AGENTLINK_DLQ_WEBHOOK_DEFERRED_STATE_PATH"] = args.dlq_webhook_deferred_state
    if args.dlq_webhook_replay_batch_quota is not None:
        os.environ["AGENTLINK_DLQ_WEBHOOK_REPLAY_BATCH_QUOTA"] = str(
            args.dlq_webhook_replay_batch_quota)
    if args.cmd == "serve":
        srv = make_server(args.host, args.port, db_path=args.db,
                          state_dir=args.state_dir, backend=args.backend,
                          pg_dsn=args.pg_dsn, redis_url=args.redis_url,
                          enable_loop_guard=args.loop_guard,
                          guard_config={"max_hop": args.loop_max_hops,
                                        "max_replies_per_window": args.loop_max_replies,
                                        "window_ms": args.loop_window_ms,
                                        "namespace": args.guard_namespace})
        print(f"AgentLink gateway: http://{args.host}:{srv.server_address[1]}/ "
              f"(db={args.db})", flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            return 0
        finally:
            srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
