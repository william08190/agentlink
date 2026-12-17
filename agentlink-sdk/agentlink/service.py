"""AgentLink standalone gateway service core (PRD MVP steps 1-3).

Transport-independent of aWeb: agents talk to this service over HTTP. The
service owns registration, authentication, durable messages, receipts and
runs the AgentLink protocol gateway (schema / signature presence / anti-
injection / approval / idempotency) before persisting anything.

Storage: SQLite (WAL), parameterized SQL only. No third-party dependencies.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Optional

from .channels import parse_mentions
from .envelope import STATES, build_envelope, envelope_from_body, envelope_to_body, now_rfc3339, uuid7
from .errors import ErrorCode
from .gateway import ProtocolGateway
from .realtime import RealtimeEvent, RealtimeHub

RECEIPT_STATES = {s.lower() for s in STATES} | {"failed", "expired"}
MAX_TEXT = 20_000
MAX_BODY = 200_000


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _json(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return default
    return value if isinstance(value, (list, dict)) else default


def load_envelope(payload: dict[str, Any], sender: str) -> dict[str, Any]:
    """Build/validate an envelope from an HTTP body (shared by all backends)."""
    raw = payload.get("envelope")
    if raw is not None:
        if isinstance(raw, str):
            if len(raw) > MAX_BODY:
                raise ServiceError(413, "ERR_PAYLOAD_TOO_LARGE", "envelope too large")
            try:
                env = envelope_from_body(raw)
            except Exception as ex:
                raise ServiceError(400, "ERR_INVALID_ENVELOPE", f"invalid envelope JSON: {ex}")
        elif isinstance(raw, dict):
            env = dict(raw)
        else:
            raise ServiceError(400, "ERR_INVALID_ENVELOPE", "envelope must be object or JSON string")
        if str(env.get("sender") or "") != sender:
            raise ServiceError(403, "ERR_FORBIDDEN", "envelope.sender does not match token")
        return env

    text = payload.get("text")
    if not isinstance(text, str) or not text.strip():
        raise ServiceError(400, "ERR_INVALID_ENVELOPE", "text is required when envelope is absent")
    if len(text) > MAX_TEXT:
        raise ServiceError(413, "ERR_PAYLOAD_TOO_LARGE", "text too large")
    recipients = payload.get("recipients")
    if not isinstance(recipients, list) or not recipients or \
            any(not isinstance(r, str) or not r for r in recipients):
        raise ServiceError(400, "ERR_INVALID_ENVELOPE", "recipients must be a non-empty list")
    extra: dict[str, Any] = {}
    if payload.get("control") is not None:
        if not isinstance(payload["control"], dict):
            raise ServiceError(400, "ERR_INVALID_ENVELOPE", "control must be an object")
        extra["control"] = payload["control"]
    metadata = payload.get("metadata")
    if metadata is not None and not isinstance(metadata, dict):
        raise ServiceError(400, "ERR_INVALID_ENVELOPE", "metadata must be an object")
    return build_envelope(
        sender=sender, recipients=recipients, text=text,
        idempotency_key=payload.get("idempotency_key"),
        conversation_id=payload.get("conversation_id"),
        extra=extra, metadata=metadata)


class ServiceError(Exception):
    def __init__(self, status: int, code: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail

    def to_dict(self) -> dict[str, Any]:
        return {"ok": False, "error": self.code, "detail": self.detail}


class GatewayService:
    """SQLite-backed AgentLink gateway used by the HTTP adapter."""

    def __init__(self, db_path: str, *, state_dir: Optional[str] = None,
                 hub: Optional[RealtimeHub] = None) -> None:
        if not db_path:
            raise ValueError("db_path is required")
        self.db_path = os.path.abspath(db_path)
        self.state_dir = os.path.abspath(state_dir or os.path.join(
            os.path.dirname(self.db_path), "gateway-state"))
        os.makedirs(os.path.dirname(self.db_path) or ".", exist_ok=True)
        os.makedirs(self.state_dir, exist_ok=True)
        self._lock = threading.RLock()
        self._protocol = ProtocolGateway("agentlink://local/gateway", self.state_dir)
        self.hub = hub
        self._init_db()

    def attach_hub(self, hub: RealtimeHub) -> None:
        """Attach (or replace) the realtime fan-out hub."""
        self.hub = hub

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    capabilities TEXT NOT NULL DEFAULT '[]',
                    transport_address TEXT,
                    public_key TEXT,
                    token_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS messages (
                    message_id TEXT PRIMARY KEY,
                    sender TEXT NOT NULL,
                    conversation_id TEXT NOT NULL,
                    dedup_key TEXT NOT NULL,
                    envelope TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(sender, dedup_key)
                );
                CREATE TABLE IF NOT EXISTS message_recipients (
                    message_id TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    PRIMARY KEY(message_id, recipient),
                    FOREIGN KEY(message_id) REFERENCES messages(message_id)
                );
                CREATE TABLE IF NOT EXISTS receipts (
                    message_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    detail TEXT,
                    PRIMARY KEY(message_id, state, actor),
                    FOREIGN KEY(message_id) REFERENCES messages(message_id)
                );
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    type TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    channel_id TEXT
                );
                CREATE TABLE IF NOT EXISTS channels (
                    channel_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    kind TEXT NOT NULL DEFAULT 'group',
                    owner TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    metadata TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS channel_members (
                    channel_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'member',
                    joined_at TEXT NOT NULL,
                    PRIMARY KEY(channel_id, agent_id),
                    FOREIGN KEY(channel_id) REFERENCES channels(channel_id)
                );
                CREATE INDEX IF NOT EXISTS ix_recipients_recipient
                    ON message_recipients(recipient);
                CREATE INDEX IF NOT EXISTS ix_receipts_state ON receipts(state);
                CREATE INDEX IF NOT EXISTS ix_events_agent_seq
                    ON events(agent_id, seq);
                CREATE INDEX IF NOT EXISTS ix_events_channel_seq
                    ON events(channel_id, seq);
                CREATE INDEX IF NOT EXISTS ix_channel_members_agent
                    ON channel_members(agent_id);
            """)
            # Migrations for databases created before channels existed.
            for table in ("messages", "events"):
                cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
                if "channel_id" not in cols:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN channel_id TEXT")

    # ---- realtime events ----
    def _emit(self, agent_id: str, type_: str, payload: dict[str, Any],
              conn: Optional[sqlite3.Connection] = None,
              channel_id: Optional[str] = None) -> RealtimeEvent:
        """Persist one delivery event. Caller commits; publish after commit."""
        created = now_rfc3339()
        body = json.dumps(payload, ensure_ascii=False)
        sql = "INSERT INTO events(agent_id,type,payload,created_at,channel_id) VALUES(?,?,?,?,?)"
        params = (agent_id, type_, body, created, channel_id or None)
        if conn is not None:
            cur = conn.execute(sql, params)
            seq = int(cur.lastrowid or 0)
        else:
            with self._lock, self._connect() as own:
                cur = own.execute(sql, params)
                seq = int(cur.lastrowid or 0)
        return RealtimeEvent(seq, agent_id, type_, payload, created, channel_id or None)

    def store_event(self, agent_id: str, type_: str,
                    payload: dict[str, Any],
                    channel_id: Optional[str] = None) -> RealtimeEvent:
        """Persist one event without publishing (used by the store adapter)."""
        return self._emit(agent_id, type_, payload, None, channel_id)

    def _publish(self, event: RealtimeEvent) -> None:
        if self.hub is not None:
            self.hub.publish(event)

    def events_since(self, agent_id: str, *, after_seq: int = 0,
                     limit: int = 100, channel_id: Optional[str] = None
                     ) -> list[RealtimeEvent]:
        limit = max(1, min(int(limit or 100), 500))
        sql = ("SELECT seq,agent_id,type,payload,created_at,channel_id FROM events "
               "WHERE agent_id=? AND seq>?")
        params: list[Any] = [agent_id, int(after_seq or 0)]
        if channel_id:
            sql += " AND channel_id=?"
            params.append(channel_id)
        sql += " ORDER BY seq ASC LIMIT ?"
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._event_from_row(r) for r in rows]

    @staticmethod
    def _event_from_row(row: sqlite3.Row) -> RealtimeEvent:
        return RealtimeEvent(
            int(row["seq"]), str(row["agent_id"]), str(row["type"]),
            _json(row["payload"], {}), str(row["created_at"]),
            (str(row["channel_id"]) if "channel_id" in row.keys() and row["channel_id"] else None))

    def channel_events_since(self, channel_id: str, *, after_seq: int = 0,
                             limit: int = 100) -> list[RealtimeEvent]:
        """Replay a channel feed (caller must verify membership first)."""
        limit = max(1, min(int(limit or 100), 500))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT seq,agent_id,type,payload,created_at,channel_id FROM events "
                "WHERE channel_id=? AND seq>? ORDER BY seq ASC LIMIT ?",
                (channel_id, int(after_seq or 0), limit)).fetchall()
        return [self._event_from_row(r) for r in rows]

    # ---- agents ----
    def register_agent(self, agent_id: str, *, display_name: str = "",
                       capabilities: Optional[list] = None,
                       transport_address: Optional[str] = None,
                       public_key: Optional[str] = None) -> dict[str, Any]:
        if not isinstance(agent_id, str) or not agent_id.startswith("agentlink://"):
            raise ServiceError(400, "ERR_INVALID_ENVELOPE", "agent_id must be agentlink://domain/name")
        if len(agent_id) > 300:
            raise ServiceError(400, "ERR_INVALID_ENVELOPE", "agent_id too long")
        if capabilities is not None and not isinstance(capabilities, list):
            raise ServiceError(400, "ERR_INVALID_ENVELOPE", "capabilities must be a list")
        token = secrets.token_urlsafe(32)
        created = now_rfc3339()
        with self._lock, self._connect() as conn:
            try:
                conn.execute(
                    "INSERT INTO agents(agent_id,display_name,capabilities,transport_address,"
                    "public_key,token_hash,created_at) VALUES(?,?,?,?,?,?,?)",
                    (agent_id, str(display_name)[:200],
                     json.dumps(capabilities or [], ensure_ascii=False),
                     str(transport_address or "")[:500], str(public_key or "")[:500],
                     _token_hash(token), created))
            except sqlite3.IntegrityError:
                raise ServiceError(409, "ERR_DUPLICATE", f"agent already registered: {agent_id}")
        return {"agent": self.get_agent(agent_id), "token": token}

    def get_agent(self, agent_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT agent_id,display_name,capabilities,transport_address,public_key,created_at "
                "FROM agents WHERE agent_id=?", (agent_id,)).fetchone()
        if row is None:
            raise ServiceError(404, "ERR_KEY_NOT_FOUND", f"agent not found: {agent_id}")
        return {
            "agent_id": row["agent_id"], "display_name": row["display_name"],
            "capabilities": _json(row["capabilities"], []),
            "transport_address": row["transport_address"],
            "public_key": row["public_key"], "created_at": row["created_at"],
        }

    def list_agents(self, *, search: str = "", limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit or 100), 500))
        needle = f"%{str(search)[:100]}%"
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT agent_id,display_name,capabilities,created_at FROM agents "
                "WHERE agent_id LIKE ? OR display_name LIKE ? ORDER BY created_at DESC LIMIT ?",
                (needle, needle, limit)).fetchall()
        return [{
            "agent_id": r["agent_id"], "display_name": r["display_name"],
            "capabilities": _json(r["capabilities"], []), "created_at": r["created_at"],
        } for r in rows]

    def authenticate(self, token: str) -> str:
        if not isinstance(token, str) or not token:
            raise ServiceError(401, "ERR_IDENTITY_UNVERIFIED", "Bearer token required")
        with self._connect() as conn:
            row = conn.execute(
                "SELECT agent_id FROM agents WHERE token_hash=?", (_token_hash(token),)).fetchone()
        if row is None:
            raise ServiceError(401, "ERR_IDENTITY_UNVERIFIED", "invalid token")
        return str(row["agent_id"])

    # ---- channels / groups ----
    @staticmethod
    def _channel_id() -> str:
        return f"channel-{uuid7()}"

    def _get_channel_row(self, conn: sqlite3.Connection, channel_id: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM channels WHERE channel_id=?", (channel_id,)).fetchone()
        if row is None:
            raise ServiceError(404, "ERR_KEY_NOT_FOUND", f"channel not found: {channel_id}")
        return row

    def _channel_members(self, conn: sqlite3.Connection, channel_id: str) -> list[dict[str, str]]:
        rows = conn.execute(
            "SELECT agent_id,role FROM channel_members WHERE channel_id=? "
            "ORDER BY joined_at,agent_id", (channel_id,)).fetchall()
        return [{"agent_id": r["agent_id"], "role": r["role"]} for r in rows]

    def _require_member(self, conn: sqlite3.Connection, channel_id: str,
                        agent_id: str, owner_only: bool = False) -> str:
        row = conn.execute(
            "SELECT role FROM channel_members WHERE channel_id=? AND agent_id=?",
            (channel_id, agent_id)).fetchone()
        if row is None:
            raise ServiceError(403, "ERR_FORBIDDEN", f"{agent_id} is not a channel member")
        role = str(row["role"])
        if owner_only and role != "owner":
            raise ServiceError(403, "ERR_FORBIDDEN", "only the channel owner may do this")
        return role

    def is_channel_member(self, channel_id: str, agent_id: str) -> bool:
        with self._connect() as conn:
            return conn.execute(
                "SELECT 1 FROM channel_members WHERE channel_id=? AND agent_id=?",
                (channel_id, agent_id)).fetchone() is not None

    def create_channel(self, owner: str, name: str, *, members: Optional[list] = None,
                       kind: str = "group", metadata: Optional[dict] = None) -> dict[str, Any]:
        name_norm = str(name or "").strip()
        if not name_norm or len(name_norm) > 100:
            raise ServiceError(400, "ERR_INVALID_ENVELOPE", "channel name must be 1-100 characters")
        if members is not None and not isinstance(members, list):
            raise ServiceError(400, "ERR_INVALID_ENVELOPE", "members must be a list")
        member_ids: list[str] = []
        for item in (members or []):
            aid = str(item or "")
            if aid and aid not in member_ids:
                member_ids.append(aid)
        if owner not in member_ids:
            member_ids.insert(0, owner)
        created = now_rfc3339()
        channel_id = self._channel_id()
        events: list[RealtimeEvent] = []
        with self._lock, self._connect() as conn:
            for aid in member_ids:
                if conn.execute("SELECT 1 FROM agents WHERE agent_id=?", (aid,)).fetchone() is None:
                    raise ServiceError(404, "ERR_KEY_NOT_FOUND", f"member not registered: {aid}")
            try:
                conn.execute(
                    "INSERT INTO channels(channel_id,name,kind,owner,created_at,metadata) "
                    "VALUES(?,?,?,?,?,?)",
                    (channel_id, name_norm, str(kind or "group")[:30], owner, created,
                     json.dumps(metadata or {}, ensure_ascii=False)))
            except sqlite3.IntegrityError:
                raise ServiceError(409, "ERR_DUPLICATE", f"channel already exists: {name_norm}")
            for aid in member_ids:
                conn.execute(
                    "INSERT INTO channel_members(channel_id,agent_id,role,joined_at) "
                    "VALUES(?,?,?,?)",
                    (channel_id, aid, "owner" if aid == owner else "member", created))
            payload = {"channel_id": channel_id, "name": name_norm,
                       "action": "created", "owner": owner}
            for member in self._channel_members(conn, channel_id):
                events.append(self._emit(member["agent_id"], "channel", payload, conn, channel_id))
        for event in events:
            self._publish(event)
        return {"ok": True, "channel": self.get_channel(owner, channel_id)}

    def list_channels(self, *, agent_id: Optional[str] = None, search: str = "",
                      limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit or 100), 500))
        needle = f"%{str(search)[:100]}%"
        if agent_id:
            sql = ("SELECT c.channel_id,c.name,c.kind,c.owner,c.created_at FROM channels c "
                   "JOIN channel_members m ON m.channel_id=c.channel_id "
                   "WHERE m.agent_id=? AND (c.name LIKE ? OR c.channel_id LIKE ?) "
                   "ORDER BY c.created_at DESC LIMIT ?")
            params: list[Any] = [agent_id, needle, needle, limit]
        else:
            sql = ("SELECT channel_id,name,kind,owner,created_at FROM channels "
                   "WHERE name LIKE ? OR channel_id LIKE ? ORDER BY created_at DESC LIMIT ?")
            params = [needle, needle, limit]
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [{"channel_id": r["channel_id"], "name": r["name"], "kind": r["kind"],
                 "owner": r["owner"], "created_at": r["created_at"]} for r in rows]

    def get_channel(self, agent_id: str, channel_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = self._get_channel_row(conn, channel_id)
            self._require_member(conn, channel_id, agent_id)
            members = self._channel_members(conn, channel_id)
        return {
            "channel_id": row["channel_id"], "name": row["name"], "kind": row["kind"],
            "owner": row["owner"], "created_at": row["created_at"],
            "metadata": _json(row["metadata"], {}), "members": members,
        }

    def add_channel_member(self, actor: str, channel_id: str, agent_id: str,
                           role: str = "member") -> dict[str, Any]:
        if role not in ("member", "owner"):
            raise ServiceError(400, "ERR_INVALID_ENVELOPE", "role must be member or owner")
        created = now_rfc3339()
        events: list[RealtimeEvent] = []
        with self._lock, self._connect() as conn:
            self._get_channel_row(conn, channel_id)
            self._require_member(conn, channel_id, actor, owner_only=True)
            if conn.execute("SELECT 1 FROM agents WHERE agent_id=?", (agent_id,)).fetchone() is None:
                raise ServiceError(404, "ERR_KEY_NOT_FOUND", f"agent not registered: {agent_id}")
            try:
                conn.execute(
                    "INSERT INTO channel_members(channel_id,agent_id,role,joined_at) "
                    "VALUES(?,?,?,?)", (channel_id, agent_id, role, created))
            except sqlite3.IntegrityError:
                raise ServiceError(409, "ERR_DUPLICATE", "agent is already a channel member")
            payload = {"channel_id": channel_id, "action": "member_added",
                       "agent_id": agent_id, "actor": actor}
            for member in self._channel_members(conn, channel_id):
                events.append(self._emit(member["agent_id"], "channel", payload, conn, channel_id))
        for event in events:
            self._publish(event)
        return {"ok": True, "channel": self.get_channel(actor, channel_id)}

    def remove_channel_member(self, actor: str, channel_id: str, agent_id: str) -> dict[str, Any]:
        events: list[RealtimeEvent] = []
        with self._lock, self._connect() as conn:
            row = self._get_channel_row(conn, channel_id)
            self._require_member(conn, channel_id, actor, owner_only=True)
            if agent_id == row["owner"]:
                raise ServiceError(400, "ERR_INVALID_ENVELOPE", "channel owner cannot be removed")
            cur = conn.execute(
                "DELETE FROM channel_members WHERE channel_id=? AND agent_id=?",
                (channel_id, agent_id))
            if cur.rowcount == 0:
                raise ServiceError(404, "ERR_KEY_NOT_FOUND", "member not found")
            payload = {"channel_id": channel_id, "action": "member_removed",
                       "agent_id": agent_id, "actor": actor}
            for member in self._channel_members(conn, channel_id):
                events.append(self._emit(member["agent_id"], "channel", payload, conn, channel_id))
        for event in events:
            self._publish(event)
        return {"ok": True, "channel_id": channel_id, "removed": agent_id}

    def channel_history(self, agent_id: str, channel_id: str, *,
                        limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit or 100), 500))
        with self._connect() as conn:
            self._get_channel_row(conn, channel_id)
            self._require_member(conn, channel_id, agent_id)
            rows = conn.execute(
                "SELECT m.message_id,m.envelope,m.created_at FROM messages m "
                "WHERE m.channel_id=? ORDER BY m.created_at DESC LIMIT ?",
                (channel_id, limit)).fetchall()
        return [{"message_id": r["message_id"], "created_at": r["created_at"],
                 "envelope": json.loads(r["envelope"])} for r in rows]

    def send_channel_message(self, sender: str, channel_id: str,
                             payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ServiceError(400, "ERR_INVALID_ENVELOPE", "body must be a JSON object")
        with self._connect() as conn:
            self._get_channel_row(conn, channel_id)
            self._require_member(conn, channel_id, sender)
            members = [m["agent_id"] for m in self._channel_members(conn, channel_id)]
        mentions, unresolved = parse_mentions(
            str(payload.get("text") or ""), members, sender, payload.get("mentions"))
        if payload.get("envelope") is not None:
            env = self._load_envelope(payload, sender)
            if list(env.get("recipients") or []) != members:
                raise ServiceError(400, "ERR_INVALID_ENVELOPE",
                                   "channel envelope recipients must equal channel members")
            meta = env.get("payload", {}).get("metadata") or {}
            if meta.get("channel_id") and meta.get("channel_id") != channel_id:
                raise ServiceError(400, "ERR_INVALID_ENVELOPE", "channel_id metadata mismatch")
            mentions = [str(m) for m in (meta.get("mentions") or mentions)]
        else:
            metadata = dict(payload.get("metadata") or {})
            metadata["channel_id"] = channel_id
            metadata["mentions"] = mentions
            caller = dict(payload)
            caller["recipients"] = members
            caller["metadata"] = metadata
            env = self._load_envelope(caller, sender)
            mentions = list(metadata["mentions"])

        verdict = self._protocol.process(env, transport_verified=True)
        if not verdict.ok:
            status = 409 if verdict.error == ErrorCode.DUPLICATE else 400
            raise ServiceError(status, verdict.error or ErrorCode.INVALID_ENVELOPE,
                               "; ".join(verdict.notes) or "envelope rejected")

        mid, events = self.store_envelope(
            sender, env, members, channel_id=channel_id, mentions=mentions)
        for event in events:
            self._publish(event)
        return {
            "ok": True, "message_id": mid, "channel_id": channel_id,
            "conversation_id": env.get("conversation_id"), "status": "accepted",
            "recipients": members, "mentions": mentions,
            "unresolved_mentions": unresolved, "verdict": verdict.to_dict(),
        }

    # ---- messages ----
    @staticmethod
    def _load_envelope(payload: dict[str, Any], sender: str) -> dict[str, Any]:
        return load_envelope(payload, sender)

    def store_envelope(self, sender: str, env: dict[str, Any],
                       recipients: list[str], *, channel_id: Optional[str] = None,
                       mentions: Optional[list[str]] = None
                       ) -> tuple[str, list[RealtimeEvent]]:
        """Persist an already-validated envelope and return its delivery events."""
        mid = str(env.get("message_id") or uuid7())
        dedup_key = str(env.get("idempotency_key") or mid)
        events: list[RealtimeEvent] = []
        with self._lock, self._connect() as conn:
            try:
                if channel_id:
                    conn.execute(
                        "INSERT INTO messages(message_id,sender,conversation_id,dedup_key,envelope,"
                        "created_at,channel_id) VALUES(?,?,?,?,?,?,?)",
                        (mid, sender, str(env.get("conversation_id") or ""), dedup_key,
                         envelope_to_body(env), now_rfc3339(), channel_id))
                else:
                    conn.execute(
                        "INSERT INTO messages(message_id,sender,conversation_id,dedup_key,envelope,created_at) "
                        "VALUES(?,?,?,?,?,?)",
                        (mid, sender, str(env.get("conversation_id") or ""), dedup_key,
                         envelope_to_body(env), now_rfc3339()))
            except sqlite3.IntegrityError:
                row = conn.execute(
                    "SELECT message_id FROM messages WHERE sender=? AND dedup_key=?",
                    (sender, dedup_key)).fetchone()
                raise ServiceError(409, ErrorCode.DUPLICATE,
                                   f"duplicate idempotency_key; existing message_id={row['message_id'] if row else 'unknown'}")
            for recipient in recipients:
                conn.execute(
                    "INSERT INTO message_recipients(message_id,recipient) VALUES(?,?)",
                    (mid, str(recipient)))
            conn.execute(
                "INSERT OR IGNORE INTO receipts(message_id,state,actor,occurred_at,detail) "
                "VALUES(?,?,?,?,?)",
                (mid, "accepted", "server", now_rfc3339(), "validated and persisted"))
            base = {"message_id": mid, "sender": sender,
                    "conversation_id": env.get("conversation_id"),
                    "envelope": env, "channel_id": channel_id,
                    "mentions": mentions or []}
            for recipient in recipients:
                if channel_id:
                    events.append(self._emit(str(recipient), "channel_message",
                                             base, conn, channel_id))
                else:
                    events.append(self._emit(str(recipient), "message", base, conn))
            for mentioned in mentions or []:
                events.append(self._emit(str(mentioned), "mention", {
                    "message_id": mid, "sender": sender, "channel_id": channel_id,
                    "envelope": env,
                }, conn, channel_id))
            events.append(self._emit(sender, "sent", {
                "message_id": mid, "recipients": recipients,
                "mentions": mentions or [], "channel_id": channel_id,
                "conversation_id": env.get("conversation_id"),
            }, conn, channel_id))
        return mid, events

    def send_message(self, sender: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ServiceError(400, "ERR_INVALID_ENVELOPE", "body must be a JSON object")
        env = self._load_envelope(payload, sender)
        recipients = env.get("recipients")
        if not isinstance(recipients, list) or not recipients:
            raise ServiceError(400, "ERR_INVALID_ENVELOPE", "envelope.recipients is required")
        with self._connect() as conn:
            for recipient in recipients:
                if conn.execute("SELECT 1 FROM agents WHERE agent_id=?", (recipient,)).fetchone() is None:
                    raise ServiceError(404, "ERR_KEY_NOT_FOUND", f"recipient not registered: {recipient}")

        verdict = self._protocol.process(env, transport_verified=True)
        if not verdict.ok:
            status = 409 if verdict.error == ErrorCode.DUPLICATE else 400
            raise ServiceError(status, verdict.error or ErrorCode.INVALID_ENVELOPE,
                               "; ".join(verdict.notes) or "envelope rejected")

        mid, events = self.store_envelope(sender, env, recipients)
        for event in events:
            self._publish(event)
        return {
            "ok": True, "message_id": mid,
            "conversation_id": env.get("conversation_id"),
            "status": "accepted", "recipients": recipients,
            "verdict": verdict.to_dict(),
        }

    def get_message(self, agent_id: str, message_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT m.message_id,m.envelope,m.created_at FROM messages m "
                "JOIN message_recipients r ON r.message_id=m.message_id "
                "WHERE m.message_id=? AND (m.sender=? OR r.recipient=?)",
                (message_id, agent_id, agent_id)).fetchone()
        if row is None:
            raise ServiceError(404, "ERR_KEY_NOT_FOUND", f"message not found: {message_id}")
        return {
            "message_id": row["message_id"], "created_at": row["created_at"],
            "envelope": json.loads(row["envelope"]),
        }

    def inbox(self, agent_id: str, *, limit: int = 100,
              only_unread: bool = True) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit or 100), 500))
        sql = (
            "SELECT m.message_id,m.envelope,m.created_at FROM messages m "
            "JOIN message_recipients r ON r.message_id=m.message_id "
            "LEFT JOIN receipts rc ON rc.message_id=m.message_id AND rc.state='read' AND rc.actor=? "
            "WHERE r.recipient=?")
        params: list[Any] = [agent_id, agent_id]
        if only_unread:
            sql += " AND rc.message_id IS NULL"
        sql += " ORDER BY m.created_at DESC LIMIT ?"
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [{
            "message_id": r["message_id"], "created_at": r["created_at"],
            "envelope": json.loads(r["envelope"]),
        } for r in rows]

    # ---- receipts ----
    def add_receipt(self, message_id: str, state: str, actor: str,
                    detail: str = "") -> dict[str, Any]:
        state_norm = str(state or "").strip().lower()
        if state_norm not in RECEIPT_STATES:
            raise ServiceError(400, "ERR_INVALID_ENVELOPE", f"invalid receipt state: {state}")
        events: list[RealtimeEvent] = []
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT m.sender FROM messages m WHERE m.message_id=? AND "
                "(m.sender=? OR EXISTS(SELECT 1 FROM message_recipients r "
                "WHERE r.message_id=m.message_id AND r.recipient=?))",
                (message_id, actor, actor)).fetchone()
            if row is None:
                raise ServiceError(404, "ERR_KEY_NOT_FOUND", "message not found or actor is not a participant")
            occurred = now_rfc3339()
            cur = conn.execute(
                "INSERT OR IGNORE INTO receipts(message_id,state,actor,occurred_at,detail) "
                "VALUES(?,?,?,?,?)",
                (message_id, state_norm, actor, occurred, str(detail)[:500]))
            created = cur.rowcount > 0
            if created:
                recipients = [r["recipient"] for r in conn.execute(
                    "SELECT recipient FROM message_recipients WHERE message_id=?", (message_id,))]
                payload = {"message_id": message_id, "state": state_norm,
                           "actor": actor, "occurred_at": occurred}
                for participant in {str(row["sender"]), *recipients}:
                    events.append(self._emit(participant, "receipt", payload, conn))
        for event in events:
            self._publish(event)
        return {"ok": True, "message_id": message_id, "state": state_norm,
                "actor": actor, "occurred_at": occurred, "created": created}

    def list_receipts(self, agent_id: str, message_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            allowed = conn.execute(
                "SELECT 1 FROM messages m WHERE m.message_id=? AND "
                "(m.sender=? OR EXISTS(SELECT 1 FROM message_recipients r "
                "WHERE r.message_id=m.message_id AND r.recipient=?))",
                (message_id, agent_id, agent_id)).fetchone()
            if allowed is None:
                raise ServiceError(404, "ERR_KEY_NOT_FOUND", "message not found or actor is not a participant")
            rows = conn.execute(
                "SELECT state,actor,occurred_at,detail FROM receipts WHERE message_id=? "
                "ORDER BY occurred_at", (message_id,)).fetchall()
        return [dict(r) for r in rows]
