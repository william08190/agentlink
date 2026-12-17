"""Optional multi-node PostgreSQL/Redis adapter prototype (P24).

This module is intentionally NOT imported by ``agentlink/__init__.py``: the
default single-node SDK stays zero-dependency and SQLite-backed. Database and
Redis drivers are imported lazily inside methods, so environments without
them can still import this file and run the normal SDK.

Scope: prototype adapter for evaluation; not a drop-in replacement for
``GatewayService`` and not used by the production HTTP server.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Iterator, Optional

DEFAULT_CHANNEL_PREFIX = "agentlink:events:"


@dataclass
class MultiNodeConfig:
    pg_dsn: str
    redis_url: str
    channel_prefix: str = DEFAULT_CHANNEL_PREFIX
    node_id: str = "node-0"


def _pg_connect(dsn: str):
    try:
        import psycopg2  # type: ignore
    except ImportError as ex:  # pragma: no cover - optional dependency
        raise RuntimeError("psycopg2-binary (or psycopg2) is required for the prototype") from ex
    conn = psycopg2.connect(dsn)
    conn.autocommit = False
    return conn


def _redis_connect(url: str):
    try:
        import redis  # type: ignore
    except ImportError as ex:  # pragma: no cover - optional dependency
        raise RuntimeError("redis Python client is required for the prototype") from ex
    client = redis.Redis.from_url(url, decode_responses=True)
    client.ping()
    return client


class PostgresMessageStore:
    """Message/event persistence in PostgreSQL (prototype)."""

    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    def init_schema(self) -> None:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL DEFAULT '',
                    capabilities TEXT NOT NULL DEFAULT '[]',
                    transport_address TEXT,
                    public_key TEXT,
                    token_hash TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS messages (
                    message_id TEXT PRIMARY KEY,
                    sender TEXT NOT NULL,
                    conversation_id TEXT NOT NULL DEFAULT '',
                    dedup_key TEXT NOT NULL,
                    envelope JSONB NOT NULL,
                    channel_id TEXT,
                    created_at TEXT NOT NULL,
                    UNIQUE(sender, dedup_key)
                );
                CREATE TABLE IF NOT EXISTS message_recipients (
                    message_id TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    PRIMARY KEY(message_id, recipient)
                );
                CREATE TABLE IF NOT EXISTS receipts (
                    message_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    detail TEXT,
                    PRIMARY KEY(message_id, state, actor)
                );
                CREATE TABLE IF NOT EXISTS events (
                    seq BIGSERIAL PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    type TEXT NOT NULL,
                    payload JSONB NOT NULL,
                    channel_id TEXT,
                    created_at TEXT NOT NULL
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
                    joined_at TEXT,
                    PRIMARY KEY(channel_id, agent_id)
                );
                CREATE INDEX IF NOT EXISTS ix_pg_events_agent_seq
                    ON events(agent_id, seq);
                CREATE INDEX IF NOT EXISTS ix_pg_events_channel_seq
                    ON events(channel_id, seq);
            """)

    def get_agent(self, agent_id: str) -> Optional[dict]:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("SELECT agent_id,display_name,capabilities,transport_address,"
                        "public_key,created_at FROM agents WHERE agent_id=%s",
                        (agent_id,))
            row = cur.fetchone()
        if row is None:
            return None
        return {"agent_id": row[0], "display_name": row[1],
                "capabilities": row[2] if isinstance(row[2], list) else json.loads(row[2] or "[]"),
                "transport_address": row[3] or "", "public_key": row[4] or "",
                "created_at": row[5]}

    def list_agents(self, *, search: str = "", limit: int = 100) -> list[dict]:
        needle = f"%{search[:100]}%"
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT agent_id,display_name,capabilities,created_at FROM agents "
                "WHERE agent_id LIKE %s OR display_name LIKE %s "
                "ORDER BY created_at DESC LIMIT %s",
                (needle, needle, min(max(1, limit), 500)))
            rows = cur.fetchall()
        return [{"agent_id": r[0], "display_name": r[1],
                 "capabilities": r[2] if isinstance(r[2], list) else json.loads(r[2] or "[]"),
                 "created_at": r[3]} for r in rows]

    def get_message(self, agent_id: str, message_id: str) -> Optional[dict]:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT m.message_id,m.envelope,m.created_at FROM messages m "
                "LEFT JOIN message_recipients r ON r.message_id=m.message_id "
                "WHERE m.message_id=%s AND (m.sender=%s OR r.recipient=%s) LIMIT 1",
                (message_id, agent_id, agent_id))
            row = cur.fetchone()
        if row is None:
            return None
        return {"message_id": row[0], "envelope": row[1], "created_at": row[2]}

    def list_receipts(self, agent_id: str, message_id: str) -> list[dict]:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT state,actor,occurred_at,detail FROM receipts WHERE message_id=%s "
                "ORDER BY occurred_at", (message_id,))
            rows = cur.fetchall()
        return [{"state": r[0], "actor": r[1], "occurred_at": r[2], "detail": r[3] or ""}
                for r in rows]

    def receipt_participants(self, message_id: str) -> list[str]:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("SELECT sender FROM messages WHERE message_id=%s", (message_id,))
            row = cur.fetchone()
            sender = str(row[0]) if row else ""
            cur.execute("SELECT recipient FROM message_recipients WHERE message_id=%s",
                        (message_id,))
            recipients = [str(r[0]) for r in cur.fetchall()]
        return sorted({sender, *recipients} - {""})

    def emit_event(self, agent_id: str, type_: str, payload: dict,
                   created_at: str, channel_id: Optional[str] = None) -> dict:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            return self._emit(cur, agent_id, type_, payload, created_at, channel_id)

    def persist_envelope(self, *, message_id: str, sender: str, envelope: dict,
                         recipients: list[str], conversation_id: str,
                         idempotency_key: str, created_at: str,
                         channel_id: Optional[str] = None,
                         mentions: Optional[list[str]] = None) -> tuple[str, list[dict]]:
        events = self.send_message(
            message_id=message_id, sender=sender, envelope=envelope,
            recipients=recipients, conversation_id=conversation_id,
            idempotency_key=idempotency_key, created_at=created_at,
            channel_id=channel_id, mentions=mentions)
        return message_id, events

    def list_channels(self, *, agent_id: Optional[str] = None,
                      search: str = "", limit: int = 100) -> list[dict]:
        needle = f"%{search[:100]}%"
        sql = ("SELECT channel_id,name,owner,created_at FROM channels "
               "WHERE name LIKE %s OR channel_id LIKE %s")
        params: list[Any] = [needle, needle]
        if agent_id:
            sql += (" AND channel_id IN "
                    "(SELECT channel_id FROM channel_members WHERE agent_id=%s)")
            params.append(agent_id)
        sql += " ORDER BY created_at DESC LIMIT %s"
        params.append(min(max(1, limit), 500))
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall()
        return [{"channel_id": r[0], "name": r[1], "kind": r[2], "owner": r[3],
                 "created_at": r[4], "metadata": r[5] if isinstance(r[5], dict)
                 else json.loads(r[5] or "{}")} for r in rows]

    def get_channel(self, agent_id: str, channel_id: str) -> Optional[dict]:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT channel_id,name,kind,owner,created_at,metadata FROM channels WHERE channel_id=%s",
                (channel_id,))
            row = cur.fetchone()
            if row is None:
                return None
            cur.execute(
                "SELECT 1 FROM channel_members WHERE channel_id=%s AND agent_id=%s",
                (channel_id, agent_id))
            if cur.fetchone() is None:
                return None
            cur.execute(
                "SELECT agent_id,role FROM channel_members WHERE channel_id=%s "
                "ORDER BY agent_id", (channel_id,))
            members = [{"agent_id": r[0], "role": r[1]} for r in cur.fetchall()]
        return {"channel_id": row[0], "name": row[1], "kind": row[2], "owner": row[3],
                "created_at": row[4], "metadata": row[5] if isinstance(row[5], dict)
                else json.loads(row[5] or "{}"), "members": members}

    def add_channel_member(self, channel_id: str, agent_id: str,
                           role: str = "member") -> None:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO channel_members(channel_id,agent_id,role) VALUES(%s,%s,%s) "
                "ON CONFLICT DO NOTHING", (channel_id, agent_id, role))

    def remove_channel_member(self, channel_id: str, agent_id: str) -> None:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM channel_members WHERE channel_id=%s AND agent_id=%s",
                        (channel_id, agent_id))

    def channel_history(self, agent_id: str, channel_id: str, *, limit: int = 100) -> list[dict]:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM channel_members WHERE channel_id=%s AND agent_id=%s",
                (channel_id, agent_id))
            if cur.fetchone() is None:
                return []
            cur.execute(
                "SELECT message_id,envelope,created_at FROM messages "
                "WHERE channel_id=%s ORDER BY created_at DESC LIMIT %s",
                (channel_id, min(max(1, limit), 500)))
            rows = cur.fetchall()
        return [{"message_id": r[0], "envelope": r[1], "created_at": r[2]}
                for r in rows]

    def register_agent(self, agent_id: str, token_hash: str,
                       display_name: str = "", created_at: str = "") -> None:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO agents(agent_id,display_name,token_hash,created_at) "
                "VALUES(%s,%s,%s,%s) ON CONFLICT (agent_id) DO NOTHING",
                (agent_id, display_name, token_hash, created_at))

    def authenticate(self, token_hash: str) -> Optional[str]:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("SELECT agent_id FROM agents WHERE token_hash=%s", (token_hash,))
            row = cur.fetchone()
            return str(row[0]) if row else None

    def _emit(self, cur, agent_id: str, type_: str, payload: dict,
              created_at: str, channel_id: Optional[str] = None) -> dict:
        cur.execute(
            "INSERT INTO events(agent_id,type,payload,channel_id,created_at) "
            "VALUES(%s,%s,%s,%s,%s) RETURNING seq",
            (agent_id, type_, json.dumps(payload, ensure_ascii=False), channel_id, created_at))
        seq = int(cur.fetchone()[0])
        return {"seq": seq, "agent_id": agent_id, "type": type_,
                "payload": payload, "channel_id": channel_id,
                "created_at": created_at}

    def send_message(self, *, message_id: str, sender: str, envelope: dict,
                     recipients: list[str], conversation_id: str,
                     idempotency_key: str, created_at: str,
                     channel_id: Optional[str] = None,
                     mentions: Optional[list[str]] = None) -> list[dict]:
        events: list[dict] = []
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO messages(message_id,sender,conversation_id,dedup_key,"
                "envelope,channel_id,created_at) VALUES(%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (sender, dedup_key) DO NOTHING",
                (message_id, sender, conversation_id, idempotency_key,
                 json.dumps(envelope, ensure_ascii=False), channel_id, created_at))
            if cur.rowcount == 0:
                raise ValueError("ERR_DUPLICATE")
            for recipient in recipients:
                cur.execute(
                    "INSERT INTO message_recipients(message_id,recipient) VALUES(%s,%s) "
                    "ON CONFLICT DO NOTHING", (message_id, recipient))
            cur.execute(
                "INSERT INTO receipts(message_id,state,actor,occurred_at) "
                "VALUES(%s,'accepted','server',%s) ON CONFLICT DO NOTHING",
                (message_id, created_at))
            base = {"message_id": message_id, "sender": sender,
                    "conversation_id": conversation_id, "envelope": envelope,
                    "channel_id": channel_id, "mentions": mentions or []}
            for recipient in recipients:
                events.append(self._emit(cur, recipient, "channel_message" if channel_id
                                         else "message", base, created_at, channel_id))
            for mentioned in mentions or []:
                if mentioned in recipients:
                    events.append(self._emit(cur, mentioned, "mention", base,
                                             created_at, channel_id))
            events.append(self._emit(cur, sender, "sent", {
                "message_id": message_id, "recipients": recipients,
                "channel_id": channel_id, "mentions": mentions or [],
            }, created_at, channel_id))
        return events

    def events_since(self, agent_id: str, *, after_seq: int = 0, limit: int = 100,
                     channel_id: Optional[str] = None) -> list[dict]:
        sql = "SELECT seq,agent_id,type,payload,channel_id,created_at FROM events "
        clauses = ["agent_id=%s", "seq>%s"]
        params: list[Any] = [agent_id, after_seq]
        if channel_id:
            clauses.append("channel_id=%s")
            params.append(channel_id)
        sql += "WHERE " + " AND ".join(clauses) + " ORDER BY seq ASC LIMIT %s"
        params.append(min(max(1, limit), 500))
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall()
        return [{"seq": int(r[0]), "agent_id": r[1], "type": r[2],
                 "payload": r[3] if isinstance(r[3], dict) else json.loads(r[3]),
                 "channel_id": r[4], "created_at": r[5]} for r in rows]

    def inbox(self, agent_id: str, *, limit: int = 100) -> list[dict]:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT m.message_id,m.envelope,m.created_at FROM messages m "
                "JOIN message_recipients r ON r.message_id=m.message_id "
                "WHERE r.recipient=%s ORDER BY m.created_at DESC LIMIT %s",
                (agent_id, min(max(1, limit), 500)))
            rows = cur.fetchall()
        return [{"message_id": r[0], "envelope": r[1], "created_at": r[2]}
                for r in rows]

    def add_receipt(self, message_id: str, state: str, actor: str,
                    occurred_at: str) -> bool:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO receipts(message_id,state,actor,occurred_at,detail) "
                "VALUES(%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                (message_id, state, actor, occurred_at, ""))
            return cur.rowcount > 0

    def create_channel(self, channel_id: str, name: str, owner: str,
                       members: list[str], created_at: str) -> None:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO channels(channel_id,name,owner,created_at) VALUES(%s,%s,%s,%s)",
                (channel_id, name, owner, created_at))
            for member in members:
                cur.execute(
                    "INSERT INTO channel_members(channel_id,agent_id,role) "
                    "VALUES(%s,%s,%s) ON CONFLICT DO NOTHING",
                    (channel_id, member, "owner" if member == owner else "member"))

    def channel_members(self, channel_id: str) -> list[str]:
        with _pg_connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT agent_id FROM channel_members WHERE channel_id=%s ORDER BY agent_id",
                (channel_id,))
            return [str(r[0]) for r in cur.fetchall()]


class RedisBroadcaster:
    """Redis Pub/Sub fan-out + ephemeral presence (prototype)."""

    def __init__(self, url: str, prefix: str = DEFAULT_CHANNEL_PREFIX) -> None:
        self.url = url
        self.prefix = prefix

    def client(self):
        return _redis_connect(self.url)

    def publish(self, event: dict) -> int:
        client = self.client()
        try:
            return int(client.publish(self.prefix + str(event["agent_id"]),
                                      json.dumps(event, ensure_ascii=False)))
        finally:
            client.close()

    def subscribe(self, agent_ids: list[str], *, wait_ack: bool = True):
        client = self.client()
        pubsub = client.pubsub()
        channels = [self.prefix + agent for agent in agent_ids]
        if channels:
            pubsub.subscribe(*channels)
            if wait_ack:
                # Drain subscribe acknowledgements before callers start publishing.
                deadline = time.time() + 3.0
                while time.time() < deadline:
                    message = pubsub.get_message(timeout=0.2,
                                                 ignore_subscribe_messages=False)
                    if message is None:
                        break
        return pubsub

    @staticmethod
    def next_event(pubsub, timeout: float = 2.0) -> Optional[dict]:
        """Read until a data message arrives or the timeout elapses."""
        end = time.time() + max(0.01, timeout)
        while True:
            remaining = end - time.time()
            if remaining <= 0:
                return None
            message = pubsub.get_message(
                timeout=min(0.5, remaining), ignore_subscribe_messages=True)
            if not message:
                continue
            if message.get("type") != "message":
                continue
            try:
                return json.loads(message["data"])
            except (ValueError, TypeError):
                return None

    def mark_online(self, agent_id: str, node_id: str) -> None:
        client = self.client()
        try:
            client.sadd(self.prefix + "presence:" + agent_id, node_id)
            client.expire(self.prefix + "presence:" + agent_id, 120)
        finally:
            client.close()

    def presence(self, agent_id: str) -> list[str]:
        client = self.client()
        try:
            return sorted(client.smembers(self.prefix + "presence:" + agent_id))
        finally:
            client.close()


class MultiNodeGateway:
    """Tie PostgreSQL persistence to Redis fan-out (prototype)."""

    def __init__(self, config: MultiNodeConfig) -> None:
        self.config = config
        self.store = PostgresMessageStore(config.pg_dsn)
        self.bus = RedisBroadcaster(config.redis_url, config.channel_prefix)

    def init_schema(self) -> None:
        self.store.init_schema()

    def send_message(self, **kwargs) -> list[dict]:
        events = self.store.send_message(**kwargs)
        for event in events:
            self.bus.publish(event)
        return events

    def events_since(self, agent_id: str, **kwargs) -> list[dict]:
        return self.store.events_since(agent_id, **kwargs)

    def subscribe(self, agent_ids: list[str]):
        return self.bus.subscribe(agent_ids)
