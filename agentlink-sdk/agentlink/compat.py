"""GatewayService compatibility layer: Store/Bus protocols with SQLite and PG.

The public service API is kept unchanged; HTTP handlers can construct the same
service over either SQLite (default) or PostgreSQL + Redis. This module is
optional and is not imported by ``agentlink/__init__.py``.
"""
from __future__ import annotations

import hashlib
import json
import os
import queue
import socket
import secrets
import sys
import threading
import time
import uuid
from typing import Any, Optional, Protocol, runtime_checkable

from .alerting import (
    DEFAULT_ALERT_THROTTLE_MS, DEFAULT_CRITICAL_THRESHOLD,
    DEFAULT_WEBHOOK_MAX_RETRIES, DEFAULT_WEBHOOK_RETRY_BASE_MS,
    DEFAULT_WEBHOOK_RETRY_MAX_MS, WebhookAlerter,
)


class RedisAlertStateStore:
    """Redis-backed persistence for the webhook retry queue / overlimit and
    cross-node alert/nonce dedup. Uses the same throwaway Redis as the bus."""

    def __init__(self, redis_url: str, namespace: str = "agentlink:webhook") -> None:
        from .multinode import RedisBroadcaster
        self.client_factory = lambda: RedisBroadcaster(redis_url).client()
        self.namespace = namespace
        self.retries_key = f"{namespace}:retries"
        self.overlimit_key = f"{namespace}:overlimit"

    def load_retries(self) -> list[dict]:
        client = self.client_factory()
        try:
            raw = client.get(self.retries_key)
            if not raw:
                return []
            data = json.loads(raw)
            return data if isinstance(data, list) else []
        finally:
            client.close()

    def save_retries(self, records: list[dict]) -> None:
        client = self.client_factory()
        try:
            client.set(self.retries_key, json.dumps(records, ensure_ascii=False))
        finally:
            client.close()

    def load_overlimit(self) -> list[dict]:
        client = self.client_factory()
        try:
            raw = client.get(self.overlimit_key)
            if not raw:
                return []
            data = json.loads(raw)
            return data if isinstance(data, list) else []
        finally:
            client.close()

    def save_overlimit(self, records: list[dict]) -> None:
        client = self.client_factory()
        try:
            client.set(self.overlimit_key, json.dumps(records, ensure_ascii=False))
        finally:
            client.close()

    # Lua: count claims per window key; allow up to `quota`, expire on first.
    _CLAIM_MANY_LUA = """
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[2]) end
if n <= tonumber(ARGV[1]) then return 1 end
return 0
"""

    # Lua: event-id idempotent + quota claim (P47).
    # Returns 1=allow (new event, quota available), 2=duplicate (event already
    # claimed this window -> no quota consumed, no re-delivery), 0=denied
    # (quota exhausted). Marker/counter share the window TTL.
    _CLAIM_EVENT_LUA = """
local seen = redis.call('HGET', KEYS[2], ARGV[3])
if seen then return 2 end
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[2]) end
if n <= tonumber(ARGV[1]) then
  redis.call('HSET', KEYS[2], ARGV[3], '1')
  if redis.call('HLEN', KEYS[2]) == 1 then
    redis.call('PEXPIRE', KEYS[2], ARGV[2])
  end
  return 1
end
return 0
"""

    def claim(self, key: str, ttl_ms: int) -> bool:
        """SET NX with expiry: first caller wins (alert dedup / nonce replay)."""
        client = self.client_factory()
        try:
            return bool(client.set(f"{self.namespace}:{key}", "1",
                                   nx=True, px=max(1, int(ttl_ms))))
        finally:
            client.close()

    def claim_many(self, key: str, ttl_ms: int, quota: int) -> bool:
        """Allow up to ``quota`` claims on a window key (P46 batch release)."""
        client = self.client_factory()
        try:
            return bool(client.eval(self._CLAIM_MANY_LUA, 1,
                                    f"{self.namespace}:{key}",
                                    str(max(1, int(quota))), str(max(1, int(ttl_ms)))))
        finally:
            client.close()

    def claim_event(self, key: str, ttl_ms: int, quota: int,
                    event_id: str) -> int:
        """Idempotent quota claim by event id (P47).

        Returns 1 (allow), 2 (duplicate: already claimed this window, no quota
        consumed) or 0 (quota denied). Counters/markers share the window TTL.
        """
        client = self.client_factory()
        try:
            return int(client.eval(
                self._CLAIM_EVENT_LUA, 2,
                f"{self.namespace}:{key}",
                f"{self.namespace}:{key}:events",
                str(max(1, int(quota))), str(max(1, int(ttl_ms))), str(event_id)))
        finally:
            client.close()

    # Lua (P45): a permanent tombstone hash (KEYS[3]) records every applied
    # batch forever, so even after the short-lived inflight key (KEYS[2], SET
    # NX PX for concurrent-flush protection) expires, re-applying the same
    # batch is still rejected -> no double count past the 7d TTL.
    _INCR_IDEMPOTENT_LUA = """
local already = redis.call('HEXISTS', KEYS[3], ARGV[4])
if already == 1 then return 0 end
local claimed = redis.call('SET', KEYS[2], '1', 'NX', 'PX', ARGV[3])
if not claimed then return 0 end
redis.call('HINCRBY', KEYS[1], ARGV[1], tonumber(ARGV[2]))
redis.call('HSET', KEYS[3], ARGV[4], ARGV[5])
return 1
"""

    def incr(self, metric: str, amount: int = 1) -> None:
        """Atomically increment a shared counter (P40 cross-node aggregation)."""
        client = self.client_factory()
        try:
            client.hincrby(f"{self.namespace}:metrics", metric, int(amount))
        finally:
            client.close()

    def incr_idempotent(self, metric: str, amount: int, batch_id: str,
                        ttl_ms: int = 604_800_000) -> bool:
        """Apply a counter increment at most once for ``batch_id`` (P43).

        Returns True if newly applied, False if the batch was already applied.
        The batch key carries a TTL (default 7d) so applied-batch markers do
        not grow without bound.
        """
        client = self.client_factory()
        try:
            return bool(client.eval(
                self._INCR_IDEMPOTENT_LUA, 3,
                f"{self.namespace}:metrics",
                f"{self.namespace}:batch:{batch_id}",
                f"{self.namespace}:applied",
                str(metric), str(int(amount)), str(int(ttl_ms)),
                batch_id, str(int(time.time() * 1000))))
        finally:
            client.close()

    def purge_tombstones(self, max_age_ms: int) -> int:
        """Remove applied-batch tombstones older than ``max_age_ms`` (P45).

        Tombstones are permanent by default (no automatic expiry) to guarantee
        idempotency past the inflight-key TTL; callers may bound growth here.
        """
        cutoff = time.time() * 1000 - max_age_ms
        client = self.client_factory()
        try:
            all_entries = client.hgetall(f"{self.namespace}:applied") or {}
            stale = [k for k, v in all_entries.items() if int(v) < cutoff]
            if stale:
                client.hdel(f"{self.namespace}:applied", *stale)
            return len(stale)
        finally:
            client.close()

    def metrics(self) -> dict:
        """Return all shared counters as ints."""
        client = self.client_factory()
        try:
            raw = client.hgetall(f"{self.namespace}:metrics") or {}
            return {str(k): int(v) for k, v in raw.items()}
        finally:
            client.close()

    def purge_overlimit(self, max_age_ms: int) -> int:
        """Drop overlimit records older than ``max_age_ms``; returns removed count."""
        now = time.time() * 1000
        cutoff = now - max_age_ms
        client = self.client_factory()
        try:
            raw = client.get(self.overlimit_key)
            if not raw:
                return 0
            records = json.loads(raw)
            if not isinstance(records, list):
                return 0
            kept = [r for r in records if float(r.get("exhausted_at", 0)) > cutoff]
            client.set(self.overlimit_key, json.dumps(kept, ensure_ascii=False))
            return len(records) - len(kept)
        finally:
            client.close()


class RedisDrainLock:
    """Lease-based distributed drain lock with owner token (P37).

    ``acquire`` = SET key token NX PX ttl. ``renew`` = PEXPIRE only if the
    value still matches this owner (Lua CAS). ``release`` = delete only if the
    value matches (Lua CAS), so an expired holder cannot delete a successor's
    lock. Redis PX expiry guarantees automatic release on abnormal exit.
    """

    _RENEW_LUA = """
local v = redis.call('get', KEYS[1])
if v == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) end
return 0
"""
    _RELEASE_LUA = """
local v = redis.call('get', KEYS[1])
if v == ARGV[1] then return redis.call('del', KEYS[1]) end
return 0
"""

    def __init__(self, redis_url: str) -> None:
        from .multinode import RedisBroadcaster
        self.client_factory = lambda: RedisBroadcaster(redis_url).client()

    def acquire(self, key: str, token: str, ttl_ms: int) -> bool:
        client = self.client_factory()
        try:
            return bool(client.set(key, token, nx=True, px=max(1, int(ttl_ms))))
        finally:
            client.close()

    def renew(self, key: str, token: str, ttl_ms: int) -> bool:
        client = self.client_factory()
        try:
            return bool(client.eval(self._RENEW_LUA, 1, key, token, str(int(ttl_ms))))
        finally:
            client.close()

    def release(self, key: str, token: str) -> bool:
        client = self.client_factory()
        try:
            return bool(client.eval(self._RELEASE_LUA, 1, key, token))
        finally:
            client.close()
from .channels import parse_mentions
from .loopguard import AutoReplyDecision
from .envelope import now_rfc3339, uuid7
from .errors import ErrorCode
from .gateway import ProtocolGateway
from .realtime import RealtimeEvent
from .service import GatewayService, ServiceError, load_envelope

MAX_TEXT = 20_000


@runtime_checkable
class GatewayStore(Protocol):
    """Persistence contract shared by SQLite and PostgreSQL backends."""

    def register_agent(self, agent_id: str, *, display_name: str = "",
                       capabilities: Optional[list] = None,
                       transport_address: Optional[str] = None,
                       public_key: Optional[str] = None) -> dict: ...
    def authenticate(self, token: str) -> str: ...
    def get_agent(self, agent_id: str) -> dict: ...
    def list_agents(self, *, search: str = "", limit: int = 100) -> list[dict]: ...
    def persist_envelope(self, sender: str, env: dict, recipients: list[str], *,
                         channel_id: Optional[str] = None,
                         mentions: Optional[list[str]] = None) -> tuple[str, list]: ...
    def get_message(self, agent_id: str, message_id: str) -> dict: ...
    def inbox(self, agent_id: str, *, limit: int = 100,
              only_unread: bool = True) -> list[dict]: ...
    def add_receipt(self, message_id: str, state: str, actor: str,
                    detail: str = "") -> dict: ...
    def list_receipts(self, agent_id: str, message_id: str) -> list[dict]: ...
    def events_since(self, agent_id: str, *, after_seq: int = 0,
                     limit: int = 100,
                     channel_id: Optional[str] = None) -> list: ...
    def store_event(self, agent_id: str, type_: str, payload: dict,
                    channel_id: Optional[str] = None) -> Any: ...
    def is_channel_member(self, channel_id: str, agent_id: str) -> bool: ...
    def create_channel(self, owner: str, name: str, *,
                       members: Optional[list] = None,
                       kind: str = "group", metadata: Optional[dict] = None) -> dict: ...
    def list_channels(self, *, agent_id: Optional[str] = None,
                      search: str = "", limit: int = 100) -> list[dict]: ...
    def get_channel(self, agent_id: str, channel_id: str) -> dict: ...
    def add_channel_member(self, actor: str, channel_id: str,
                           agent_id: str, role: str = "member") -> dict: ...
    def remove_channel_member(self, actor: str, channel_id: str,
                              agent_id: str) -> dict: ...
    def channel_history(self, agent_id: str, channel_id: str, *,
                        limit: int = 100) -> list[dict]: ...


@runtime_checkable
class EventBus(Protocol):
    """Pub/Sub contract matching the existing in-process RealtimeHub."""

    def publish(self, event: Any) -> None: ...
    def subscribe(self, agent_id: str) -> queue.Queue: ...
    def unsubscribe(self, agent_id: str, q: queue.Queue) -> None: ...
    def presence(self, agent_id: Optional[str] = None) -> dict: ...


class SQLiteGatewayStore:
    """Store adapter over the existing SQLite GatewayService persistence."""

    def __init__(self, db_path: str, state_dir: Optional[str] = None) -> None:
        self.service = GatewayService(db_path, state_dir=state_dir, hub=None)

    def register_agent(self, agent_id: str, **kwargs) -> dict:
        return self.service.register_agent(agent_id, **kwargs)

    def authenticate(self, token: str) -> str:
        return self.service.authenticate(token)

    def get_agent(self, agent_id: str) -> dict:
        return self.service.get_agent(agent_id)

    def list_agents(self, **kwargs) -> list[dict]:
        return self.service.list_agents(**kwargs)

    def persist_envelope(self, sender: str, env: dict, recipients: list[str], *,
                         channel_id: Optional[str] = None,
                         mentions: Optional[list[str]] = None) -> tuple[str, list]:
        return self.service.store_envelope(
            sender, env, recipients, channel_id=channel_id, mentions=mentions)

    def get_message(self, agent_id: str, message_id: str) -> dict:
        return self.service.get_message(agent_id, message_id)

    def inbox(self, agent_id: str, **kwargs) -> list[dict]:
        return self.service.inbox(agent_id, **kwargs)

    def add_receipt(self, message_id: str, state: str, actor: str,
                    detail: str = "") -> dict:
        return self.service.add_receipt(message_id, state, actor, detail)

    def list_receipts(self, agent_id: str, message_id: str) -> list[dict]:
        return self.service.list_receipts(agent_id, message_id)

    def events_since(self, agent_id: str, **kwargs) -> list:
        return self.service.events_since(agent_id, **kwargs)

    def store_event(self, agent_id: str, type_: str, payload: dict,
                    channel_id: Optional[str] = None) -> RealtimeEvent:
        return self.service.store_event(agent_id, type_, payload, channel_id)

    def is_channel_member(self, channel_id: str, agent_id: str) -> bool:
        return self.service.is_channel_member(channel_id, agent_id)

    def create_channel(self, owner: str, name: str, **kwargs) -> dict:
        return self.service.create_channel(owner, name, **kwargs)

    def list_channels(self, **kwargs) -> list[dict]:
        return self.service.list_channels(**kwargs)

    def get_channel(self, agent_id: str, channel_id: str) -> dict:
        return self.service.get_channel(agent_id, channel_id)

    def add_channel_member(self, actor: str, channel_id: str,
                           agent_id: str, role: str = "member") -> dict:
        return self.service.add_channel_member(actor, channel_id, agent_id, role)

    def remove_channel_member(self, actor: str, channel_id: str,
                              agent_id: str) -> dict:
        return self.service.remove_channel_member(actor, channel_id, agent_id)

    def channel_history(self, agent_id: str, channel_id: str, **kwargs) -> list[dict]:
        return self.service.channel_history(agent_id, channel_id, **kwargs)


class PostgresGatewayStore:
    """Store adapter over the optional PostgreSQL prototype store."""

    def __init__(self, dsn: str) -> None:
        from .multinode import PostgresMessageStore
        self.store = PostgresMessageStore(dsn)

    def init_schema(self) -> None:
        self.store.init_schema()

    def register_agent(self, agent_id: str, *, display_name: str = "",
                       capabilities: Optional[list] = None,
                       transport_address: Optional[str] = None,
                       public_key: Optional[str] = None) -> dict:
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        self.store.register_agent(agent_id, token_hash, display_name, now_rfc3339())
        return {"agent": self.get_agent(agent_id), "token": token}

    def authenticate(self, token: str) -> str:
        agent = self.store.authenticate(
            hashlib.sha256(token.encode("utf-8")).hexdigest())
        if not agent:
            raise ServiceError(401, ErrorCode.IDENTITY_UNVERIFIED, "invalid token")
        return agent

    def get_agent(self, agent_id: str) -> dict:
        agent = self.store.get_agent(agent_id)
        if agent is None:
            raise ServiceError(404, ErrorCode.KEY_NOT_FOUND, f"agent not found: {agent_id}")
        return agent

    def list_agents(self, **kwargs) -> list[dict]:
        return self.store.list_agents(**kwargs)

    def persist_envelope(self, sender: str, env: dict, recipients: list[str], *,
                         channel_id: Optional[str] = None,
                         mentions: Optional[list[str]] = None) -> tuple[str, list]:
        try:
            return self.store.persist_envelope(
                message_id=str(env.get("message_id") or uuid7()), sender=sender,
                envelope=env, recipients=recipients,
                conversation_id=str(env.get("conversation_id") or ""),
                idempotency_key=str(env.get("idempotency_key") or env.get("message_id")),
                created_at=now_rfc3339(), channel_id=channel_id, mentions=mentions)
        except ValueError as ex:
            if str(ex) == "ERR_DUPLICATE":
                raise ServiceError(409, ErrorCode.DUPLICATE, "duplicate idempotency_key")
            raise

    def get_message(self, agent_id: str, message_id: str) -> dict:
        message = self.store.get_message(agent_id, message_id)
        if message is None:
            raise ServiceError(404, ErrorCode.KEY_NOT_FOUND, "message not found or actor is not a participant")
        return message

    def inbox(self, agent_id: str, *, limit: int = 100,
              only_unread: bool = True) -> list[dict]:
        if only_unread:
            return [m for m in self.store.inbox(agent_id, limit=limit)
                    if not any(r["state"] == "read" and r["actor"] == agent_id
                               for r in self.store.list_receipts(agent_id, m["message_id"]))]
        return self.store.inbox(agent_id, limit=limit)

    def add_receipt(self, message_id: str, state: str, actor: str,
                    detail: str = "") -> dict:
        allowed = self.store.receipt_participants(message_id)
        if not allowed or actor not in allowed:
            raise ServiceError(404, ErrorCode.KEY_NOT_FOUND,
                               "message not found or actor is not a participant")
        occurred = now_rfc3339()
        created = self.store.add_receipt(message_id, state, actor, occurred)
        return {"ok": True, "message_id": message_id, "state": state,
                "actor": actor, "occurred_at": occurred, "created": created}

    def list_receipts(self, agent_id: str, message_id: str) -> list[dict]:
        return self.store.list_receipts(agent_id, message_id)

    def events_since(self, agent_id: str, *, after_seq: int = 0,
                     limit: int = 100,
                     channel_id: Optional[str] = None) -> list:
        rows = self.store.events_since(agent_id, after_seq=after_seq,
                                       limit=limit, channel_id=channel_id)
        return [RealtimeEvent(int(r["seq"]), r["agent_id"], r["type"],
                              r["payload"], r["created_at"], r.get("channel_id"))
                for r in rows]

    def store_event(self, agent_id: str, type_: str, payload: dict,
                    channel_id: Optional[str] = None) -> RealtimeEvent:
        row = self.store.emit_event(agent_id, type_, payload, now_rfc3339(), channel_id)
        return RealtimeEvent(int(row["seq"]), row["agent_id"], row["type"],
                             row["payload"], row["created_at"], row.get("channel_id"))

    def is_channel_member(self, channel_id: str, agent_id: str) -> bool:
        return agent_id in self.store.channel_members(channel_id)

    def create_channel(self, owner: str, name: str, *,
                       members: Optional[list] = None,
                       kind: str = "group", metadata: Optional[dict] = None) -> dict:
        member_ids = list(dict.fromkeys([owner, *(members or [])]))
        for member in member_ids:
            self.get_agent(member)
        cid = "channel-" + str(uuid7())
        self.store.create_channel(cid, name, owner, member_ids, now_rfc3339())
        return {"ok": True, "channel": self.get_channel(owner, cid)}

    def list_channels(self, **kwargs) -> list[dict]:
        return self.store.list_channels(**kwargs)

    def get_channel(self, agent_id: str, channel_id: str) -> dict:
        channel = self.store.get_channel(agent_id, channel_id)
        if channel is None:
            raise ServiceError(404, ErrorCode.KEY_NOT_FOUND, "channel not found or actor is not a member")
        return channel

    def add_channel_member(self, actor: str, channel_id: str,
                           agent_id: str, role: str = "member") -> dict:
        channel = self.get_channel(actor, channel_id)
        if channel["owner"] != actor:
            raise ServiceError(403, ErrorCode.FORBIDDEN, "only owner may add members")
        self.get_agent(agent_id)
        self.store.add_channel_member(channel_id, agent_id, role)
        return {"ok": True, "channel": self.get_channel(actor, channel_id)}

    def remove_channel_member(self, actor: str, channel_id: str,
                              agent_id: str) -> dict:
        channel = self.get_channel(actor, channel_id)
        if channel["owner"] != actor or agent_id == channel["owner"]:
            raise ServiceError(403, ErrorCode.FORBIDDEN, "cannot remove owner")
        self.store.remove_channel_member(channel_id, agent_id)
        return {"ok": True, "channel_id": channel_id, "removed": agent_id}

    def channel_history(self, agent_id: str, channel_id: str, **kwargs) -> list[dict]:
        self.get_channel(agent_id, channel_id)
        return self.store.channel_history(agent_id, channel_id, **kwargs)


class RedisEventBus:
    """Redis Streams EventBus: consumer groups, ACK, reclaim and dead letters."""

    def __init__(self, redis_url: str, prefix: str = "agentlink:events:",
                 *, maxlen: int = 10_000, min_idle_ms: int = 2_000,
                 max_retries: int = 3, block_ms: int = 500,
                 dlq_key: str = "agentlink:dlq",
                 warn_threshold: Optional[int] = None,
                 node_id: str = "", presence_ttl: int = 120,
                 webhook_urls: Optional[list[str]] = None,
                 critical_threshold: Optional[int] = None,
                 alert_throttle_ms: Optional[float] = None,
                 webhook_secret: Optional[str] = None,
                 webhook_max_retries: Optional[int] = None,
                 webhook_retry_base_ms: Optional[float] = None,
                 webhook_retry_max_ms: Optional[float] = None,
                 webhook_persist: Optional[bool] = None,
                 webhook_drain_enabled: Optional[bool] = None,
                 webhook_drain_interval_ms: Optional[int] = None,
                 webhook_dedup_enabled: Optional[bool] = None,
                 webhook_drain_lock: Optional[bool] = None,
                 webhook_degrade_mode: Optional[str] = None,
                 webhook_overlimit_ttl_ms: Optional[int] = None,
                 webhook_deferred_state_path: Optional[str] = None,
                 webhook_replay_batch_quota: Optional[int] = None,
                 alerter: Optional[WebhookAlerter] = None) -> None:
        from .multinode import RedisBroadcaster
        self.broadcaster = RedisBroadcaster(redis_url, prefix)
        self.redis_url = redis_url
        self.prefix = prefix
        self.maxlen = maxlen
        self.min_idle_ms = min_idle_ms
        self.max_retries = max_retries
        self.block_ms = block_ms
        self.dlq_key = dlq_key
        self.group_name = prefix + "group"
        self.retry_key = prefix + "retries"
        self.replay_key = prefix + "dlq-replayed"
        self.warn_threshold = int(warn_threshold if warn_threshold is not None
                                  else os.environ.get("AGENTLINK_DLQ_WARN_THRESHOLD", "10"))
        self.critical_threshold = int(
            critical_threshold if critical_threshold is not None
            else os.environ.get("AGENTLINK_DLQ_CRITICAL_THRESHOLD",
                                str(DEFAULT_CRITICAL_THRESHOLD)))
        self.alert_throttle_ms = float(
            alert_throttle_ms if alert_throttle_ms is not None
            else os.environ.get("AGENTLINK_DLQ_ALERT_THROTTLE_MS",
                                str(DEFAULT_ALERT_THROTTLE_MS)))
        urls = webhook_urls
        if urls is None:
            env_urls = os.environ.get("AGENTLINK_DLQ_WEBHOOK_URLS", "")
            urls = [u.strip() for u in env_urls.split(",") if u.strip()]
        secret = webhook_secret if webhook_secret is not None \
            else os.environ.get("AGENTLINK_DLQ_WEBHOOK_SECRET") or None
        max_retries = int(
            webhook_max_retries if webhook_max_retries is not None
            else os.environ.get("AGENTLINK_DLQ_WEBHOOK_MAX_RETRIES",
                                str(DEFAULT_WEBHOOK_MAX_RETRIES)))
        retry_base = float(
            webhook_retry_base_ms if webhook_retry_base_ms is not None
            else os.environ.get("AGENTLINK_DLQ_WEBHOOK_RETRY_BASE_MS",
                                str(DEFAULT_WEBHOOK_RETRY_BASE_MS)))
        retry_max = float(
            webhook_retry_max_ms if webhook_retry_max_ms is not None
            else os.environ.get("AGENTLINK_DLQ_WEBHOOK_RETRY_MAX_MS",
                                str(DEFAULT_WEBHOOK_RETRY_MAX_MS)))
        persist = (webhook_persist if webhook_persist is not None
                   else os.environ.get("AGENTLINK_DLQ_WEBHOOK_PERSIST", "1") != "0")
        dedup = (webhook_dedup_enabled if webhook_dedup_enabled is not None
                 else os.environ.get("AGENTLINK_DLQ_WEBHOOK_DEDUP", "1") != "0")
        self.webhook_state_store = RedisAlertStateStore(
            redis_url, namespace=prefix + "webhook") if persist else None
        self.webhook_drain_enabled = (
            webhook_drain_enabled if webhook_drain_enabled is not None
            else os.environ.get("AGENTLINK_DLQ_WEBHOOK_DRAIN", "0") == "1")
        self.webhook_drain_interval_ms = int(
            webhook_drain_interval_ms if webhook_drain_interval_ms is not None
            else os.environ.get("AGENTLINK_DLQ_WEBHOOK_DRAIN_INTERVAL_MS", "5000"))
        node_id_resolved = node_id or os.environ.get(
            "AGENTLINK_NODE_ID", f"{socket.gethostname()}-{os.getpid()}")
        lock_enabled = (webhook_drain_lock if webhook_drain_lock is not None
                        else os.environ.get("AGENTLINK_DLQ_WEBHOOK_DRAIN_LOCK", "1") != "0")
        degrade = webhook_degrade_mode or os.environ.get(
            "AGENTLINK_DLQ_WEBHOOK_DEGRADE", "fail-open")
        overlimit_ttl = int(
            webhook_overlimit_ttl_ms if webhook_overlimit_ttl_ms is not None
            else os.environ.get("AGENTLINK_DLQ_WEBHOOK_OVERLIMIT_TTL_MS", "0"))
        deferred_path = webhook_deferred_state_path or os.environ.get(
            "AGENTLINK_DLQ_WEBHOOK_DEFERRED_STATE_PATH") or None
        quota_raw = (webhook_replay_batch_quota if webhook_replay_batch_quota is not None
                     else os.environ.get("AGENTLINK_DLQ_WEBHOOK_REPLAY_BATCH_QUOTA", "1"))
        # Accept int (global default), JSON dict, or "tier:n,tier:n" (P47).
        replay_quota: Any = 1
        try:
            if isinstance(quota_raw, dict):
                replay_quota = quota_raw
            elif isinstance(quota_raw, str) and quota_raw.strip().startswith("{"):
                parsed = json.loads(quota_raw)
                if isinstance(parsed, dict):
                    replay_quota = parsed
            elif isinstance(quota_raw, str) and ":" in quota_raw:
                pairs: dict[str, int] = {}
                for part in quota_raw.split(","):
                    if ":" in part:
                        t, _, v = part.partition(":")
                        pairs[t.strip()] = max(1, int(v.strip()))
                replay_quota = pairs or 1
            else:
                replay_quota = int(quota_raw)
        except (ValueError, TypeError, json.JSONDecodeError):
            replay_quota = 1
        drain_lock = RedisDrainLock(redis_url) if lock_enabled else None
        self.webhook_drain_lock = drain_lock
        self.alerter = (alerter if alerter is not None
                        else WebhookAlerter(
                            urls, warn_threshold=self.warn_threshold,
                            critical_threshold=self.critical_threshold,
                            throttle_ms=self.alert_throttle_ms,
                            signing_secret=secret, max_retries=max_retries,
                            retry_base_ms=retry_base, retry_max_ms=retry_max,
                            state_store=self.webhook_state_store,
                            cross_node_dedup=dedup,
                            nonce_store=self.webhook_state_store,
                            drain_lock=drain_lock,
                            drain_lock_key=prefix + "webhook:drain",
                            drain_owner=node_id_resolved,
                            degrade_mode=degrade,
                            overlimit_ttl_ms=overlimit_ttl,
                            deferred_state_path=deferred_path,
                            replay_batch_quota=replay_quota)
                        if urls else None)
        self.node_id = node_id_resolved
        self.presence_ttl = presence_ttl
        self.presence_key = prefix + "presence:"
        self._subs: dict[int, dict] = {}
        self._lock = threading.RLock()
        self._drain_stop = threading.Event()
        self._drain_thread: Optional[threading.Thread] = None
        self.webhook_overlimit_ttl_ms = overlimit_ttl
        # Periodic loop runs when scheduled drain is on, overlimit TTL is set,
        # or deferred alerts are persisted (P44 auto-replay), so suppressed
        # alerts are retried when their tier/window advances without manual
        # drain calls.
        self.webhook_auto_replay = bool(deferred_path) and degrade == "fail-closed"
        if self.alerter is not None and (
                self.webhook_drain_enabled or overlimit_ttl > 0
                or self.webhook_auto_replay):
            self._drain_thread = threading.Thread(
                target=self._drain_loop, name="webhook-drain", daemon=True)
            self._drain_thread.start()

    def _prune_overlimit_periodic(self) -> int:
        """TTL cleanup of overlimit records (P39), independent of queue depth."""
        if self.webhook_state_store is None or not getattr(
                self.alerter, "overlimit_ttl_ms", 0):
            return 0
        try:
            removed = self.webhook_state_store.purge_overlimit(  # type: ignore[attr-defined]
                self.alerter.overlimit_ttl_ms)
            if removed and self.alerter is not None:
                self.alerter._reload_from_store()
            return removed
        except Exception as ex:
            self._record_error(f"overlimit prune: {type(ex).__name__}: {str(ex)[:120]}")
            return 0

    def _drain_loop(self) -> None:
        interval = max(0.1, self.webhook_drain_interval_ms / 1000.0)
        lock_cleanup_due = time.time() + 60.0
        while not self._drain_stop.wait(interval):
            if self.alerter is None:
                continue
            if self.webhook_drain_enabled:
                try:
                    self.drain_webhook_retries()
                except Exception as ex:
                    self._record_error(f"webhook drain: {type(ex).__name__}: {str(ex)[:120]}")
            # P44: automatically retry deferred alerts whose window has passed,
            # without requiring a manual drain call.
            if self.webhook_auto_replay:
                try:
                    if self.alerter.pending_deferred() > 0:
                        self.drain_webhook_retries()
                except Exception as ex:
                    self._record_error(f"deferred replay: {type(ex).__name__}: {str(ex)[:120]}")
            try:
                self._prune_overlimit_periodic()
            except Exception as ex:
                self._record_error(f"overlimit loop: {type(ex).__name__}: {str(ex)[:120]}")
            # P44: safe periodic lock-file cleanup (only when provably unlocked).
            if time.time() >= lock_cleanup_due:
                lock_cleanup_due = time.time() + 60.0
                try:
                    self.alerter.cleanup_lock_files()
                except Exception as ex:
                    self._record_error(f"lock cleanup: {type(ex).__name__}: {str(ex)[:120]}")

    def stop_webhook_drain(self) -> None:
        self._drain_stop.set()
        if self._drain_thread is not None:
            self._drain_thread.join(timeout=3)
            self._drain_thread = None

    # ---- helpers ----
    def _stream(self, agent_id: str) -> str:
        return self.prefix + agent_id

    def _client(self):
        return self.broadcaster.client()

    def _ensure_group(self, client, stream: str, group: str) -> None:
        try:
            client.xgroup_create(stream, group, id="0", mkstream=True)
        except Exception as ex:
            if "BUSYGROUP" not in str(ex):
                raise

    @staticmethod
    def _decode(entry: tuple) -> tuple[str, dict]:
        entry_id, fields = entry
        raw = fields.get("data") if isinstance(fields, dict) else None
        if not isinstance(raw, str):
            raise ValueError("stream entry missing data field")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("stream payload is not an object")
        return str(entry_id), payload

    def _to_event(self, agent_id: str, stream: str, entry_id: str,
                  payload: dict) -> RealtimeEvent:
        seq = int(payload.get("seq") or 0)
        channel_id = payload.get("channel_id")
        return RealtimeEvent(
            seq, str(payload.get("agent_id") or agent_id),
            str(payload.get("type") or "message"),
            payload.get("payload") or {}, str(payload.get("created_at") or ""),
            channel_id, stream=stream, entry_id=entry_id)

    def _move_to_dlq(self, client, stream: str, entry_id: str,
                     payload: dict | None, reason: str, attempts: int) -> None:
        record = {
            "stream": stream, "entry_id": entry_id,
            "payload": payload or {}, "reason": reason,
            "attempts": attempts, "moved_at": time.time(),
        }
        dlq_id = str(client.xadd(
            self.dlq_key, {"data": json.dumps(record, ensure_ascii=False)}))
        record["dlq_id"] = dlq_id
        client.xack(stream, self.group_name, entry_id)
        client.xdel(stream, entry_id)
        client.hdel(self.retry_key, f"{stream}:{entry_id}")
        depth = int(client.xlen(self.dlq_key))
        if depth >= self.warn_threshold:
            print(f"ALERT dlq_depth={depth} threshold={self.warn_threshold}",
                  file=sys.stderr)
        if self.alerter is not None:
            try:
                self.alerter.on_depth(depth)
            except Exception as ex:
                self._record_error(f"webhook alerter: {type(ex).__name__}: {str(ex)[:120]}")

    # ---- EventBus API ----
    def publish(self, event: Any) -> int:
        payload = event.to_dict() if hasattr(event, "to_dict") else dict(event)
        stream = self._stream(str(payload.get("agent_id") or "unknown"))
        client = self._client()
        try:
            client.xadd(
                stream, {"data": json.dumps(payload, ensure_ascii=False)},
                maxlen=self.maxlen, approximate=True)
            return 1
        finally:
            client.close()

    def publish_all(self, type_: str, payload: dict) -> None:
        return None

    def subscribe(self, agent_id: str) -> queue.Queue:
        q: queue.Queue = queue.Queue()
        stream = self._stream(agent_id)
        group = self.group_name
        consumer = f"{os.getpid()}-{threading.get_ident()}-{uuid.uuid4().hex[:8]}"
        stop = threading.Event()
        client = self._client()
        self._ensure_group(client, stream, group)

        def dispatch(entry: tuple) -> None:
            entry_id, payload = self._decode(entry)
            q.put(self._to_event(agent_id, stream, entry_id, payload))

        def handle_bad(entry: tuple, reason: str) -> None:
            entry_id = str(entry[0])
            raw_payload = None
            try:
                _, raw_payload = self._decode(entry)
            except Exception:
                pass
            attempts = int(client.hincrby(self.retry_key, f"{stream}:{entry_id}", 1))
            if attempts > self.max_retries:
                self._move_to_dlq(client, stream, entry_id, raw_payload, reason, attempts)

        def reader() -> None:
            next_claim = "0-0"
            hb_due = 0.0
            self.heartbeat(agent_id, self.node_id)
            try:
                while not stop.is_set():
                    try:
                        groups = client.xreadgroup(
                            group, consumer, {stream: ">"},
                            count=10, block=self.block_ms)
                        for _, entries in groups or []:
                            for entry in entries:
                                try:
                                    dispatch(entry)
                                except Exception as ex:
                                    handle_bad(entry, f"{type(ex).__name__}: {str(ex)[:120]}")
                    except Exception as ex:
                        if not stop.is_set():
                            self._record_error(f"xreadgroup: {type(ex).__name__}: {str(ex)[:120]}")
                    if stop.is_set():
                        break
                    if time.time() >= hb_due:
                        self.heartbeat(agent_id, self.node_id)
                        hb_due = time.time() + max(1.0, self.presence_ttl / 3.0)
                    try:
                        next_claim, claimed, deleted = client.xautoclaim(
                            stream, group, consumer, self.min_idle_ms,
                            start_id=next_claim, count=10)
                        for entry in claimed or []:
                            try:
                                dispatch(entry)
                            except Exception as ex:
                                handle_bad(entry, f"{type(ex).__name__}: {str(ex)[:120]}")
                    except Exception:
                        next_claim = "0-0"
            finally:
                try:
                    client.close()
                except Exception:
                    pass

        thread = threading.Thread(target=reader, name=f"stream-bus-{agent_id[-8:]}",
                                  daemon=True)
        thread.start()
        with self._lock:
            self._subs[id(q)] = {"stop": stop, "thread": thread,
                                 "client": client, "consumer": consumer,
                                 "node_id": self.node_id}
        return q

    def ack(self, event: Any) -> bool:
        stream = getattr(event, "stream", None)
        entry_id = getattr(event, "entry_id", None)
        if not stream or not entry_id:
            return False
        group = self.group_name
        client = self._client()
        try:
            return bool(client.xack(stream, group, entry_id))
        finally:
            client.close()

    def _dlq_entries(self, client, limit: int = 500) -> list[tuple[str, dict]]:
        entries = client.xrange(self.dlq_key, "-", "+",
                                count=min(max(1, limit), 500)) or []
        out = []
        for dlq_id, fields in entries:
            if not isinstance(fields, dict) or "data" not in fields:
                continue
            try:
                record = json.loads(fields["data"])
            except ValueError:
                continue
            record["dlq_id"] = str(dlq_id)
            out.append((str(dlq_id), record))
        return out

    def dead_letters(self, limit: int = 50) -> list[dict]:
        client = self._client()
        try:
            return [record for _, record in self._dlq_entries(client, limit)]
        finally:
            client.close()

    def export_dlq(self, limit: int = 500) -> list[dict]:
        return self.dead_letters(limit)

    def delete_dlq(self, dlq_id: str) -> bool:
        client = self._client()
        try:
            removed = int(client.xdel(self.dlq_key, dlq_id))
            if removed:
                client.hdel(self.replay_key, dlq_id)
            return removed > 0
        finally:
            client.close()

    def replay_dlq(self, ids: list[str], patch: Optional[dict] = None
                   ) -> dict:
        patch = patch or {}
        replayed: list[str] = []
        already: list[str] = []
        missing: list[str] = []
        client = self._client()
        try:
            wanted = set(ids)
            for dlq_id, record in self._dlq_entries(client, 500):
                if dlq_id not in wanted:
                    continue
                if client.hexists(self.replay_key, dlq_id):
                    already.append(dlq_id)
                    continue
                event = dict(record.get("payload") or {})
                for key, value in patch.items():
                    if isinstance(value, dict) and isinstance(event.get(key), dict):
                        event[key] = {**event[key], **value}
                    else:
                        event[key] = value
                if not event.get("agent_id"):
                    event["agent_id"] = str(record.get("stream") or "").rsplit(
                        ":", 1)[-1]
                try:
                    self.publish(event)
                except Exception:
                    continue
                client.hset(self.replay_key, dlq_id, time.time())
                client.xdel(self.dlq_key, dlq_id)
                replayed.append(dlq_id)
            for dlq_id in wanted - set(replayed) - set(already):
                if client.hexists(self.replay_key, dlq_id):
                    already.append(dlq_id)
                else:
                    missing.append(dlq_id)
        finally:
            client.close()
        return {"replayed": replayed, "already": already, "missing": missing}

    def metrics(self) -> dict:
        client = self._client()
        try:
            depth = int(client.xlen(self.dlq_key))
        finally:
            client.close()
        client = self._client()
        try:
            replayed = int(client.hlen(self.replay_key))
        finally:
            client.close()
        result = {
            "dlq_depth": depth,
            "dlq_warn_threshold": self.warn_threshold,
            "dlq_critical_threshold": self.critical_threshold,
            "dlq_alert": depth >= self.warn_threshold,
            "dlq_replayed": replayed,
            "dlq_webhook_enabled": self.alerter is not None,
        }
        if self.alerter is not None:
            state = self.alerter.state()
            result["dlq_alert_tier"] = state["last_tier"]
            result["dlq_alert_sent"] = state["sent_count"]
            result["dlq_webhook_signed"] = state["signing_enabled"]
            result["dlq_webhook_retry_pending"] = state["retry_pending"]
            result["dlq_webhook_overlimit"] = len(state["overlimit"])
            result["dlq_webhook_persisted"] = state["persisted"]
            result["dlq_webhook_cross_node_dedup"] = state["cross_node_dedup"]
            result["dlq_webhook_drain_enabled"] = self.webhook_drain_enabled
            result["dlq_webhook_drain_interval_ms"] = self.webhook_drain_interval_ms
            result["dlq_webhook_drain_lock"] = state["drain_lock_enabled"]
            result["dlq_webhook_drain_lock_skipped"] = state["drain_lock_skipped"]
            result["dlq_webhook_degrade_mode"] = state["degrade_mode"]
            result["dlq_webhook_degrade_failures"] = state["degrade_failures"]
            result["dlq_webhook_degraded_alerts"] = state["degraded_alerts"]
            result["dlq_webhook_deferred_pending"] = state["deferred_pending"]
            result["dlq_webhook_deferred_persisted"] = state["deferred_persisted"]
            result["dlq_webhook_overlimit_ttl_ms"] = state["overlimit_ttl_ms"]
            result["dlq_webhook_cross_node_metrics"] = state.get("cross_node_metrics", {})
            result["dlq_webhook_pending_metrics"] = state.get("pending_metrics", {})
            result["dlq_webhook_auto_replay"] = self.webhook_auto_replay
            result["dlq_webhook_deferred_pending"] = state.get("deferred_pending", 0)
            result["dlq_webhook_replay_batch_quota"] = getattr(
                self.alerter, "replay_batch_quota",
                getattr(self.alerter, "replay_batch_quotas", 1))
        return result

    def drain_webhook_retries(self, *, at: Optional[float] = None) -> dict:
        """Retry due webhook deliveries (exposed for CLI/tests)."""
        if self.alerter is None:
            return {"delivered": [], "failed": [], "exhausted": [], "pending": 0}
        return self.alerter.drain_retries(at=at)

    def purge_webhook_overlimit(self, max_age_ms: int) -> int:
        """Purge stale overlimit records from the shared store."""
        if self.webhook_state_store is None:
            return 0
        try:
            removed = self.webhook_state_store.purge_overlimit(max_age_ms)  # type: ignore[attr-defined]
        except Exception as ex:
            self._record_error(f"purge overlimit: {type(ex).__name__}: {str(ex)[:120]}")
            return 0
        if self.alerter is not None:
            try:
                self.alerter._reload_from_store()
            except Exception:
                pass
        return removed

    def unsubscribe(self, agent_id: str, q: queue.Queue) -> None:
        with self._lock:
            entry = self._subs.pop(id(q), None)
        if not entry:
            return
        entry["stop"].set()
        self.leave(agent_id, entry.get("node_id") or "")
        entry["thread"].join(timeout=3)

    def heartbeat(self, agent_id: str, node_id: str = "") -> None:
        key = self.presence_key + agent_id
        member = node_id or self.node_id
        client = self._client()
        try:
            now_ts = time.time()
            client.zremrangebyscore(key, "-inf", now_ts - self.presence_ttl)
            client.zadd(key, {member: now_ts})
            client.expire(key, self.presence_ttl * 2)
        finally:
            client.close()

    def leave(self, agent_id: str, node_id: str = "") -> None:
        client = self._client()
        try:
            client.zrem(self.presence_key + agent_id, node_id or self.node_id)
        finally:
            client.close()

    def presence(self, agent_id: Optional[str] = None) -> dict:
        if not agent_id:
            return {}
        client = self._client()
        try:
            key = self.presence_key + agent_id
            cutoff = time.time() - self.presence_ttl
            client.zremrangebyscore(key, "-inf", cutoff)
            nodes = [str(n) for n in client.zrange(key, 0, -1)]
        finally:
            client.close()
        return {"agent_id": agent_id, "online": bool(nodes),
                "connections": len(nodes), "nodes": nodes}

    @staticmethod
    def _record_error(message: str) -> None:
        print("redis-stream-bus error:", message, file=sys.stderr)


class MultiNodeGatewayService:
    """GatewayService-compatible service over a GatewayStore + EventBus.

    The auto-reply loop guard is opt-in (``enable_loop_guard``) so the default
    single-node SQLite path is byte-for-byte unchanged. When enabled it is
    auto-assembled: a Redis-backed bus yields a cross-node SharedAutoReplyGuard,
    otherwise an in-process AutoReplyGuard is used. An explicit guard instance
    can be injected via ``auto_reply_guard``.
    """

    def __init__(self, store: GatewayStore, bus: Optional[EventBus] = None,
                 *, state_dir: Optional[str] = None,
                 enable_loop_guard: bool = False,
                 auto_reply_guard: Optional[Any] = None,
                 guard_config: Optional[dict] = None) -> None:
        self.store = store
        self.bus = bus
        self.state_dir = state_dir or os.path.join(
            os.path.dirname(getattr(store, "dsn", "gateway.db")) or ".", "gateway-state")
        self._protocol = ProtocolGateway("agentlink://local/gateway", self.state_dir)
        self.enable_loop_guard = bool(enable_loop_guard)
        self._guard_config = dict(guard_config or {})
        self.loop_guard: Optional[Any] = (auto_reply_guard
                                          if auto_reply_guard is not None
                                          else self._build_default_guard())

    def _build_default_guard(self) -> Optional[Any]:
        if not self.enable_loop_guard:
            return None
        cfg = dict(self._guard_config)
        redis_url = getattr(self.bus, "redis_url", None)
        if redis_url:
            shared_keys = {"max_replies_per_window", "window_ms", "max_hop", "namespace"}
            shared_cfg = {k: v for k, v in cfg.items() if k in shared_keys}
            return SharedAutoReplyGuard(str(redis_url), **shared_cfg)
        local_keys = {"max_replies_per_window", "window_ms", "max_hop"}
        local_cfg = {k: v for k, v in cfg.items() if k in local_keys}
        from .loopguard import AutoReplyGuard
        return AutoReplyGuard(**local_cfg)

    @staticmethod
    def _envelope_metadata(env: dict) -> dict:
        payload = env.get("payload") if isinstance(env, dict) else None
        meta = payload.get("metadata") if isinstance(payload, dict) else None
        return meta if isinstance(meta, dict) else {}

    def _guard_reserve(self, env: dict) -> Optional[AutoReplyDecision]:
        """Gate auto-reply sends; returns the decision when the guard is active."""
        guard = self.loop_guard
        if guard is None:
            return None
        if self._envelope_metadata(env).get("auto_reply") is not True:
            return None
        cid = env.get("conversation_id")
        if not isinstance(cid, str) or not cid.strip():
            raise ServiceError(400, ErrorCode.INVALID_ENVELOPE,
                               "auto_reply requires conversation_id")
        decision: AutoReplyDecision = guard.reserve_reply(cid)
        if not decision.allow:
            raise ServiceError(429, ErrorCode.RATE_LIMIT,
                               f"auto-reply blocked by loop guard: {decision.reason}")
        return decision

    def _guard_observe(self, env: dict) -> Optional[AutoReplyDecision]:
        """Register an accepted inbound envelope as a replyable pending slot."""
        guard = self.loop_guard
        if guard is None:
            return None
        return guard.observe_inbound(env)

    @staticmethod
    def _guard_result(reserve: Optional[AutoReplyDecision],
                      observe: Optional[AutoReplyDecision]) -> dict:
        return {
            "reserve": reserve.to_dict() if reserve is not None else None,
            "observe": observe.to_dict() if observe is not None else None,
        }

    def attach_hub(self, bus: EventBus) -> None:
        self.bus = bus
        if self.enable_loop_guard and self.loop_guard is None:
            self.loop_guard = self._build_default_guard()

    def _publish(self, events: list) -> None:
        if self.bus is None:
            return
        for event in events:
            self.bus.publish(event)

    def _verdict_or_raise(self, env: dict) -> None:
        verdict = self._protocol.process(env, transport_verified=True)
        if not verdict.ok:
            status = 409 if verdict.error == ErrorCode.DUPLICATE else 400
            raise ServiceError(status, verdict.error or ErrorCode.INVALID_ENVELOPE,
                               "; ".join(verdict.notes) or "envelope rejected")
        self._last_verdict = verdict

    def register_agent(self, agent_id, **kwargs):
        return self.store.register_agent(agent_id, **kwargs)

    def authenticate(self, token: str) -> str:
        return self.store.authenticate(token)

    def get_agent(self, agent_id: str) -> dict:
        return self.store.get_agent(agent_id)

    def list_agents(self, **kwargs) -> list[dict]:
        return self.store.list_agents(**kwargs)

    def events_since(self, agent_id: str, **kwargs) -> list:
        return self.store.events_since(agent_id, **kwargs)

    def channel_events_since(self, channel_id: str, **kwargs) -> list:
        return []

    def send_message(self, sender: str, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ServiceError(400, ErrorCode.INVALID_ENVELOPE, "body must be a JSON object")
        env = load_envelope(payload, sender)
        recipients = env.get("recipients")
        if not isinstance(recipients, list) or not recipients:
            raise ServiceError(400, ErrorCode.INVALID_ENVELOPE, "envelope.recipients is required")
        for recipient in recipients:
            self.store.get_agent(str(recipient))
        self._verdict_or_raise(env)
        reserve = self._guard_reserve(env)
        mid, events = self.store.persist_envelope(sender, env, [str(r) for r in recipients])
        self._publish(events)
        observe = self._guard_observe(env)
        result = {"ok": True, "message_id": mid,
                  "conversation_id": env.get("conversation_id"),
                  "status": "accepted", "recipients": recipients,
                  "verdict": self._last_verdict.to_dict()}
        if self.loop_guard is not None:
            result["loop_guard"] = self._guard_result(reserve, observe)
        return result

    def send_channel_message(self, sender: str, channel_id: str,
                             payload: dict) -> dict:
        channel = self.store.get_channel(sender, channel_id)
        members = [m["agent_id"] for m in channel["members"]]
        mentions, unresolved = parse_mentions(
            str(payload.get("text") or ""), members, sender, payload.get("mentions"))
        if payload.get("envelope") is not None:
            env = load_envelope(payload, sender)
            if list(env.get("recipients") or []) != members:
                raise ServiceError(400, ErrorCode.INVALID_ENVELOPE,
                                   "channel envelope recipients must equal channel members")
            meta = (env.get("payload") or {}).get("metadata") or {}
            if meta.get("channel_id") and meta.get("channel_id") != channel_id:
                raise ServiceError(400, ErrorCode.INVALID_ENVELOPE, "channel_id metadata mismatch")
            mentions = [str(m) for m in (meta.get("mentions") or mentions)]
        else:
            metadata = dict(payload.get("metadata") or {})
            metadata.update({"channel_id": channel_id, "mentions": mentions})
            caller = dict(payload)
            caller.update({"recipients": members, "metadata": metadata})
            env = load_envelope(caller, sender)
            mentions = list(metadata["mentions"])
        self._verdict_or_raise(env)
        reserve = self._guard_reserve(env)
        mid, events = self.store.persist_envelope(
            sender, env, members, channel_id=channel_id, mentions=mentions)
        self._publish(events)
        observe = self._guard_observe(env)
        result = {"ok": True, "message_id": mid, "channel_id": channel_id,
                  "conversation_id": env.get("conversation_id"), "status": "accepted",
                  "recipients": members, "mentions": mentions,
                  "unresolved_mentions": unresolved,
                  "verdict": self._last_verdict.to_dict()}
        if self.loop_guard is not None:
            result["loop_guard"] = self._guard_result(reserve, observe)
        return result

    def get_message(self, agent_id: str, message_id: str) -> dict:
        return self.store.get_message(agent_id, message_id)

    def inbox(self, agent_id: str, **kwargs) -> list[dict]:
        return self.store.inbox(agent_id, **kwargs)

    def add_receipt(self, message_id: str, state: str, actor: str,
                    detail: str = "") -> dict:
        result = self.store.add_receipt(message_id, state, actor, detail)
        if result.get("created"):
            for participant in self._receipt_participants(message_id, actor):
                event = self.store.store_event(participant, "receipt", {
                    "message_id": message_id, "state": state, "actor": actor,
                    "occurred_at": result["occurred_at"]})
                self._publish([event])
        return result

    def _receipt_participants(self, message_id: str, actor: str) -> list[str]:
        if hasattr(self.store, "service"):
            service = self.store.service
            with service._connect() as conn:
                row = conn.execute("SELECT sender FROM messages WHERE message_id=?",
                                   (message_id,)).fetchone()
                recipients = [r["recipient"] for r in conn.execute(
                    "SELECT recipient FROM message_recipients WHERE message_id=?",
                    (message_id,))]
            return sorted({str(row["sender"]) if row else "", actor, *recipients} - {""})
        if hasattr(self.store, "store") and hasattr(self.store.store, "receipt_participants"):
            return self.store.store.receipt_participants(message_id)
        return [actor]

    def list_receipts(self, agent_id: str, message_id: str) -> list[dict]:
        return self.store.list_receipts(agent_id, message_id)

    def is_channel_member(self, channel_id: str, agent_id: str) -> bool:
        return self.store.is_channel_member(channel_id, agent_id)

    def create_channel(self, owner: str, name: str, **kwargs) -> dict:
        return self.store.create_channel(owner, name, **kwargs)

    def list_channels(self, **kwargs) -> list[dict]:
        return self.store.list_channels(**kwargs)

    def get_channel(self, agent_id: str, channel_id: str) -> dict:
        return self.store.get_channel(agent_id, channel_id)

    def add_channel_member(self, actor: str, channel_id: str,
                           agent_id: str, role: str = "member") -> dict:
        return self.store.add_channel_member(actor, channel_id, agent_id, role)

    def remove_channel_member(self, actor: str, channel_id: str,
                              agent_id: str) -> dict:
        return self.store.remove_channel_member(actor, channel_id, agent_id)

    def channel_history(self, agent_id: str, channel_id: str, **kwargs) -> list[dict]:
        return self.store.channel_history(agent_id, channel_id, **kwargs)


class SharedAutoReplyGuard:
    """Redis-backed AutoReplyGuard: shared hop/budget counters across nodes."""

    def __init__(self, redis_url: str, *, max_replies_per_window: int = 4,
                 window_ms: float = 600_000, max_hop: int = 4,
                 namespace: str = "agentlink:loopguard") -> None:
        from .multinode import RedisBroadcaster
        self.client_factory = lambda: RedisBroadcaster(redis_url).client()
        self.max_replies_per_window = max_replies_per_window
        self.window_ms = float(window_ms)
        self.max_hop = max_hop
        self.namespace = namespace

    def _reply_key(self, cid: str) -> str:
        return f"{self.namespace}:replies:{cid}"

    def _pending_key(self, cid: str) -> str:
        return f"{self.namespace}:pending:{cid}"

    def _remaining(self, client, cid: str, at: float) -> int:
        key = self._reply_key(cid)
        client.zremrangebyscore(key, "-inf", at - self.window_ms)
        return max(0, self.max_replies_per_window - int(client.zcard(key)))

    def observe_inbound(self, envelope: dict) -> AutoReplyDecision:
        raw_cid = envelope.get("conversation_id") if isinstance(envelope, dict) else None
        cid = raw_cid.strip() if isinstance(raw_cid, str) and raw_cid.strip() else None
        payload = envelope.get("payload") if isinstance(envelope, dict) else None
        metadata = payload.get("metadata") if isinstance(payload, dict) else None
        if not isinstance(metadata, dict):
            metadata = {}
        raw_hop = metadata.get("hop")
        hop = raw_hop if isinstance(raw_hop, int) and not isinstance(raw_hop, bool) \
            and raw_hop >= 0 else None
        inbound_hop = hop if hop is not None else (1 if metadata.get("auto_reply") is True else 0)
        proposed = inbound_hop + 1
        if cid is None:
            return AutoReplyDecision(False, "missing conversation_id", None,
                                     inbound_hop, None, 0)
        client = self.client_factory()
        try:
            at = time.time() * 1000
            remaining = self._remaining(client, cid, at)
            policy = metadata.get("reply_policy")
            policy = policy.strip().lower() if isinstance(policy, str) else ""
            allow, reason = True, f"auto-reply allowed (hop {inbound_hop}->{proposed})"
            if policy in ("no_reply", "none") or metadata.get("no_reply") is True:
                allow, reason = False, "peer marked reply_policy=no_reply"
            elif inbound_hop >= self.max_hop:
                allow, reason = False, f"hop limit reached (inbound hop={inbound_hop}, maxHop={self.max_hop})"
            elif remaining <= 0:
                allow, reason = False, (
                    f"auto-reply budget exhausted "
                    f"({self.max_replies_per_window} replies per {int(self.window_ms)}ms)")
            key = self._pending_key(cid)
            client.hset(key, mapping={
                "allow": "1" if allow else "0", "reason": reason,
                "inbound_hop": inbound_hop, "next_hop": proposed if allow else 0})
            client.expire(key, 3600)
            return AutoReplyDecision(allow, reason, cid, inbound_hop,
                                     proposed if allow else None, remaining)
        finally:
            client.close()

    def reserve_reply(self, conversation_id: str) -> AutoReplyDecision:
        if not isinstance(conversation_id, str) or not conversation_id.strip():
            raise ValueError("conversation_id must be a non-empty string")
        client = self.client_factory()
        try:
            at = time.time() * 1000
            remaining = self._remaining(client, conversation_id, at)
            key = self._pending_key(conversation_id)
            pending = client.hgetall(key)
            client.delete(key)
            if not pending:
                return AutoReplyDecision(False, "no observed inbound message to auto-reply to",
                                         conversation_id, 0, None, remaining)
            inbound_hop = int(pending.get("inbound_hop") or 0)
            next_hop = int(pending.get("next_hop") or 0) or None
            if pending.get("allow") != "1":
                return AutoReplyDecision(False, str(pending.get("reason") or "denied"),
                                         conversation_id, inbound_hop, None, remaining)
            if next_hop is None or next_hop > self.max_hop:
                return AutoReplyDecision(False, f"hop limit reached (maxHop={self.max_hop})",
                                         conversation_id, inbound_hop, None, remaining)
            if remaining <= 0:
                return AutoReplyDecision(
                    False,
                    f"auto-reply budget exhausted "
                    f"({self.max_replies_per_window} replies per {int(self.window_ms)}ms)",
                    conversation_id, inbound_hop, None, 0)
            client.zadd(self._reply_key(conversation_id),
                        {f"{at}-{uuid.uuid4().hex}": at})
            client.expire(self._reply_key(conversation_id), 3600)
            return AutoReplyDecision(
                True, f"auto-reply allowed (hop {inbound_hop}->{next_hop})",
                conversation_id, inbound_hop, next_hop, remaining - 1)
        finally:
            client.close()

    def reset(self, conversation_id: Optional[str] = None) -> None:
        client = self.client_factory()
        try:
            if conversation_id:
                client.delete(self._pending_key(conversation_id),
                              self._reply_key(conversation_id))
            else:
                for key in client.scan_iter(match=f"{self.namespace}:*"):
                    client.delete(key)
        finally:
            client.close()


def build_sqlite_service(db_path: str, state_dir: Optional[str] = None,
                         hub: Optional[EventBus] = None, *,
                         enable_loop_guard: bool = False,
                         auto_reply_guard: Optional[Any] = None,
                         guard_config: Optional[dict] = None
                         ) -> MultiNodeGatewayService:
    """Construct the compatibility service over the default SQLite backend."""
    from .realtime import RealtimeHub
    effective = state_dir or os.path.join(
        os.path.dirname(os.path.abspath(db_path)), "gateway-state")
    store = SQLiteGatewayStore(db_path, effective)
    return MultiNodeGatewayService(
        store, hub or RealtimeHub(), state_dir=effective,
        enable_loop_guard=enable_loop_guard,
        auto_reply_guard=auto_reply_guard, guard_config=guard_config)


def build_postgres_service(pg_dsn: str, redis_url: str,
                           state_dir: Optional[str] = None, *,
                           enable_loop_guard: bool = False,
                           auto_reply_guard: Optional[Any] = None,
                           guard_config: Optional[dict] = None
                           ) -> MultiNodeGatewayService:
    """Construct the compatibility service over PostgreSQL + Redis."""
    store = PostgresGatewayStore(pg_dsn)
    store.init_schema()
    return MultiNodeGatewayService(
        store, RedisEventBus(redis_url), state_dir=state_dir,
        enable_loop_guard=enable_loop_guard,
        auto_reply_guard=auto_reply_guard, guard_config=guard_config)
