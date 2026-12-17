"""In-process realtime hub for SSE/WebSocket delivery (zero dependencies).

Subscriptions are per-agent queues. Presence tracks live connections; events
are persisted by GatewayService so clients can replay after reconnect.
"""
from __future__ import annotations

import queue
import threading
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Optional


@dataclass
class RealtimeEvent:
    seq: int
    agent_id: str
    type: str
    payload: dict[str, Any]
    created_at: str
    channel_id: Optional[str] = None
    stream: Optional[str] = None
    entry_id: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "seq": self.seq, "agent_id": self.agent_id, "type": self.type,
            "payload": self.payload, "created_at": self.created_at,
        }
        if self.channel_id:
            out["channel_id"] = self.channel_id
        return out


class RealtimeHub:
    """Thread-safe fan-out of persisted events to live per-agent subscribers."""

    def __init__(self) -> None:
        self._subs: dict[str, list[queue.Queue]] = defaultdict(list)
        self._presence: dict[str, int] = defaultdict(int)
        self._lock = threading.RLock()

    def subscribe(self, agent_id: str) -> queue.Queue:
        q: queue.Queue = queue.Queue()
        with self._lock:
            self._subs[agent_id].append(q)
            self._presence[agent_id] += 1
            online = self._presence[agent_id] == 1
        if online:
            self.publish_all("presence", {"agent_id": agent_id, "status": "online"})
        return q

    def unsubscribe(self, agent_id: str, q: queue.Queue) -> None:
        with self._lock:
            subs = self._subs.get(agent_id, [])
            if q in subs:
                subs.remove(q)
            if not subs:
                self._subs.pop(agent_id, None)
            self._presence[agent_id] = max(0, self._presence[agent_id] - 1)
            offline = self._presence[agent_id] == 0
        if offline:
            self.publish_all("presence", {"agent_id": agent_id, "status": "offline"})

    def publish(self, event: RealtimeEvent) -> None:
        with self._lock:
            targets = list(self._subs.get(event.agent_id, []))
        for q in targets:
            q.put(event)

    def publish_all(self, type_: str, payload: dict[str, Any]) -> None:
        """Broadcast a transient event (not persisted) to every subscriber."""
        with self._lock:
            agent_ids = list(self._subs.keys())
        for agent_id in agent_ids:
            synthetic = RealtimeEvent(0, agent_id, type_, dict(payload), "")
            self.publish(synthetic)

    def presence(self, agent_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            if agent_id is not None:
                return {"agent_id": agent_id,
                        "online": self._presence.get(agent_id, 0) > 0,
                        "connections": self._presence.get(agent_id, 0)}
            return {
                agent: {"online": count > 0, "connections": count}
                for agent, count in self._presence.items()
            }
