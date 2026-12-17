"""Auto-reply loop guard — Python parity with TS SDK v0.11.0 (SPEC §4.1).

Bounds agent-to-agent automated acknowledgements by hop depth, explicit
reply_policy and a per-conversation sliding-window budget. In-memory,
transport-agnostic; AgentLinkNode gates send_text(auto_reply=True) with it.
"""
from __future__ import annotations

import threading
import time
from dataclasses import asdict, dataclass
from typing import Any, Callable, Optional

DEFAULT_LOOP_MAX_HOP = 4
DEFAULT_LOOP_MAX_REPLIES = 4
DEFAULT_LOOP_WINDOW_MS = 10 * 60 * 1000


@dataclass
class AutoReplyDecision:
    allow: bool
    reason: str
    conversation_id: Optional[str]
    inbound_hop: int
    next_hop: Optional[int]
    remaining: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class _Pending:
    allow: bool
    reason: str
    inbound_hop: int
    next_hop: Optional[int]


@dataclass
class _State:
    pending: Optional[_Pending] = None
    replies: list[float] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.replies is None:
            self.replies = []


class AutoReplyGuard:
    """Per-conversation auto-reply budget with one pending inbound slot."""

    def __init__(
        self,
        *,
        max_replies_per_window: int = DEFAULT_LOOP_MAX_REPLIES,
        window_ms: float = DEFAULT_LOOP_WINDOW_MS,
        max_hop: int = DEFAULT_LOOP_MAX_HOP,
        now: Optional[Callable[[], float]] = None,
    ) -> None:
        if not isinstance(max_replies_per_window, int) or isinstance(max_replies_per_window, bool) \
                or max_replies_per_window < 1:
            raise ValueError("max_replies_per_window must be a positive integer")
        if not isinstance(max_hop, int) or isinstance(max_hop, bool) or max_hop < 1:
            raise ValueError("max_hop must be a positive integer")
        if not isinstance(window_ms, (int, float)) or isinstance(window_ms, bool) \
                or window_ms <= 0 or window_ms != window_ms or window_ms == float("inf"):
            raise ValueError("window_ms must be a positive finite number")
        if now is not None and not callable(now):
            raise ValueError("now must be a callable")
        self.max_replies_per_window = max_replies_per_window
        self.window_ms = float(window_ms)
        self.max_hop = max_hop
        self._now = now or (lambda: time.time() * 1000)
        self._states: dict[str, _State] = {}
        self._lock = threading.Lock()

    def _state(self, conversation_id: str) -> _State:
        state = self._states.get(conversation_id)
        if state is None:
            state = _State()
            self._states[conversation_id] = state
        return state

    def _remaining(self, state: _State, at: float) -> int:
        cutoff = at - self.window_ms
        state.replies = [ts for ts in state.replies if ts > cutoff]
        return max(0, self.max_replies_per_window - len(state.replies))

    def observe_inbound(self, envelope: dict[str, Any]) -> AutoReplyDecision:
        """Inspect an inbound envelope and remember whether it may be auto-replied to."""
        raw_cid = envelope.get("conversation_id") if isinstance(envelope, dict) else None
        conversation_id = raw_cid.strip() if isinstance(raw_cid, str) and raw_cid.strip() else None
        payload = envelope.get("payload") if isinstance(envelope, dict) else None
        metadata = payload.get("metadata") if isinstance(payload, dict) else None
        if not isinstance(metadata, dict):
            metadata = {}
        raw_hop = metadata.get("hop")
        hop = raw_hop if isinstance(raw_hop, int) and not isinstance(raw_hop, bool) and raw_hop >= 0 else None
        inbound_hop = hop if hop is not None else (1 if metadata.get("auto_reply") is True else 0)
        proposed = inbound_hop + 1
        if conversation_id is None:
            return AutoReplyDecision(False, "missing conversation_id", None, inbound_hop, None, 0)

        with self._lock:
            state = self._state(conversation_id)
            remaining = self._remaining(state, self._now())
            policy = metadata.get("reply_policy")
            policy = policy.strip().lower() if isinstance(policy, str) else ""
            allow = True
            reason = f"auto-reply allowed (hop {inbound_hop}->{proposed})"
            if policy in ("no_reply", "none") or metadata.get("no_reply") is True:
                allow = False
                reason = "peer marked reply_policy=no_reply"
            elif inbound_hop >= self.max_hop:
                allow = False
                reason = f"hop limit reached (inbound hop={inbound_hop}, maxHop={self.max_hop})"
            elif remaining <= 0:
                allow = False
                reason = ("auto-reply budget exhausted "
                          f"({self.max_replies_per_window} replies per {int(self.window_ms)}ms)")
            state.pending = _Pending(allow, reason, inbound_hop, proposed if allow else None)
            return AutoReplyDecision(
                allow, reason, conversation_id, inbound_hop,
                proposed if allow else None, remaining,
            )

    def reserve_reply(self, conversation_id: str) -> AutoReplyDecision:
        """Consume the pending inbound slot and one budget slot."""
        if not isinstance(conversation_id, str) or not conversation_id.strip():
            raise ValueError("conversation_id must be a non-empty string")
        with self._lock:
            state = self._states.get(conversation_id)
            at = self._now()
            if state is None:
                return AutoReplyDecision(
                    False, "no observed inbound message to auto-reply to",
                    conversation_id, 0, None, self.max_replies_per_window,
                )
            remaining = self._remaining(state, at)
            pending = state.pending
            state.pending = None
            if pending is None:
                return AutoReplyDecision(
                    False, "no observed inbound message to auto-reply to",
                    conversation_id, 0, None, remaining,
                )
            if not pending.allow:
                return AutoReplyDecision(
                    False, pending.reason, conversation_id, pending.inbound_hop, None, remaining,
                )
            if pending.next_hop is None or pending.next_hop > self.max_hop:
                return AutoReplyDecision(
                    False, f"hop limit reached (maxHop={self.max_hop})",
                    conversation_id, pending.inbound_hop, None, remaining,
                )
            if remaining <= 0:
                return AutoReplyDecision(
                    False,
                    f"auto-reply budget exhausted ({self.max_replies_per_window} replies per {int(self.window_ms)}ms)",
                    conversation_id, pending.inbound_hop, None, 0,
                )
            state.replies.append(at)
            return AutoReplyDecision(
                True,
                f"auto-reply allowed (hop {pending.inbound_hop}->{pending.next_hop})",
                conversation_id, pending.inbound_hop, pending.next_hop, remaining - 1,
            )

    def reset(self, conversation_id: Optional[str] = None) -> None:
        with self._lock:
            if conversation_id is None:
                self._states.clear()
            else:
                self._states.pop(conversation_id, None)
