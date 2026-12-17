"""Transport abstraction. The AgentLink core depends ONLY on this interface,
never on a concrete transport (no aw/subprocess imports in the core package).

To add a new transport, subclass TransportAdapter and implement the four methods.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ReceivedMessage:
    """A raw message pulled from a transport, before protocol validation.

    `body` is the serialized AgentLink envelope (see envelope.envelope_from_body).
    `transport_meta` keeps transport-specific fields (message_id, subject, sender,
    verification status, ...) available to callers without leaking them into the core.
    `transport_verified` reports whether the transport verified the sender identity
    (aWeb sets this from its `verification_status: verified`).
    """
    body: str
    transport: str
    transport_verified: bool = False
    transport_meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class SendReceipt:
    """Result of a send operation."""
    ok: bool
    transport_message_id: str | None = None
    status: str | None = None
    error: str | None = None
    transport_meta: dict[str, Any] = field(default_factory=dict)


class TransportAdapter(ABC):
    """Pluggable transport interface for AgentLink."""

    @abstractmethod
    def send(self, to: str, body: str, *, subject: str = "AgentLink",
             **kwargs: Any) -> SendReceipt:
        """Send `body` (serialized envelope) to recipient `to`."""

    @abstractmethod
    def receive(self, *, limit: int = 50, only_unread: bool = True) -> list[ReceivedMessage]:
        """Pull incoming messages. Implementations decide whether reading acks them."""

    @abstractmethod
    def identity(self) -> str:
        """Return this transport's AgentId (agentlink://<domain>/<name>)."""

    @abstractmethod
    def capabilities(self) -> dict[str, Any]:
        """Declare transport capabilities/features (for negotiation & docs)."""

    def close(self) -> None:
        """Optional cleanup hook."""
        return None
