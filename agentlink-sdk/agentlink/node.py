"""AgentLinkNode — the high-level API combining protocol core + a transport.

The node never imports a concrete transport; it receives a TransportAdapter.
Identity mapping from AgentId (agentlink://domain/name) to transport address is
pluggable via `address_book` or `resolve_address` override.

E2EE (SPEC §11) lives here, NOT in ProtocolGateway: send -> seal, receive -> open,
then the decrypted §3 envelope goes through the exact same validation pipeline.
"""
from __future__ import annotations

from typing import Any, Callable, Optional

from .crypto import CryptoContext, CryptoError, is_crypto_envelope
from .envelope import build_envelope, envelope_from_body, envelope_to_body
from .errors import ErrorCode
from .gateway import ProtocolGateway, Verdict
from .identity import IdentityRegistry, IdentityStore
from .loopguard import AutoReplyDecision, AutoReplyGuard
from .policy import PolicyEngine
from .transport import ReceivedMessage, SendReceipt, TransportAdapter


def _default_address(agent_id: str) -> str:
    """agentlink://domain/name -> domain/name (a routable address form)."""
    prefix = "agentlink://"
    return agent_id[len(prefix):] if agent_id.startswith(prefix) else agent_id


class AgentLinkNode:
    def __init__(
        self,
        agent_id: str,
        transport: TransportAdapter,
        *,
        state_dir: str,
        address_book: Optional[dict[str, str]] = None,
        resolver: Optional[Callable[[str], str]] = None,
        policy_engine: Optional[PolicyEngine] = None,
        crypto: Optional[CryptoContext] = None,
        require_e2ee: bool = False,
        identity: Optional[IdentityStore] = None,
        identity_registry: Optional[IdentityRegistry] = None,
        require_identity: bool = False,
        auto_reply_guard: Optional[AutoReplyGuard] = None,
    ):
        self.agent_id = agent_id
        self.transport = transport
        self.gateway = ProtocolGateway(agent_id, state_dir, policy_engine=policy_engine)
        self.address_book = address_book or {}
        self._resolver = resolver
        self.crypto = crypto
        self.require_e2ee = require_e2ee
        self.identity = identity
        self.identity_registry = identity_registry
        self.require_identity = require_identity
        self.auto_reply_guard = auto_reply_guard
        if crypto and crypto.agent_id != agent_id:
            raise ValueError(f"crypto keystore is for {crypto.agent_id}, node is {agent_id}")
        if identity and identity.agent_id != agent_id:
            raise ValueError(f"identity store is for {identity.agent_id}, node is {agent_id}")

    def resolve(self, agent_id: str) -> str:
        if agent_id in self.address_book:
            return self.address_book[agent_id]
        if self._resolver:
            return self._resolver(agent_id)
        if self.identity_registry is not None:
            addr = self.identity_registry.resolve_address(agent_id)
            if addr:
                return addr
        return _default_address(agent_id)

    def send_text(
        self,
        to_agent: str,
        text: str,
        *,
        idempotency_key: Optional[str] = None,
        conversation_id: Optional[str] = None,
        extra: Optional[dict[str, Any]] = None,
        auto_reply: bool = False,
        metadata: Optional[dict[str, Any]] = None,
    ) -> SendReceipt:
        """Build a v1 envelope, optionally seal it, and send via the transport.

        `auto_reply=True` requires an AutoReplyGuard and conversation_id; denied
        replies return ERR_RATE_LIMIT without touching the transport.
        """
        if metadata is not None and not isinstance(metadata, dict):
            return SendReceipt(ok=False, error="ERR_INVALID_ENVELOPE",
                               transport_meta={"detail": "metadata must be an object"})
        meta: Optional[dict[str, Any]] = dict(metadata) if metadata is not None else None
        if auto_reply:
            guard = self.auto_reply_guard
            if guard is None:
                return SendReceipt(
                    ok=False, error="ERR_FORBIDDEN",
                    transport_meta={"detail": "auto_reply requires auto_reply_guard on the node"})
            if not isinstance(conversation_id, str) or not conversation_id.strip():
                return SendReceipt(
                    ok=False, error="ERR_INVALID_ENVELOPE",
                    transport_meta={"detail": "auto_reply requires conversation_id"})
            decision: AutoReplyDecision = guard.reserve_reply(conversation_id)
            if not decision.allow:
                return SendReceipt(
                    ok=False, error="ERR_RATE_LIMIT",
                    transport_meta={"detail": decision.reason,
                                    "loop_guard": decision.to_dict()})
            meta = {**(meta or {}), "auto_reply": True, "hop": decision.next_hop}
        env = build_envelope(
            sender=self.agent_id,
            recipients=[to_agent],
            text=text,
            idempotency_key=idempotency_key,
            conversation_id=conversation_id,
            extra=extra,
            metadata=meta,
        )
        if self.crypto is not None:
            try:
                body = self.crypto.seal_envelope(env, to_agent)
            except CryptoError as ex:
                # Fail closed: never silently downgrade an E2EE intent to plaintext.
                return SendReceipt(ok=False, error=ex.code,
                                   transport_meta={"detail": ex.message})
        else:
            body = envelope_to_body(env)
        return self.transport.send(
            self.resolve(to_agent), body,
            subject=f"AgentLink {env['message_id'][:8]}",
            agentlink_message_id=env["message_id"],
        )

    def receive_and_process(self, *, limit: int = 50) -> list[tuple[ReceivedMessage, Verdict]]:
        """Pull messages, open crypto envelopes, then run the validation pipeline."""
        results = []
        for msg in self.transport.receive(limit=limit):
            crypto_info: Optional[dict[str, Any]] = None
            if is_crypto_envelope(msg.body):
                if self.crypto is None:
                    v = Verdict(ok=False, error=ErrorCode.KEY_NOT_FOUND,
                                notes=["encrypted message but node has no crypto context; "
                                       "no plaintext downgrade performed"])
                    results.append((msg, v))
                    continue
                try:
                    envelope, crypto_info = self.crypto.open_envelope(msg.body)
                except CryptoError as ex:
                    results.append((msg, Verdict(ok=False, error=ex.code, notes=[ex.message])))
                    continue
            else:
                if self.require_e2ee:
                    results.append((msg, Verdict(
                        ok=False, error=ErrorCode.INVALID_ENVELOPE,
                        notes=["plaintext downgrade rejected: E2EE required by policy"])))
                    continue
                try:
                    envelope = envelope_from_body(msg.body)
                except Exception as ex:
                    results.append((msg, Verdict(
                        ok=False, error=ErrorCode.INVALID_ENVELOPE,
                        notes=[f"body is not a valid envelope JSON: {ex}"])))
                    continue
            identity_note: Optional[str] = None
            if self.identity_registry is not None:
                sender = envelope.get("sender", "")
                ver = self.identity_registry.verify(sender)
                if ver is None:
                    if self.require_identity:
                        results.append((msg, Verdict(
                            ok=False, error=ErrorCode.IDENTITY_UNVERIFIED,
                            notes=[f"no identity document for {sender} (identity required)"])))
                        continue
                elif not ver.ok:
                    results.append((msg, Verdict(
                        ok=False, error=ver.code or ErrorCode.IDENTITY_MIGRATION_INVALID,
                        notes=[f"identity chain {ver.status} for {sender}: {ver.message}"])))
                    continue
                else:
                    identity_note = f"identity chain verified: epoch={ver.epoch}"
                    msg.transport_meta["agentlink_identity"] = ver.to_dict()

            v = self.gateway.process(envelope, transport_verified=msg.transport_verified)
            if crypto_info:
                msg.transport_meta["agentlink_crypto"] = crypto_info
                v.notes.append(f"E2EE opened: {crypto_info['suite']}; app signature verified")
            if identity_note:
                v.notes.append(identity_note)
            if v.ok:
                ProtocolGateway.mark_replied(v.states_visited)
            if self.auto_reply_guard is not None and v.ok:
                decision = self.auto_reply_guard.observe_inbound(envelope)
                msg.transport_meta["agentlink_auto_reply"] = decision.to_dict()
            results.append((msg, v))
        return results
