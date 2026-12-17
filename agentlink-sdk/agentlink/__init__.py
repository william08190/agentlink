"""AgentLink protocol SDK — core (transport-independent).

Public API:
  - AgentLinkNode: high-level send/receive
  - build_envelope / envelope_from_body / envelope_to_body / uuid7
  - ProtocolGateway / Verdict
  - TransportAdapter / ReceivedMessage / SendReceipt
  - ErrorCode / AgentLinkError
"""
from .crypto import (
    CRYPTO_TAG, SIGNATURE_ALGORITHM, SUITE, CryptoContext, CryptoError, KeyStore,
    PeerKeyRing, canonical_json_bytes, crypto_envelope_to_body, is_crypto_envelope,
    open_crypto, seal,
    sign_envelope, signed_payload_for, verify_envelope_signature,
)
from .envelope import (
    PROTOCOL, PROTOCOL_VERSION, STATES, build_envelope, check_version,
    envelope_from_body, envelope_to_body, now_rfc3339, uuid7,
)
from .bundle import (
    BUNDLE_TYPE, BUNDLE_VERSION, BundleVerification, Check,
    SnapshotDidResolver, build_verification_bundle, document_sha256,
    sign_receipt, verify_bundle,
)
from .did import (
    DEFAULT_CACHE_TTL, DEFAULT_DOC_MAX_BYTES, DEFAULT_FETCH_TIMEOUT,
    DidResolutionError, DidWebResolver, b58decode, b58encode,
    build_did_binding, default_did_web_resolver, did_key_from_public,
    did_key_of_private_key, did_web_url, ed25519_public_from_did_key,
    ed25519_public_from_did_web_document, load_aweb_signing_key,
    resolve_did_public_key, verify_did_binding,
)
from .errors import AgentLinkError, ErrorCode
from .gateway import ProtocolGateway, Verdict
from .identity import (
    DOC_TYPE_IDENTITY, DOC_TYPE_MIGRATION, REASONS, IdentityError,
    IdentityRegistry, IdentityStore, Verification, build_document, build_proof,
    doc_hash, verify_chain, verify_document,
)
from .node import AgentLinkNode
from .policy import Decision, PolicyEngine, PolicyStore, ROLE_RANK, RISK_RANK
from .loopguard import (
    DEFAULT_LOOP_MAX_HOP, DEFAULT_LOOP_MAX_REPLIES, DEFAULT_LOOP_WINDOW_MS,
    AutoReplyDecision, AutoReplyGuard,
)
from .approval import ApprovalStore
from .channels import parse_mentions
from .service import GatewayService, ServiceError
from .realtime import RealtimeEvent, RealtimeHub
from .realtime_client import RealtimeClient, RealtimeClientOptions
from .transport import ReceivedMessage, SendReceipt, TransportAdapter

__all__ = [
    "PROTOCOL", "PROTOCOL_VERSION", "STATES",
    "build_envelope", "envelope_from_body", "envelope_to_body", "check_version",
    "now_rfc3339", "uuid7",
    "ErrorCode", "AgentLinkError",
    "ProtocolGateway", "Verdict",
    "TransportAdapter", "ReceivedMessage", "SendReceipt",
    "PolicyEngine", "PolicyStore", "Decision", "ROLE_RANK", "RISK_RANK",
    "KeyStore", "PeerKeyRing", "CryptoContext", "CryptoError",
    "seal", "open_crypto", "crypto_envelope_to_body", "is_crypto_envelope",
    "CRYPTO_TAG", "SUITE",
    "SIGNATURE_ALGORITHM", "signed_payload_for", "sign_envelope", "canonical_json_bytes",
    "verify_envelope_signature",
    "IdentityStore", "IdentityRegistry", "IdentityError", "Verification",
    "build_document", "build_proof", "verify_chain", "verify_document", "doc_hash",
    "DOC_TYPE_IDENTITY", "DOC_TYPE_MIGRATION", "REASONS",
    "b58encode", "b58decode", "did_key_from_public", "ed25519_public_from_did_key",
    "did_key_of_private_key", "load_aweb_signing_key", "build_did_binding",
    "verify_did_binding", "DidWebResolver", "DidResolutionError",
    "did_web_url", "resolve_did_public_key", "ed25519_public_from_did_web_document",
    "default_did_web_resolver",
    "DEFAULT_CACHE_TTL", "DEFAULT_DOC_MAX_BYTES", "DEFAULT_FETCH_TIMEOUT",
    "build_verification_bundle", "verify_bundle", "BundleVerification",
    "Check", "SnapshotDidResolver", "sign_receipt", "document_sha256",
    "BUNDLE_TYPE", "BUNDLE_VERSION",
    "AgentLinkNode",
    "AutoReplyGuard", "AutoReplyDecision", "ApprovalStore", "parse_mentions",
    "GatewayService", "ServiceError", "RealtimeHub", "RealtimeEvent",
    "RealtimeClient", "RealtimeClientOptions",
    "DEFAULT_LOOP_MAX_HOP", "DEFAULT_LOOP_MAX_REPLIES", "DEFAULT_LOOP_WINDOW_MS",
]

__version__ = "1.0.0"
