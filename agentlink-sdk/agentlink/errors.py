"""Structured error codes for the AgentLink protocol (SPEC v1 §9)."""
from __future__ import annotations


class ErrorCode:
    PROTOCOL_UNSUPPORTED = "ERR_PROTOCOL_UNSUPPORTED"
    INVALID_ENVELOPE = "ERR_INVALID_ENVELOPE"
    IDENTITY_UNVERIFIED = "ERR_IDENTITY_UNVERIFIED"
    DUPLICATE = "ERR_DUPLICATE"
    FORBIDDEN = "ERR_FORBIDDEN"
    APPROVAL_REQUIRED = "ERR_APPROVAL_REQUIRED"      # HTTP 428 analogue
    APPROVAL_DENIED = "ERR_APPROVAL_DENIED"
    EXPIRED = "ERR_EXPIRED"
    PAYLOAD_TOO_LARGE = "ERR_PAYLOAD_TOO_LARGE"
    RATE_LIMIT = "ERR_RATE_LIMIT"
    DECRYPT_FAILED = "ERR_DECRYPT_FAILED"          # SPEC §11 AEAD / AAD failure
    KEY_NOT_FOUND = "ERR_KEY_NOT_FOUND"            # SPEC §11 fail-closed, no downgrade
    UNTRUSTED_SENDER = "ERR_UNTRUSTED_SENDER"      # SPEC §11 app signature failure
    IDENTITY_MIGRATION_INVALID = "ERR_IDENTITY_MIGRATION_INVALID"  # SPEC §12 chain invalid
    IDENTITY_EPOCH_STALE = "ERR_IDENTITY_EPOCH_STALE"              # SPEC §12 rollback attempt
    IDENTITY_CONFLICT = "ERR_IDENTITY_CONFLICT"                    # SPEC §12 equivocation
    DID_ASSERTION_INVALID = "ERR_DID_ASSERTION_INVALID"            # SPEC §12.5 DID key binding

    ALL = frozenset({
        PROTOCOL_UNSUPPORTED, INVALID_ENVELOPE, IDENTITY_UNVERIFIED, DUPLICATE,
        FORBIDDEN, APPROVAL_REQUIRED, APPROVAL_DENIED, EXPIRED,
        PAYLOAD_TOO_LARGE, RATE_LIMIT,
        DECRYPT_FAILED, KEY_NOT_FOUND, UNTRUSTED_SENDER,
        IDENTITY_MIGRATION_INVALID, IDENTITY_EPOCH_STALE, IDENTITY_CONFLICT,
        DID_ASSERTION_INVALID,
    })


class AgentLinkError(Exception):
    """Base exception carrying a structured protocol error code."""

    def __init__(self, code: str, message: str = ""):
        if code not in ErrorCode.ALL:
            raise ValueError(f"unknown AgentLink error code: {code}")
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {self.message}")
