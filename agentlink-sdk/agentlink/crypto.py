"""Application-layer E2EE for the AgentLink protocol (SPEC v1 §11).

The transport (including its database operator) is untrusted: it only ever sees
a small routing header plus AEAD ciphertext. Only the recipient's private key
can recover the plaintext envelope and its embedded application signature.

Suite: al-e2ee-v1.x25519-hkdf-sha256-aes256gcm-ed25519
  - X25519 ephemeral ECDH (per-message sender key, forward secrecy)
  - HKDF-SHA256 key derivation, bound to both identities and the ephemeral key
  - AES-256-GCM with AAD over the routing header (tamper-evident)
  - Ed25519 application signature INSIDE the ciphertext (invisible to server)

This module is transport-agnostic and part of the SDK core.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from typing import Any, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import ErrorCode

CRYPTO_TAG = "al-e2ee-v1"
SUITE = "al-e2ee-v1.x25519-hkdf-sha256-aes256gcm-ed25519"
HKDF_INFO = b"agentlink-e2ee-v1"
AAD_FIELDS = ("protocol", "crypto", "from", "to", "kid", "ephemeral_pub", "nonce", "suite")


class CryptoError(Exception):
    """Structured failure carrying a protocol error code."""

    def __init__(self, code: str, message: str = ""):
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {self.message}")


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic JSON bytes for signing and AAD construction."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(value: str, *, field: str) -> bytes:
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
    except Exception as ex:
        raise CryptoError(ErrorCode.DECRYPT_FAILED, f"invalid base64 in {field}") from ex


def _pub_raw(key: Any) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _derive_key(shared: bytes, epk: bytes, recipient_pub: bytes,
                sender: str, recipient: str) -> bytes:
    """HKDF-SHA256 bound to ephemeral key, recipient key and both identities."""
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=epk + recipient_pub,
        info=HKDF_INFO + canonical_json_bytes({"from": sender, "to": recipient}),
    ).derive(shared)


class KeyStore:
    """A self-custodial keypair set (X25519 encrypt + Ed25519 sign) on local disk."""

    def __init__(self, agent_id: str, x_priv: x25519.X25519PrivateKey,
                 s_priv: ed25519.Ed25519PrivateKey, kid: str):
        self.agent_id = agent_id
        self.x_priv = x_priv
        self.s_priv = s_priv
        self.kid = kid

    @property
    def x_pub(self) -> bytes:
        return _pub_raw(self.x_priv.public_key())

    @property
    def s_pub(self) -> bytes:
        return _pub_raw(self.s_priv.public_key())

    def public_bundle(self) -> dict[str, str]:
        """The shareable public half (publish via DID/identity service in prod)."""
        return {
            "agent_id": self.agent_id,
            "kid": self.kid,
            "x25519_public": _b64e(self.x_pub),
            "ed25519_public": _b64e(self.s_pub),
        }

    def to_dict(self) -> dict[str, str]:
        return {
            "agent_id": self.agent_id,
            "kid": self.kid,
            "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "x25519_private": _b64e(self.x_priv.private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                serialization.NoEncryption())),
            "x25519_public": _b64e(self.x_pub),
            "ed25519_private": _b64e(self.s_priv.private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                serialization.NoEncryption())),
            "ed25519_public": _b64e(self.s_pub),
        }

    @classmethod
    def load_or_create(cls, path: str, agent_id: str) -> "KeyStore":
        if os.path.exists(path):
            data = json.loads(open(path, encoding="utf-8").read())
            if data.get("agent_id") != agent_id:
                raise CryptoError(ErrorCode.KEY_NOT_FOUND,
                                  f"keystore belongs to {data.get('agent_id')}, not {agent_id}")
            return cls(
                agent_id,
                x25519.X25519PrivateKey.from_private_bytes(_b64d(data["x25519_private"], field="x25519_private")),
                ed25519.Ed25519PrivateKey.from_private_bytes(_b64d(data["ed25519_private"], field="ed25519_private")),
                data["kid"],
            )
        x = x25519.X25519PrivateKey.generate()
        s = ed25519.Ed25519PrivateKey.generate()
        kid = "al-key-" + hashlib.sha256(_pub_raw(s.public_key())).hexdigest()[:16]
        store = cls(agent_id, x, s, kid)
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(store.to_dict(), f, indent=2)
        os.chmod(path, 0o600)
        return store


class PeerKeyRing:
    """Pluggable peer public-key directory. Default: a local JSON file.

    Production deployments should bind bundles to signed DID key assertions;
    a plain local file does not by itself prevent key-substitution attacks.
    """

    def __init__(self, bundles: Optional[dict[str, dict[str, str]]] = None):
        self._bundles = dict(bundles or {})

    @classmethod
    def load(cls, path: str) -> "PeerKeyRing":
        if not os.path.exists(path):
            return cls()
        data = json.loads(open(path, encoding="utf-8").read())
        return cls(data.get("peers", data if isinstance(data, dict) else {}))

    def save(self, path: str) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"peers": self._bundles}, f, indent=2)

    def add(self, bundle: dict[str, str]) -> None:
        self._bundles[bundle["agent_id"]] = bundle

    def get(self, agent_id: str) -> Optional[dict[str, str]]:
        return self._bundles.get(agent_id)

    def add_identity_doc(self, doc: dict[str, Any]) -> None:
        """Populate a peer bundle from a SPEC §12 IdentityDocument.

        Migrating/rotating the identity document therefore updates the E2EE
        peer keys: call again with the latest verified document.
        """
        keys = doc.get("keys") or {}
        self.add({
            "agent_id": doc["agent_id"],
            "kid": keys["signing"]["kid"],
            "x25519_public": keys["encryption"]["public_key"],
            "ed25519_public": keys["signing"]["public_key"],
        })

    @classmethod
    def from_identity_doc(cls, doc: dict[str, Any]) -> "PeerKeyRing":
        ring = cls()
        ring.add_identity_doc(doc)
        return ring

    def __len__(self) -> int:
        return len(self._bundles)


def is_crypto_envelope(body: str) -> bool:
    """Cheap check used by the node before deciding how to parse a body."""
    try:
        d = json.loads(body)
        return isinstance(d, dict) and d.get("crypto") == CRYPTO_TAG
    except Exception:
        return False


def _aad(env: dict[str, str]) -> bytes:
    return canonical_json_bytes({k: env[k] for k in AAD_FIELDS})


# --------------------------------------------------------------------------
# Unified signature model (SPEC §7): the SAME Signature structure is used for
# a plaintext envelope (`envelope.signature`) and inside E2EE
# (`app_signature` in the ciphertext).
# --------------------------------------------------------------------------

SIGNATURE_ALGORITHM = "Ed25519"


def signed_payload_for(envelope: dict[str, Any]) -> str:
    """§7 `signed_payload`: canonical JSON of the envelope without `signature`."""
    body = {k: v for k, v in envelope.items() if k != "signature"}
    return canonical_json_bytes(body).decode("utf-8")


def sign_envelope(envelope: dict[str, Any], keystore: "KeyStore") -> dict[str, Any]:
    """Return a copy of `envelope` carrying a §7 Signature (signed_payload intact)."""
    payload = signed_payload_for(envelope)
    signature = {
        "signed_payload": payload,
        "value": _b64e(keystore.s_priv.sign(payload.encode("utf-8"))),
        "key_id": keystore.kid,
        "algorithm": SIGNATURE_ALGORITHM,
    }
    out = {k: v for k, v in envelope.items() if k != "signature"}
    out["signature"] = signature
    return out


def verify_envelope_signature(envelope: dict[str, Any], public_key_b64: str,
                              *, key_id: Optional[str] = None) -> tuple[bool, str]:
    """Verify a §7 Signature against an Ed25519 public key (base64 raw 32 bytes)."""
    sig = envelope.get("signature")
    if not isinstance(sig, dict):
        return False, "missing signature"
    if sig.get("algorithm") != SIGNATURE_ALGORITHM:
        return False, f"unsupported signature algorithm: {sig.get('algorithm')}"
    if key_id is not None and sig.get("key_id") != key_id:
        return False, "signature key_id does not match signer key"
    payload = sig.get("signed_payload")
    if not isinstance(payload, str) or payload != signed_payload_for(envelope):
        return False, "signed_payload does not match canonical envelope"
    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(
            _b64d(public_key_b64, field="public_key"))
        pub.verify(_b64d(sig.get("value", ""), field="signature"), payload.encode("utf-8"))
    except Exception:
        return False, "signature verification failed"
    return True, ""


def seal(envelope: dict[str, Any], sender: KeyStore,
         recipient_bundle: dict[str, str]) -> dict[str, str]:
    """Wrap a plaintext §3 envelope into a §11 CryptoEnvelope (dict)."""
    recipient_id = recipient_bundle["agent_id"]
    recipient_pub = _b64d(recipient_bundle["x25519_public"], field="recipient x25519_public")

    # 1. per-message ephemeral X25519 keypair -> forward secrecy
    esk = x25519.X25519PrivateKey.generate()
    epk = _pub_raw(esk.public_key())
    shared = esk.exchange(x25519.X25519PublicKey.from_public_bytes(recipient_pub))
    key = _derive_key(shared, epk, recipient_pub, sender.agent_id, recipient_id)

    # 2. §7 Signature lives INSIDE the ciphertext (same structure as envelope.signature)
    app_sig = sign_envelope(envelope, sender)["signature"]
    inner = {"envelope": envelope, "app_signature": app_sig}
    nonce = secrets.token_bytes(12)

    out = {
        "protocol": "agentlink",
        "crypto": CRYPTO_TAG,
        "from": sender.agent_id,
        "to": recipient_id,
        "kid": sender.kid,
        "ephemeral_pub": _b64e(epk),
        "nonce": _b64e(nonce),
        "suite": SUITE,
    }
    out["ciphertext"] = _b64e(AESGCM(key).encrypt(nonce, canonical_json_bytes(inner), _aad(out)))
    return out


def crypto_envelope_to_body(env: dict[str, str]) -> str:
    return json.dumps(env, sort_keys=True, separators=(",", ":"))


def open_crypto(body: str | dict[str, str], recipient: KeyStore,
                peers: PeerKeyRing) -> tuple[dict[str, Any], dict[str, Any]]:
    """Open a CryptoEnvelope. Returns (plaintext_envelope, crypto_info).

    Raises CryptoError with a structured protocol error code on any failure.
    Failures are NEVER downgraded to plaintext (SPEC §11.4).
    """
    env = json.loads(body) if isinstance(body, str) else dict(body)
    if env.get("crypto") != CRYPTO_TAG or env.get("protocol") != "agentlink":
        raise CryptoError(ErrorCode.INVALID_ENVELOPE, "not an AgentLink crypto envelope")
    if env.get("suite") != SUITE:
        raise CryptoError(ErrorCode.PROTOCOL_UNSUPPORTED, f"unsupported suite: {env.get('suite')}")
    if env.get("to") != recipient.agent_id:
        raise CryptoError(ErrorCode.DECRYPT_FAILED, "envelope not addressed to this agent")

    sender_id = env.get("from", "")
    epk = _b64d(env["ephemeral_pub"], field="ephemeral_pub")
    nonce = _b64d(env["nonce"], field="nonce")
    if len(nonce) != 12:
        raise CryptoError(ErrorCode.DECRYPT_FAILED, "nonce must be 12 bytes")

    try:
        # Malformed/low-order public keys raise ValueError; never leak a raw
        # exception (or a plaintext fallback) to the caller.
        shared = recipient.x_priv.exchange(x25519.X25519PublicKey.from_public_bytes(epk))
        key = _derive_key(shared, epk, recipient.x_pub, sender_id, recipient.agent_id)
    except Exception as ex:
        raise CryptoError(ErrorCode.DECRYPT_FAILED,
                          "invalid ephemeral public key / key derivation failed") from ex
    try:
        inner = json.loads(AESGCM(key).decrypt(
            nonce, _b64d(env["ciphertext"], field="ciphertext"), _aad(env)))
    except Exception as ex:
        raise CryptoError(ErrorCode.DECRYPT_FAILED,
                          "AEAD authentication failed (tampered header or ciphertext)") from ex

    envelope = inner.get("envelope")
    if not isinstance(envelope, dict):
        raise CryptoError(ErrorCode.INVALID_ENVELOPE, "decrypted inner payload has no envelope")

    # Trust is established only AFTER authenticated decryption: a tampered
    # `from` header already fails AEAD (it is bound into both AAD and HKDF info).
    bundle = peers.get(sender_id)
    if not bundle:
        raise CryptoError(ErrorCode.UNTRUSTED_SENDER, f"no public key bundle for {sender_id}")

    # Application signature verification, bound to the routing header identity.
    # Accepts the unified §7 Signature object; legacy bare-base64 values are
    # still verified (backward compatible with P1-E2EE ciphertexts).
    app_sig = inner.get("app_signature")
    if isinstance(app_sig, dict):
        probe = dict(envelope)
        probe["signature"] = app_sig
        ok, why = verify_envelope_signature(probe, bundle["ed25519_public"],
                                            key_id=bundle.get("kid"))
        if not ok:
            raise CryptoError(ErrorCode.UNTRUSTED_SENDER,
                              f"application signature invalid: {why}")
    elif isinstance(app_sig, str):
        try:
            sig_pub = ed25519.Ed25519PublicKey.from_public_bytes(
                _b64d(bundle["ed25519_public"], field="ed25519_public"))
            sig_pub.verify(_b64d(app_sig, field="app_signature"),
                           canonical_json_bytes(envelope))
        except Exception as ex:
            raise CryptoError(ErrorCode.UNTRUSTED_SENDER,
                              "application signature invalid or signer mismatch") from ex
    else:
        raise CryptoError(ErrorCode.UNTRUSTED_SENDER, "missing application signature")

    info = {
        "crypto": CRYPTO_TAG, "suite": SUITE, "kid": bundle.get("kid"),
        "from": sender_id, "to": recipient.agent_id,
        "app_signature_verified": True,
        "plaintext_visible_to_transport": False,
    }
    return envelope, info


class CryptoContext:
    """The single object AgentLinkNode needs to enable E2EE."""

    def __init__(self, keystore: KeyStore, peer_ring: PeerKeyRing):
        self.keystore = keystore
        self.peer_ring = peer_ring

    @property
    def agent_id(self) -> str:
        return self.keystore.agent_id

    def seal_envelope(self, envelope: dict[str, Any], recipient_id: str) -> str:
        """Serialize a §3 envelope into a §11 CryptoEnvelope body.

        Fail closed: missing recipient key is an error, never a plaintext fallback.
        """
        bundle = self.peer_ring.get(recipient_id)
        if not bundle:
            raise CryptoError(
                ErrorCode.KEY_NOT_FOUND,
                f"no x25519 public key for {recipient_id}; refusing to send plaintext")
        return crypto_envelope_to_body(seal(envelope, self.keystore, bundle))

    def open_envelope(self, body: str) -> tuple[dict[str, Any], dict[str, Any]]:
        return open_crypto(body, self.keystore, self.peer_ring)
