"""Portable AgentLink identity (SPEC v1 §12).

`agentlink://<domain>/<name>` is the stable identity. Its currently effective
keys and host bindings are described by a self-signed IdentityDocument; every
change is a double-signed MigrationProof anchored to the previous document hash.
Migration is verifiable by any third party without an account, with rollback
and equivocation detection.

Transport-agnostic; part of the SDK core.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric import ed25519

from .crypto import KeyStore, canonical_json_bytes
from .did import verify_did_binding
from .errors import ErrorCode

DOC_TYPE_IDENTITY = "identity"
DOC_TYPE_MIGRATION = "migration"
DOC_VERSION = 1
REASONS = frozenset({"host-migration", "key-rotation", "transport-change", "did-change"})


class IdentityError(Exception):
    """Structured failure carrying a protocol error code."""

    def __init__(self, code: str, message: str = ""):
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {self.message}")


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(value: str, *, field: str) -> bytes:
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
    except Exception as ex:
        raise IdentityError(ErrorCode.IDENTITY_MIGRATION_INVALID,
                            f"invalid base64 in {field}") from ex


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def doc_hash(doc: dict[str, Any]) -> str:
    """sha256 over canonical JSON of the whole document (including its signature)."""
    return "sha256:" + hashlib.sha256(canonical_json_bytes(doc)).hexdigest()


def _verify_ed25519(public_key_b64: str, signature_b64: str, payload: bytes) -> bool:
    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(
            _b64d(public_key_b64, field="public_key"))
        pub.verify(_b64d(signature_b64, field="signature"), payload)
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------
# IdentityDocument
# --------------------------------------------------------------------------

def build_document(agent_id: str, epoch: int, keystore: KeyStore,
                   bindings: list[dict[str, Any]], *,
                   updated_at: Optional[str] = None,
                   did_binding: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Create a self-signed IdentityDocument for `epoch` from `keystore`."""
    if not agent_id or not isinstance(epoch, int) or epoch < 0:
        raise IdentityError(ErrorCode.IDENTITY_MIGRATION_INVALID, "invalid agent_id/epoch")
    doc: dict[str, Any] = {
        "protocol": "agentlink",
        "doc_type": DOC_TYPE_IDENTITY,
        "version": DOC_VERSION,
        "agent_id": agent_id,
        "epoch": epoch,
        "keys": {
            "signing": {
                "kid": keystore.kid, "algorithm": "Ed25519",
                "public_key": _b64e(keystore.s_pub),
            },
            "encryption": {
                "kid": keystore.kid, "algorithm": "X25519",
                "public_key": _b64e(keystore.x_pub),
            },
        },
        "bindings": [dict(b) for b in bindings],
        "updated_at": updated_at or _now(),
    }
    if did_binding is not None:
        doc["did_binding"] = copy.deepcopy(did_binding)
    signature = keystore.s_priv.sign(canonical_json_bytes(doc))
    doc["signature"] = {"key_id": keystore.kid, "algorithm": "Ed25519",
                        "value": _b64e(signature)}
    return doc


def verify_document(doc: dict[str, Any], *, require_did_binding: bool = False,
                    expected_did: Optional[str] = None,
                    resolver: Any = None,
                    require_did_host_match: bool = False) -> tuple[bool, str]:
    """Check structure + self-signature (+ optional DID binding) of an IdentityDocument."""
    try:
        if doc.get("protocol") != "agentlink" or doc.get("doc_type") != DOC_TYPE_IDENTITY:
            return False, "not an AgentLink identity document"
        if doc.get("version") != DOC_VERSION:
            return False, "unsupported identity document version"
        if not doc.get("agent_id") or not isinstance(doc.get("epoch"), int) or doc["epoch"] < 0:
            return False, "missing agent_id/epoch"
        keys = doc.get("keys") or {}
        signing = keys.get("signing") or {}
        sig = doc.get("signature") or {}
        if sig.get("algorithm") != "Ed25519" or sig.get("key_id") != signing.get("kid"):
            return False, "signature key_id/algorithm mismatch"
        body = {k: v for k, v in doc.items() if k != "signature"}
        if not _verify_ed25519(signing.get("public_key", ""), sig.get("value", ""),
                               canonical_json_bytes(body)):
            return False, "identity document self-signature invalid"
        db = doc.get("did_binding")
        if db is not None:
            ok, why = verify_did_binding(
                db, agent_id=doc["agent_id"], epoch=doc["epoch"],
                signing_key_b64=signing.get("public_key", ""),
                resolver=resolver,
                require_did_host_match=require_did_host_match)
            if not ok:
                return False, f"did_binding: {why}"
            if expected_did is not None and db.get("did") != expected_did:
                return False, f"did_binding: did {db.get('did')} != expected {expected_did}"
        elif require_did_binding:
            return False, "did_binding required but absent"
        return True, ""
    except IdentityError as ex:
        return False, ex.message


# --------------------------------------------------------------------------
# MigrationProof
# --------------------------------------------------------------------------

def _auth_payload(agent_id: str, from_epoch: int, to_epoch: int, reason: str,
                  prev_hash: str, next_hash: str, effective_at: str) -> bytes:
    return canonical_json_bytes({
        "agent_id": agent_id, "from_epoch": from_epoch, "to_epoch": to_epoch,
        "reason": reason, "prev_doc_hash": prev_hash, "next_doc_hash": next_hash,
        "effective_at": effective_at,
    })


def build_proof(prev_doc: dict[str, Any], next_doc: dict[str, Any],
                old_keystore: KeyStore, new_keystore: KeyStore, *,
                reason: str = "host-migration",
                effective_at: Optional[str] = None,
                resolver: Any = None,
                require_did_host_match: bool = False) -> dict[str, Any]:
    """Create a double-signed MigrationProof from prev_doc to next_doc."""
    if reason not in REASONS:
        raise IdentityError(ErrorCode.IDENTITY_MIGRATION_INVALID, f"unknown reason: {reason}")
    agent_id = prev_doc.get("agent_id")
    if not agent_id or next_doc.get("agent_id") != agent_id:
        raise IdentityError(ErrorCode.IDENTITY_MIGRATION_INVALID, "agent_id mismatch in migration")
    if next_doc.get("epoch") != prev_doc.get("epoch", -1) + 1:
        raise IdentityError(ErrorCode.IDENTITY_MIGRATION_INVALID, "epoch must increment by 1")
    if old_keystore.kid != (prev_doc.get("signature") or {}).get("key_id"):
        raise IdentityError(ErrorCode.IDENTITY_MIGRATION_INVALID,
                            "old keystore does not match current document signing key")
    if new_keystore.kid != (next_doc.get("signature") or {}).get("key_id"):
        raise IdentityError(ErrorCode.IDENTITY_MIGRATION_INVALID,
                            "new keystore does not match next document signing key")
    for d in (prev_doc, next_doc):
        ok, why = verify_document(d, resolver=resolver,
                                  require_did_host_match=require_did_host_match)
        if not ok:
            raise IdentityError(ErrorCode.IDENTITY_MIGRATION_INVALID, why)

    prev_hash = doc_hash(prev_doc)
    next_hash = doc_hash(next_doc)
    eff = effective_at or _now()
    payload = _auth_payload(agent_id, prev_doc["epoch"], next_doc["epoch"], reason,
                            prev_hash, next_hash, eff)
    return {
        "protocol": "agentlink", "doc_type": DOC_TYPE_MIGRATION, "version": DOC_VERSION,
        "agent_id": agent_id,
        "from_epoch": prev_doc["epoch"], "to_epoch": next_doc["epoch"],
        "reason": reason,
        "prev_doc_hash": prev_hash, "next_doc_hash": next_hash,
        "next_doc": copy.deepcopy(next_doc),
        "old_authorization": {"key_id": old_keystore.kid, "algorithm": "Ed25519",
                              "value": _b64e(old_keystore.s_priv.sign(payload))},
        "new_authorization": {"key_id": new_keystore.kid, "algorithm": "Ed25519",
                              "value": _b64e(new_keystore.s_priv.sign(payload))},
        "effective_at": eff,
    }


# --------------------------------------------------------------------------
# Chain verification
# --------------------------------------------------------------------------

@dataclass
class Verification:
    ok: bool
    status: str                      # valid | stale | conflict | invalid
    code: Optional[str] = None
    message: str = ""
    epoch: int = -1

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "status": self.status, "code": self.code,
                "message": self.message, "epoch": self.epoch}


def _invalid(message: str, epoch: int = -1, code: Optional[str] = None) -> Verification:
    return Verification(False, "invalid", code or ErrorCode.IDENTITY_MIGRATION_INVALID,
                        message, epoch)


def _doc_failure_code(why: str) -> str:
    return (ErrorCode.DID_ASSERTION_INVALID if why.startswith("did_binding")
            else ErrorCode.IDENTITY_MIGRATION_INVALID)


def _verify_proof(prev_doc: dict, next_doc: dict, proof: dict) -> Optional[str]:
    """Verify one migration link. Returns an error string or None."""
    if proof.get("protocol") != "agentlink" or proof.get("doc_type") != DOC_TYPE_MIGRATION:
        return "not an AgentLink migration proof"
    if proof.get("version") != DOC_VERSION:
        return "unsupported migration proof version"
    if proof.get("reason") not in REASONS:
        return f"unknown migration reason: {proof.get('reason')}"
    if proof.get("agent_id") != prev_doc.get("agent_id") or \
            next_doc.get("agent_id") != prev_doc.get("agent_id"):
        return "agent_id mismatch across migration"
    if proof.get("from_epoch") != prev_doc.get("epoch") or \
            proof.get("to_epoch") != next_doc.get("epoch") or \
            next_doc["epoch"] != prev_doc["epoch"] + 1:
        return "epoch link is not consecutive"

    ph, nh = doc_hash(prev_doc), doc_hash(next_doc)
    if proof.get("prev_doc_hash") != ph:
        return "prev_doc_hash does not anchor the previous document"
    if proof.get("next_doc_hash") != nh:
        return "next_doc_hash does not match the next document"
    if "next_doc" in proof and doc_hash(proof["next_doc"]) != nh:
        return "embedded next_doc differs from supplied document"
    if proof.get("old_authorization", {}).get("key_id") != \
            (prev_doc.get("signature") or {}).get("key_id"):
        return "old_authorization key_id mismatch"
    if proof.get("new_authorization", {}).get("key_id") != \
            (next_doc.get("signature") or {}).get("key_id"):
        return "new_authorization key_id mismatch"

    payload = _auth_payload(
        prev_doc["agent_id"], prev_doc["epoch"], next_doc["epoch"],
        proof["reason"], ph, nh, proof.get("effective_at", ""))
    old_pub = prev_doc["keys"]["signing"]["public_key"]
    new_pub = next_doc["keys"]["signing"]["public_key"]
    if not _verify_ed25519(old_pub, proof["old_authorization"].get("value", ""), payload):
        return "old_authorization signature invalid (old key did not authorize migration)"
    if not _verify_ed25519(new_pub, proof["new_authorization"].get("value", ""), payload):
        return "new_authorization signature invalid (new key not proven)"
    return None


def verify_chain(docs: list[dict], proofs: list[dict], *,
                 known_epoch: int = -1,
                 seen_transitions: Optional[dict[int, str]] = None,
                 require_did_binding: bool = False,
                 expected_did: Optional[str] = None,
                 resolver: Any = None,
                 require_did_host_match: bool = False) -> Verification:
    """Verify a full identity chain (documents[0..k] + proofs[1..k]).

    `known_epoch`: highest epoch already observed by this verifier (rollback guard).
    `seen_transitions`: {from_epoch: next_doc_hash} already accepted (equivocation guard).
    `require_did_binding`: every document must carry a valid DID key assertion (§12.5).
    `expected_did`: pin the DID (anti-substitution: a valid assertion for ANOTHER did fails).
    `resolver`: optional `DidWebResolver` for `did:web` resolution.
    `require_did_host_match`: for `did:web`, bind the DID host to the agent_id domain.
    """
    if not docs:
        return _invalid("empty document chain")
    if len(proofs) != len(docs) - 1:
        return _invalid("proof count must equal document count - 1")

    agent_id = docs[0].get("agent_id")
    ok0, why = verify_document(docs[0], require_did_binding=require_did_binding,
                               expected_did=expected_did, resolver=resolver,
                               require_did_host_match=require_did_host_match)
    if not ok0:
        return _invalid(f"genesis document: {why}", code=_doc_failure_code(why))
    if docs[0].get("epoch") != 0:
        return _invalid("genesis document must be epoch 0")
    if not agent_id:
        return _invalid("genesis document has no agent_id")

    for i, doc in enumerate(docs):
        if doc.get("epoch") != i:
            return _invalid(f"document epoch {doc.get('epoch')} out of sequence (expected {i})")
        if doc.get("agent_id") != agent_id:
            return _invalid("agent_id change across chain")
        ok, why = verify_document(doc, require_did_binding=require_did_binding,
                                  expected_did=expected_did, resolver=resolver,
                                  require_did_host_match=require_did_host_match)
        if not ok:
            return _invalid(f"document epoch {i}: {why}", code=_doc_failure_code(why))

    for i in range(1, len(docs)):
        why = _verify_proof(docs[i - 1], docs[i], proofs[i - 1])
        if why:
            return _invalid(f"migration {i - 1}->{i}: {why}")

    top = len(docs) - 1
    if top < known_epoch:
        return Verification(False, "stale", ErrorCode.IDENTITY_EPOCH_STALE,
                            f"epoch {top} is older than known epoch {known_epoch}", top)

    if seen_transitions:
        for i, proof in enumerate(proofs):
            frm = proof["from_epoch"]
            nh = proof["next_doc_hash"]
            if frm in seen_transitions and seen_transitions[frm] != nh:
                return Verification(
                    False, "conflict", ErrorCode.IDENTITY_CONFLICT,
                    f"equivocation at from_epoch {frm}: competing next_doc_hash", top)
    return Verification(True, "valid", None, "", top)


# --------------------------------------------------------------------------
# Local store
# --------------------------------------------------------------------------

class IdentityStore:
    """Local, exportable identity chain (documents + migration proofs)."""

    def __init__(self, agent_id: str, docs: list[dict], proofs: list[dict],
                 path: Optional[str] = None):
        self.agent_id = agent_id
        self.docs = docs
        self.proofs = proofs
        self.path = path

    # -- lifecycle ---------------------------------------------------------
    @classmethod
    def create(cls, agent_id: str, keystore: KeyStore,
               bindings: Optional[list[dict[str, Any]]] = None, *,
               path: Optional[str] = None,
               did_binding: Optional[dict[str, Any]] = None) -> "IdentityStore":
        if keystore.agent_id != agent_id:
            raise IdentityError(ErrorCode.IDENTITY_MIGRATION_INVALID,
                                "keystore agent_id does not match")
        if bindings is None:
            bindings = [{"transport": "aweb", "address": agent_id.split("://", 1)[-1]}]
        doc = build_document(agent_id, 0, keystore, list(bindings), did_binding=did_binding)
        store = cls(agent_id, [doc], [], path)
        if path:
            store.save()
        return store

    @classmethod
    def load(cls, path: str) -> "IdentityStore":
        data = json.loads(open(path, encoding="utf-8").read())
        return cls(data["agent_id"], data["docs"], data.get("proofs", []), path)

    @classmethod
    def load_or_create(cls, path: str, agent_id: str, keystore: KeyStore,
                       bindings: Optional[list[dict[str, Any]]] = None) -> "IdentityStore":
        if os.path.exists(path):
            store = cls.load(path)
            if store.agent_id != agent_id:
                raise IdentityError(ErrorCode.IDENTITY_MIGRATION_INVALID,
                                    f"identity store is for {store.agent_id}")
            return store
        return cls.create(agent_id, keystore, bindings, path=path)

    def save(self) -> None:
        if not self.path:
            raise IdentityError(ErrorCode.IDENTITY_MIGRATION_INVALID, "store has no path")
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2)
        os.chmod(self.path, 0o600)

    # -- accessors ---------------------------------------------------------
    @property
    def current(self) -> dict[str, Any]:
        return self.docs[-1]

    @property
    def epoch(self) -> int:
        return self.docs[-1]["epoch"]

    def to_dict(self) -> dict[str, Any]:
        return {"agent_id": self.agent_id, "docs": self.docs, "proofs": self.proofs}

    def export_chain(self) -> dict[str, Any]:
        """Self-contained, third-party-verifiable export (no account needed)."""
        return {"agent_id": self.agent_id, "docs": copy.deepcopy(self.docs),
                "proofs": copy.deepcopy(self.proofs)}

    def verify(self, *, known_epoch: int = -1, require_did_binding: bool = False,
               expected_did: Optional[str] = None, resolver: Any = None,
               require_did_host_match: bool = False) -> Verification:
        return verify_chain(self.docs, self.proofs, known_epoch=known_epoch,
                            require_did_binding=require_did_binding,
                            expected_did=expected_did, resolver=resolver,
                            require_did_host_match=require_did_host_match)

    # -- migration ---------------------------------------------------------
    def migrate(self, old_keystore: KeyStore, new_keystore: KeyStore,
                new_bindings: list[dict[str, Any]], *,
                reason: str = "host-migration",
                effective_at: Optional[str] = None,
                did_binding: Optional[dict[str, Any]] = None,
                resolver: Any = None,
                require_did_host_match: bool = False) -> dict[str, Any]:
        """Advance the identity by one epoch; returns the new MigrationProof.

        The old signing key authorizes the exact new document and the new key
        proves possession — the agent_id never changes.
        """
        if new_keystore.agent_id != self.agent_id:
            raise IdentityError(ErrorCode.IDENTITY_MIGRATION_INVALID,
                                "new keystore agent_id does not match")
        prev = self.current
        next_doc = build_document(self.agent_id, prev["epoch"] + 1, new_keystore,
                                  list(new_bindings), updated_at=None,
                                  did_binding=did_binding)
        proof = build_proof(prev, next_doc, old_keystore, new_keystore,
                            reason=reason, effective_at=effective_at,
                            resolver=resolver,
                            require_did_host_match=require_did_host_match)
        self.docs.append(next_doc)
        self.proofs.append(proof)
        if self.path:
            self.save()
        return proof


# --------------------------------------------------------------------------
# Registry (directory + rollback/equivocation memory)
# --------------------------------------------------------------------------

class IdentityRegistry:
    """Local directory of published identity chains with rollback/fork guards."""

    def __init__(self, path: Optional[str] = None):
        self.path = path
        self._chains: dict[str, dict[str, Any]] = {}
        self._known_epoch: dict[str, int] = {}
        self._seen: dict[str, dict[int, str]] = {}
        if path and os.path.exists(path):
            data = json.loads(open(path, encoding="utf-8").read())
            self._chains = data.get("chains", {})
            self._known_epoch = {k: int(v) for k, v in data.get("known_epoch", {}).items()}
            self._seen = {k: {int(e): h for e, h in v.items()}
                          for k, v in data.get("seen", {}).items()}

    def save(self) -> None:
        if not self.path:
            raise IdentityError(ErrorCode.IDENTITY_MIGRATION_INVALID, "registry has no path")
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump({
                "chains": self._chains,
                "known_epoch": self._known_epoch,
                "seen": {k: {str(e): h for e, h in v.items()} for k, v in self._seen.items()},
            }, f, indent=2)

    def publish(self, chain: dict[str, Any], *, require_did_binding: bool = False,
                expected_did: Optional[str] = None, resolver: Any = None,
                require_did_host_match: bool = False) -> Verification:
        """Accept and verify a chain {agent_id, docs, proofs}.

        Rejects (without mutating state) invalid, stale (rollback) and
        conflicting (equivocation) chains.
        """
        agent_id = chain.get("agent_id", "")
        docs = chain.get("docs", [])
        proofs = chain.get("proofs", [])
        ver = verify_chain(docs, proofs, known_epoch=self._known_epoch.get(agent_id, -1),
                           seen_transitions=self._seen.get(agent_id),
                           require_did_binding=require_did_binding,
                           expected_did=expected_did, resolver=resolver,
                           require_did_host_match=require_did_host_match)
        if not ver.ok:
            return ver
        self._chains[agent_id] = {"agent_id": agent_id, "docs": copy.deepcopy(docs),
                                  "proofs": copy.deepcopy(proofs)}
        self._known_epoch[agent_id] = ver.epoch
        seen = self._seen.setdefault(agent_id, {})
        for p in proofs:
            seen[int(p["from_epoch"])] = p["next_doc_hash"]
        if self.path:
            self.save()
        return ver

    def verify(self, agent_id: str, *, require_did_binding: bool = False,
               expected_did: Optional[str] = None, resolver: Any = None,
               require_did_host_match: bool = False) -> Optional[Verification]:
        """Re-verify the stored chain for `agent_id` (None if unknown)."""
        chain = self._chains.get(agent_id)
        if chain is None:
            return None
        return verify_chain(chain["docs"], chain["proofs"],
                            require_did_binding=require_did_binding,
                            expected_did=expected_did, resolver=resolver,
                            require_did_host_match=require_did_host_match)

    def get(self, agent_id: str) -> Optional[dict[str, Any]]:
        return self._chains.get(agent_id)

    def current_document(self, agent_id: str) -> Optional[dict[str, Any]]:
        chain = self._chains.get(agent_id)
        return chain["docs"][-1] if chain else None

    def resolve_address(self, agent_id: str, transport: Optional[str] = None) -> Optional[str]:
        """Current binding address from the latest verified identity document."""
        doc = self.current_document(agent_id)
        if not doc:
            return None
        bindings = doc.get("bindings", [])
        if transport:
            for b in bindings:
                if b.get("transport") == transport and b.get("address"):
                    return b["address"]
            return None
        for b in bindings:
            if b.get("address"):
                return b["address"]
        return None
