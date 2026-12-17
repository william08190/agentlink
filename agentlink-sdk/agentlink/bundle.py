"""Self-contained, signed verification bundles (SPEC v1 §12.6).

A bundle packages everything a third party needs to verify AgentLink evidence
offline, without an account or access to the exporter's host:

  - one or more portable identity chains (IdentityDocument + MigrationProof),
  - snapshotted `did:web` DID documents (integrity-pinned by sha256) so DID
    bindings verify with no network access,
  - signed message envelopes and optional state receipts,
  - a manifest signed by the exporter's current identity signing key covering
    the entire bundle content.

`verify_bundle()` re-checks every layer and returns a structured, human-readable
report. It never needs the private keys of the exporter or any peer.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

import jsonschema
from cryptography.hazmat.primitives.asymmetric import ed25519
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from .crypto import (
    CRYPTO_TAG, KeyStore, canonical_json_bytes, signed_payload_for,
    verify_envelope_signature,
)
from .did import (
    DidResolutionError, DidWebResolver, default_did_web_resolver, did_web_url,
    ed25519_public_from_did_web_document,
)
from .envelope import now_rfc3339
from .gateway import DEFAULT_SCHEMA_DIR
from .identity import verify_chain

BUNDLE_TYPE = "verification"
BUNDLE_VERSION = 1
_SIGNATURE_ALGORITHM = "Ed25519"
_SCHEMA_NAMES = ("common", "message", "control", "envelope", "receipt")


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(value: str) -> bytes:
    return base64.b64decode(value + "=" * (-len(value) % 4), validate=True)


def document_sha256(doc: Any) -> str:
    """Content digest of a JSON document (canonical JSON, sha256)."""
    return "sha256:" + hashlib.sha256(canonical_json_bytes(doc)).hexdigest()


def _base_did_web(did: Any) -> str:
    if not isinstance(did, str) or not did.startswith("did:web:") or "#" in did:
        raise DidResolutionError("did document snapshot key must be a base did:web DID")
    did_web_url(did)  # syntax / injection validation
    return did


# --------------------------------------------------------------------------
# Receipt signing helper (same §7 Signature shape, payload = receipt without signature)
# --------------------------------------------------------------------------

def sign_receipt(receipt: dict[str, Any], keystore: KeyStore) -> dict[str, Any]:
    """Return a copy of `receipt` carrying a §7-style Ed25519 signature."""
    if not isinstance(receipt, dict):
        raise ValueError("receipt must be an object")
    payload = signed_payload_for(receipt)
    sig = {
        "signed_payload": payload,
        "value": _b64e(keystore.s_priv.sign(payload.encode("utf-8"))),
        "key_id": keystore.kid,
        "algorithm": _SIGNATURE_ALGORITHM,
    }
    out = {k: v for k, v in receipt.items() if k != "signature"}
    out["signature"] = sig
    return out


# --------------------------------------------------------------------------
# Offline did:web resolver backed by snapshotted DID documents
# --------------------------------------------------------------------------

class SnapshotDidResolver:
    """Offline `did:web` resolver over integrity-pinned DID document snapshots.

    Each entry is `{did, url, retrieved_at, sha256, document}` where `sha256`
    is `document_sha256(document)`. Unknown DIDs fail; nothing hits the network.
    """

    def __init__(self, did_documents: Iterable[dict[str, Any]]):
        self._docs: dict[str, dict[str, Any]] = {}
        for entry in did_documents:
            if not isinstance(entry, dict):
                raise DidResolutionError("DID snapshot entry must be an object")
            did = entry.get("did")
            base = _base_did_web(did)
            doc = entry.get("document")
            if not isinstance(doc, dict):
                raise DidResolutionError(f"snapshot {base}: document must be an object")
            if doc.get("id") != base:
                raise DidResolutionError(
                    f"snapshot {base}: document id {doc.get('id')!r} does not match")
            digest = document_sha256(doc)
            if entry.get("sha256") != digest:
                raise DidResolutionError(f"snapshot {base}: sha256 digest mismatch")
            if base in self._docs:
                raise DidResolutionError(f"duplicate DID snapshot: {base}")
            self._docs[base] = copy.deepcopy(doc)

    def resolve_document(self, did: str) -> dict[str, Any]:
        if not isinstance(did, str) or not did.startswith("did:web:"):
            raise DidResolutionError("not a did:web DID")
        base = did.split("#", 1)[0]
        doc = self._docs.get(base)
        if doc is None:
            raise DidResolutionError(f"no offline DID document snapshot for {base}")
        return copy.deepcopy(doc)

    def resolve_public_key(self, did: str) -> bytes:
        return ed25519_public_from_did_web_document(self.resolve_document(did), did)


# --------------------------------------------------------------------------
# JSON Schema helper (structure only; mirrors ProtocolGateway's loading)
# --------------------------------------------------------------------------

class _SchemaChecker:
    def __init__(self, schema_dir: Optional[str] = None):
        directory = schema_dir or DEFAULT_SCHEMA_DIR
        self.schemas: dict[str, dict[str, Any]] = {}
        for name in _SCHEMA_NAMES:
            with open(os.path.join(directory, f"{name}.schema.json"), encoding="utf-8") as fh:
                self.schemas[f"{name}.schema.json"] = json.load(fh)
        registry = Registry().with_resources(
            [(s.get("$id", f"https://agentlink.dev/schemas/v1/{n}"),
              Resource.from_contents(s, default_specification=DRAFT202012))
             for n, s in self.schemas.items()]
        )
        for n, s in self.schemas.items():
            registry = registry.with_resource(
                n, Resource.from_contents(s, default_specification=DRAFT202012))
        self.registry = registry

    def validate(self, schema_file: str, instance: Any) -> Optional[str]:
        validator = jsonschema.Draft202012Validator(
            self.schemas[schema_file], registry=self.registry)
        errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.path))
        if not errors:
            return None
        e = errors[0]
        loc = "/".join(str(x) for x in e.absolute_path)
        return f"{loc}: {e.message}" if loc else e.message


# --------------------------------------------------------------------------
# Bundle construction
# --------------------------------------------------------------------------

def _collect_did_web_dids(chains: list[dict[str, Any]],
                          expected_dids: dict[str, str]) -> list[str]:
    found: set[str] = set()
    for chain in chains:
        for doc in chain.get("docs", []) or []:
            if not isinstance(doc, dict):
                continue
            db = doc.get("did_binding")
            if isinstance(db, dict) and isinstance(db.get("did"), str) \
                    and db["did"].startswith("did:web:"):
                try:
                    found.add(_base_did_web(db["did"]))
                except DidResolutionError:
                    pass
    for did in expected_dids.values():
        if isinstance(did, str) and did.startswith("did:web:"):
            found.add(did.split("#", 1)[0])
    return sorted(found)


def _is_encrypted_envelope(env: Any) -> bool:
    return isinstance(env, dict) and env.get("crypto") == CRYPTO_TAG


def _normalize_message(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise ValueError("message item must be an envelope or {envelope, receipts}")
    if "envelope" in item and isinstance(item.get("envelope"), dict):
        env = item["envelope"]
        receipts = item.get("receipts", [])
        if receipts is None:
            receipts = []
        if not isinstance(receipts, list):
            raise ValueError("message receipts must be a list")
    else:
        env = item
        receipts = []
    if _is_encrypted_envelope(env):
        raise ValueError(
            "E2EE encrypted envelopes cannot be exported as verifiable evidence; "
            "export the decrypted §3 envelope from the recipient instead")
    return {"envelope": copy.deepcopy(env),
            "receipts": [copy.deepcopy(r) for r in receipts]}


def build_verification_bundle(
    chains: Any,
    *,
    keystore: KeyStore,
    messages: Optional[Iterable[Any]] = None,
    snapshot_did_web: bool = True,
    did_resolver: Optional[DidWebResolver] = None,
    require_did_binding: bool = False,
    expected_dids: Optional[dict[str, str]] = None,
    require_did_host_match: bool = False,
    created_at: Optional[str] = None,
) -> dict[str, Any]:
    """Build and sign a self-contained verification bundle.

    `chains`: an exported chain ({agent_id, docs, proofs}) or list of them.
    `keystore`: the exporter's current KeyStore; its key must match the latest
    document (epoch) of the chain for `keystore.agent_id` — it signs the manifest.
    `messages`: plaintext §3 envelopes (optionally signed) or
    `{envelope, receipts}` objects. Sealed §11 crypto envelopes are rejected.
    `snapshot_did_web`: embed integrity-pinned did:web DID documents for every
    did:web referenced by the chains or `expected_dids` (needs `did_resolver`
    or network access to the DID host).
    """
    if isinstance(chains, dict):
        chain_list = [chains]
    elif isinstance(chains, list) and chains:
        chain_list = list(chains)
    else:
        raise ValueError("chains must be an exported chain or a non-empty list of chains")
    exported: list[dict[str, Any]] = []
    for chain in chain_list:
        if not isinstance(chain, dict) or not isinstance(chain.get("docs"), list) \
                or not isinstance(chain.get("proofs", []), list) \
                or not isinstance(chain.get("agent_id"), str) or not chain["agent_id"]:
            raise ValueError("each chain must be {agent_id, docs, proofs}")
        exported.append({
            "agent_id": chain["agent_id"],
            "docs": copy.deepcopy(chain["docs"]),
            "proofs": copy.deepcopy(chain.get("proofs", [])),
        })
    exporter_chain = next((c for c in exported if c["agent_id"] == keystore.agent_id), None)
    if exporter_chain is None:
        raise ValueError(f"no identity chain in bundle for exporter {keystore.agent_id}")
    if not exporter_chain["docs"] or not isinstance(exporter_chain["docs"][-1], dict):
        raise ValueError("exporter chain has no documents")
    latest = exporter_chain["docs"][-1]
    signing = (latest.get("keys") or {}).get("signing") or {}
    if latest.get("agent_id") != keystore.agent_id:
        raise ValueError("exporter chain document agent_id mismatch")
    if signing.get("kid") != keystore.kid or \
            signing.get("public_key") != _b64e(keystore.s_pub):
        raise ValueError(
            "keystore does not match the latest identity document signing key "
            "(rotate the chain or use the current epoch keystore)")

    expected: dict[str, str] = {}
    for agent, did in (expected_dids or {}).items():
        if not isinstance(agent, str) or not isinstance(did, str) or not agent or not did:
            raise ValueError("expected_dids must map agent_id -> did string")
        expected[agent] = did

    created = created_at or now_rfc3339()
    retrieved_at = created
    snapshots: list[dict[str, Any]] = []
    if snapshot_did_web:
        dids = _collect_did_web_dids(exported, expected)
        if dids:
            resolver = did_resolver or default_did_web_resolver()
            for did in dids:
                doc = resolver.resolve_document(did)
                snapshots.append({
                    "did": did,
                    "url": did_web_url(did),
                    "retrieved_at": retrieved_at,
                    "sha256": document_sha256(doc),
                    "document": copy.deepcopy(doc),
                })

    normalized_messages = [_normalize_message(m) for m in (messages or [])]
    bundle: dict[str, Any] = {
        "protocol": "agentlink",
        "bundle_type": BUNDLE_TYPE,
        "version": BUNDLE_VERSION,
        "created_at": created,
        "exporter": {
            "agent_id": keystore.agent_id,
            "epoch": latest.get("epoch"),
            "key_id": keystore.kid,
        },
        "verification_policy": {
            "require_did_binding": bool(require_did_binding),
            "expected_dids": expected,
            "require_did_host_match": bool(require_did_host_match),
        },
        "identities": exported,
        "did_documents": snapshots,
        "messages": normalized_messages,
    }
    content_digest = document_sha256(bundle)
    payload = {
        "bundle_type": BUNDLE_TYPE,
        "version": BUNDLE_VERSION,
        "created_at": created,
        "exporter_agent_id": keystore.agent_id,
        "content_digest": content_digest,
    }
    signed_payload = canonical_json_bytes(payload).decode("utf-8")
    bundle["manifest"] = {
        "payload": payload,
        "signature": {
            "signed_payload": signed_payload,
            "value": _b64e(keystore.s_priv.sign(signed_payload.encode("utf-8"))),
            "key_id": keystore.kid,
            "algorithm": _SIGNATURE_ALGORITHM,
        },
    }
    return bundle


# --------------------------------------------------------------------------
# Verification report
# --------------------------------------------------------------------------

@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail}


@dataclass
class BundleVerification:
    ok: bool
    checks: list[Check] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checks": [c.to_dict() for c in self.checks],
            "summary": self.summary,
            "errors": list(self.errors),
        }

    def to_text(self) -> str:
        lines = [
            f"AgentLink Verification Bundle: {'PASS' if self.ok else 'FAIL'}",
        ]
        exporter = self.summary.get("exporter")
        if exporter:
            lines.append(
                f"Exporter: {exporter} (epoch={self.summary.get('exporter_epoch')}, "
                f"key={self.summary.get('exporter_key_id')})")
        if self.summary:
            agents = self.summary.get("agents") or {}
            agent_bits = []
            if isinstance(agents, dict):
                for aid, info in agents.items():
                    if isinstance(info, dict):
                        state = "valid" if info.get("ok") else str(info.get("status", "invalid"))
                        agent_bits.append(f"{aid} epoch={info.get('epoch')} {state}")
            agents_text = f"agents={len(agents)}"
            if agent_bits:
                agents_text += " (" + "; ".join(agent_bits) + ")"
            lines.append(
                "Summary: "
                f"{agents_text}, "
                f"did_documents={self.summary.get('did_documents', 0)}, "
                f"messages={self.summary.get('messages', 0)}, "
                f"receipts={self.summary.get('receipts', 0)} "
                f"(signed={self.summary.get('signed_receipts', 0)})")
        lines.append("Checks:")
        for check in self.checks:
            status = "PASS" if check.ok else "FAIL"
            detail = f" — {check.detail}" if check.detail else ""
            lines.append(f"  [{status}] {check.name}{detail}")
        if self.errors:
            lines.append("Errors:")
            for err in self.errors:
                lines.append(f"  - {err}")
        return "\n".join(lines)


def _latest_doc(chain: Any) -> Optional[dict[str, Any]]:
    if not isinstance(chain, dict):
        return None
    docs = chain.get("docs")
    if not isinstance(docs, list) or not docs or not isinstance(docs[-1], dict):
        return None
    return docs[-1]


def _find_doc_by_key_id(chain: dict[str, Any], key_id: str) -> Optional[dict[str, Any]]:
    docs = chain.get("docs")
    if not isinstance(docs, list):
        return None
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        if ((doc.get("keys") or {}).get("signing") or {}).get("kid") == key_id:
            return doc
    return None


def verify_bundle(
    bundle: Any,
    *,
    resolver: Any = None,
    expected_dids: Optional[dict[str, str]] = None,
    require_did_binding: Optional[bool] = None,
    require_did_host_match: Optional[bool] = None,
    schema_dir: Optional[str] = None,
) -> BundleVerification:
    """Verify a bundle offline (or with an injected live `resolver`).

    `resolver`: optional live `DidWebResolver` (e.g. with `allowed_domains`).
    When omitted, `did:web` bindings are checked strictly against the bundle's
    integrity-pinned `did_documents` snapshots — no network is touched.
    `expected_dids` / `require_*` arguments override the bundle's advisory
    `verification_policy` (a verifier should pin trust anchors out-of-band).
    """
    checks: list[Check] = []
    errors: list[str] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append(Check(name, bool(ok), detail))
        if not ok:
            errors.append(f"{name}: {detail}")

    def finish(summary: Optional[dict[str, Any]] = None) -> BundleVerification:
        return BundleVerification(
            ok=bool(checks) and all(c.ok for c in checks) and not errors,
            checks=checks, summary=summary or {}, errors=errors)

    # ---- format ---------------------------------------------------------
    if not isinstance(bundle, dict):
        add("format", False, "bundle must be a JSON object")
        return finish()
    problems = []
    if bundle.get("protocol") != "agentlink":
        problems.append("protocol must be 'agentlink'")
    if bundle.get("bundle_type") != BUNDLE_TYPE:
        problems.append(f"bundle_type must be '{BUNDLE_TYPE}'")
    if bundle.get("version") != BUNDLE_VERSION:
        problems.append(f"version must be {BUNDLE_VERSION}")
    if not isinstance(bundle.get("created_at"), str) or not bundle.get("created_at"):
        problems.append("created_at must be a non-empty string")
    if not isinstance(bundle.get("exporter"), dict):
        problems.append("exporter must be an object")
    if not isinstance(bundle.get("verification_policy"), dict):
        problems.append("verification_policy must be an object")
    if not isinstance(bundle.get("identities"), list) or not bundle.get("identities"):
        problems.append("identities must be a non-empty array")
    if not isinstance(bundle.get("did_documents"), list):
        problems.append("did_documents must be an array")
    if not isinstance(bundle.get("messages"), list):
        problems.append("messages must be an array")
    if not isinstance(bundle.get("manifest"), dict):
        problems.append("manifest must be an object")
    if problems:
        add("format", False, "; ".join(problems))
        return finish()
    add("format", True, "protocol=agentlink bundle_type=verification version=1")

    policy = bundle["verification_policy"]
    if not isinstance(policy.get("expected_dids", {}), dict):
        add("format", False, "verification_policy.expected_dids must be an object")
        return finish()
    merged_expected: dict[str, str] = {}
    for source in (policy.get("expected_dids") or {}, expected_dids or {}):
        for agent, did in source.items():
            if isinstance(agent, str) and isinstance(did, str) and agent and did:
                merged_expected[agent] = did
    req_binding = bool(policy.get("require_did_binding", False)) \
        if require_did_binding is None else bool(require_did_binding)
    req_host = bool(policy.get("require_did_host_match", False)) \
        if require_did_host_match is None else bool(require_did_host_match)

    identities = bundle["identities"]
    chains_by_agent: dict[str, dict[str, Any]] = {}
    for entry in identities:
        if isinstance(entry, dict) and isinstance(entry.get("agent_id"), str):
            chains_by_agent.setdefault(entry["agent_id"], entry)

    # ---- did document snapshots ----------------------------------------
    snapshot_entries: list[dict[str, Any]] = []
    snapshot_problems: list[str] = []
    seen_dids: set[str] = set()
    for i, entry in enumerate(bundle["did_documents"]):
        try:
            if not isinstance(entry, dict):
                raise DidResolutionError("entry must be an object")
            base = _base_did_web(entry.get("did"))
            if base in seen_dids:
                raise DidResolutionError(f"duplicate snapshot for {base}")
            doc = entry.get("document")
            if not isinstance(doc, dict):
                raise DidResolutionError(f"{base}: document must be an object")
            if doc.get("id") != base:
                raise DidResolutionError(
                    f"{base}: document id {doc.get('id')!r} does not match")
            if entry.get("url") != did_web_url(base):
                raise DidResolutionError(f"{base}: url does not match did:web derivation")
            if entry.get("sha256") != document_sha256(doc):
                raise DidResolutionError(f"{base}: sha256 digest mismatch")
            if not isinstance(entry.get("retrieved_at"), str) or not entry.get("retrieved_at"):
                raise DidResolutionError(f"{base}: retrieved_at missing")
            seen_dids.add(base)
            snapshot_entries.append(entry)
        except Exception as ex:
            snapshot_problems.append(f"did_documents[{i}]: {ex}")
    if snapshot_problems:
        add("did_documents", False, "; ".join(snapshot_problems)[:600])
    else:
        add("did_documents", True,
            f"{len(snapshot_entries)} did:web snapshot(s) integrity verified")

    snapshot_resolver: Any = SnapshotDidResolver(snapshot_entries)
    effective_resolver = resolver if resolver is not None else snapshot_resolver

    # ---- manifest signature --------------------------------------------
    try:
        manifest = bundle["manifest"]
        payload = manifest.get("payload")
        sig = manifest.get("signature")
        unsigned = {k: v for k, v in bundle.items() if k != "manifest"}
        digest = document_sha256(unsigned)
        if not isinstance(payload, dict) or not isinstance(sig, dict):
            raise ValueError("manifest must contain payload and signature objects")
        expected_payload = {
            "bundle_type": bundle["bundle_type"],
            "version": bundle["version"],
            "created_at": bundle["created_at"],
            "exporter_agent_id": bundle["exporter"].get("agent_id"),
            "content_digest": digest,
        }
        if payload != expected_payload:
            raise ValueError("manifest payload does not match bundle content digest/fields")
        if sig.get("algorithm") != _SIGNATURE_ALGORITHM:
            raise ValueError("manifest signature algorithm must be Ed25519")
        if not isinstance(sig.get("value"), str) or not isinstance(sig.get("key_id"), str):
            raise ValueError("manifest signature malformed")
        if sig.get("signed_payload") != canonical_json_bytes(payload).decode("utf-8"):
            raise ValueError("manifest signed_payload does not match canonical payload")
        exporter_id = bundle["exporter"].get("agent_id")
        exporter_chain = chains_by_agent.get(exporter_id)
        latest = _latest_doc(exporter_chain)
        if latest is None:
            raise ValueError(f"exporter identity chain {exporter_id!r} not found in bundle")
        signing = (latest.get("keys") or {}).get("signing") or {}
        if bundle["exporter"].get("epoch") != latest.get("epoch"):
            raise ValueError("exporter epoch does not match latest identity document")
        if bundle["exporter"].get("key_id") != signing.get("kid") or \
                sig.get("key_id") != signing.get("kid"):
            raise ValueError("manifest key_id does not match exporter's current signing key")
        pub = ed25519.Ed25519PublicKey.from_public_bytes(
            _b64d(signing.get("public_key", "")))
        pub.verify(_b64d(sig["value"]), sig["signed_payload"].encode("utf-8"))
        add("manifest", True,
            f"Ed25519 signature valid over canonical content ({digest[:24]}...)")
    except Exception as ex:
        add("manifest", False, str(ex))

    # ---- identity chains ------------------------------------------------
    identity_results: dict[str, dict[str, Any]] = {}
    identity_problems: list[str] = []
    seen_agents: set[str] = set()
    for i, entry in enumerate(identities):
        try:
            if not isinstance(entry, dict):
                raise ValueError("chain must be an object")
            agent_id = entry.get("agent_id")
            docs = entry.get("docs")
            proofs = entry.get("proofs", [])
            if not isinstance(agent_id, str) or not agent_id:
                raise ValueError("chain agent_id missing")
            if agent_id in seen_agents:
                raise ValueError(f"duplicate identity chain for {agent_id}")
            seen_agents.add(agent_id)
            if not isinstance(docs, list) or not docs or not isinstance(docs[0], dict):
                raise ValueError(f"{agent_id}: docs must be a non-empty array")
            if docs[0].get("agent_id") != agent_id:
                raise ValueError(f"{agent_id}: genesis document agent_id mismatch")
            if not isinstance(proofs, list):
                raise ValueError(f"{agent_id}: proofs must be an array")
            ver = verify_chain(
                docs, proofs,
                require_did_binding=req_binding,
                expected_did=merged_expected.get(agent_id),
                resolver=effective_resolver,
                require_did_host_match=req_host,
            )
            identity_results[agent_id] = {
                "ok": ver.ok, "status": ver.status, "epoch": ver.epoch,
                "code": ver.code, "message": ver.message,
            }
            if not ver.ok:
                identity_problems.append(
                    f"{agent_id}: {ver.status}"
                    + (f" ({ver.code})" if ver.code else "")
                    + (f": {ver.message}" if ver.message else ""))
        except Exception as ex:
            identity_problems.append(f"identities[{i}]: {ex}")
    if identity_problems:
        add("identities", False, "; ".join(identity_problems)[:800])
    else:
        brief = ", ".join(
            f"{aid} epoch={r['epoch']}" for aid, r in identity_results.items())
        add("identities", True, f"{len(identity_results)} chain(s) valid ({brief})")

    # ---- messages & receipts -------------------------------------------
    schema: Optional[_SchemaChecker] = None
    schema_error: Optional[str] = None
    try:
        schema = _SchemaChecker(schema_dir)
    except Exception as ex:  # pragma: no cover
        schema_error = f"cannot load protocol schemas: {ex}"

    total_receipts = 0
    signed_receipts = 0
    seen_message_ids: set[str] = set()
    if schema_error:
        add("messages", False, schema_error)
    for i, item in enumerate(bundle["messages"]):
        label = f"message[{i}]"
        try:
            if not isinstance(item, dict) or not isinstance(item.get("envelope"), dict):
                raise ValueError("message entry must be {envelope, receipts}")
            env = item["envelope"]
            receipts = item.get("receipts", [])
            if not isinstance(receipts, list):
                raise ValueError("receipts must be an array")
            if _is_encrypted_envelope(env):
                raise ValueError(
                    "encrypted E2EE envelope cannot be verified without recipient key")
            err = schema.validate("envelope.schema.json", env) if schema else None
            if err:
                raise ValueError(f"envelope schema: {err}")
            if env.get("control") is not None:
                err = schema.validate("control.schema.json", env["control"]) if schema else None
                if err:
                    raise ValueError(f"control schema: {err}")
            mid = env.get("message_id")
            if not isinstance(mid, str) or not mid:
                raise ValueError("envelope message_id missing")
            if mid in seen_message_ids:
                raise ValueError(f"duplicate message_id {mid}")
            seen_message_ids.add(mid)
            sender = env.get("sender")
            sender_chain = chains_by_agent.get(sender) if isinstance(sender, str) else None
            if sender_chain is None:
                raise ValueError(f"sender identity chain {sender!r} not in bundle")
            sig = env.get("signature")
            if not isinstance(sig, dict):
                raise ValueError("envelope has no signature")
            key_id = sig.get("key_id")
            signer_doc = _find_doc_by_key_id(sender_chain, key_id) \
                if isinstance(key_id, str) else None
            if signer_doc is None:
                raise ValueError(f"signing key {key_id!r} not found in sender identity chain")
            pub_b64 = ((signer_doc.get("keys") or {}).get("signing") or {}).get("public_key", "")
            ok_sig, why = verify_envelope_signature(env, pub_b64, key_id=key_id)
            if not ok_sig:
                raise ValueError(f"envelope signature invalid: {why}")
            for j, receipt in enumerate(receipts):
                total_receipts += 1
                if not isinstance(receipt, dict):
                    raise ValueError(f"receipt[{j}] must be an object")
                err = schema.validate("receipt.schema.json", receipt) if schema else None
                if err:
                    raise ValueError(f"receipt[{j}] schema: {err}")
                if receipt.get("message_id") != mid:
                    raise ValueError(f"receipt[{j}] message_id does not match envelope")
                if "signature" in receipt:
                    rsig = receipt.get("signature")
                    actor = receipt.get("actor")
                    actor_chain = chains_by_agent.get(actor) if isinstance(actor, str) else None
                    if actor_chain is None:
                        raise ValueError(
                            f"receipt[{j}] signed by {actor!r} but actor identity chain not in bundle")
                    if not isinstance(rsig, dict):
                        raise ValueError(f"receipt[{j}] signature malformed")
                    rkey = rsig.get("key_id")
                    rdoc = _find_doc_by_key_id(actor_chain, rkey) \
                        if isinstance(rkey, str) else None
                    if rdoc is None:
                        raise ValueError(
                            f"receipt[{j}] signing key {rkey!r} not found in actor identity chain")
                    rpub = ((rdoc.get("keys") or {}).get("signing") or {}).get("public_key", "")
                    ok_r, why_r = verify_envelope_signature(receipt, rpub, key_id=rkey)
                    if not ok_r:
                        raise ValueError(f"receipt[{j}] signature invalid: {why_r}")
                    signed_receipts += 1
            add(label, True,
                f"{mid} from {sender} signature valid, receipts={len(receipts)}")
        except Exception as ex:
            add(label, False, str(ex)[:500])

    if not bundle["messages"] and not schema_error:
        add("messages", True, "0 messages")

    summary = {
        "exporter": bundle["exporter"].get("agent_id"),
        "exporter_epoch": bundle["exporter"].get("epoch"),
        "exporter_key_id": bundle["exporter"].get("key_id"),
        "agents": identity_results,
        "did_documents": len(snapshot_entries),
        "messages": len(bundle["messages"]),
        "receipts": total_receipts,
        "signed_receipts": signed_receipts,
    }
    return finish(summary)
