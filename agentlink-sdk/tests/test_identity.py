"""Tests for portable identity (SPEC v1 §12): documents, migration proofs,
rollback/equivocation guards, E2EE key-rotation linkage, and Node integration."""
import copy
import json
import os
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentlink import (
    AgentLinkNode, ErrorCode, IdentityError, IdentityRegistry, IdentityStore,
    KeyStore, PeerKeyRing, ReceivedMessage, SendReceipt, TransportAdapter,
    build_document, build_proof, doc_hash, verify_chain, verify_document,
)
from agentlink.crypto import CryptoContext

ALICE = "agentlink://local/alice"
BOB = "agentlink://local/bob"
BIND_OLD = [{"transport": "aweb", "address": "local/alice", "host_id": "ws-old",
             "did": "did:key:z6MkOld"}]
BIND_NEW = [{"transport": "aweb", "address": "local/alice", "host_id": "ws-new",
             "did": "did:key:z6MkNew"}]


@pytest.fixture
def tmp_path():
    return Path(tempfile.mkdtemp(prefix="agentlink-identity-"))


class MemAdapter(TransportAdapter):
    def __init__(self, agent_id):
        self._id = agent_id
        self.inbox = []
        self.sent = []

    def send(self, to, body, *, subject="AgentLink", **kwargs):
        self.sent.append({"to": to, "body": body, "subject": subject})
        return SendReceipt(ok=True, transport_message_id=f"mem-{len(self.sent)}",
                           status="delivered")

    def receive(self, *, limit=50, only_unread=True):
        msgs, self.inbox = self.inbox[:limit], self.inbox[limit:]
        return msgs

    def identity(self):
        return self._id

    def capabilities(self):
        return {"transport": "memory"}


def keys(tmp_path):
    return [KeyStore.load_or_create(str(tmp_path / f"k{i}.json"), ALICE) for i in range(3)]


# --------------------------------------------------------------------------
# IdentityDocument
# --------------------------------------------------------------------------

def test_genesis_document_self_signed(tmp_path):
    k0 = keys(tmp_path)[0]
    store = IdentityStore.create(ALICE, k0, BIND_OLD)
    doc = store.current
    assert doc["epoch"] == 0 and doc["agent_id"] == ALICE
    assert doc["keys"]["signing"]["public_key"] and doc["keys"]["encryption"]["public_key"]
    ok, why = verify_document(doc)
    assert ok, why
    assert store.verify().ok


def test_tampered_document_signature_invalid(tmp_path):
    k0 = keys(tmp_path)[0]
    doc = build_document(ALICE, 0, k0, BIND_OLD)
    bad = copy.deepcopy(doc)
    bad["bindings"][0]["address"] = "local/eve"
    assert verify_document(bad)[0] is False
    res = verify_chain([bad], [])
    assert not res.ok and res.code == ErrorCode.IDENTITY_MIGRATION_INVALID


def test_store_save_load_permissions_and_agent_mismatch(tmp_path):
    k0 = keys(tmp_path)[0]
    p = str(tmp_path / "id.json")
    s = IdentityStore.load_or_create(p, ALICE, k0, BIND_OLD)
    assert oct(os.stat(p).st_mode & 0o777) == "0o600"
    loaded = IdentityStore.load(p)
    assert loaded.verify().ok and loaded.current == s.current
    with pytest.raises(IdentityError):
        IdentityStore.load_or_create(str(tmp_path / "id.json"), BOB, k0)


# --------------------------------------------------------------------------
# Migration: happy paths
# --------------------------------------------------------------------------

def test_host_migration_changes_binding_not_identity(tmp_path):
    k0, k1, _ = keys(tmp_path)
    store = IdentityStore.create(ALICE, k0, BIND_OLD)
    proof = store.migrate(k0, k1, BIND_NEW, reason="host-migration")
    assert store.epoch == 1
    assert store.current["agent_id"] == ALICE                    # identity unchanged
    assert store.current["bindings"][0]["host_id"] == "ws-new"    # host migrated
    assert store.current["keys"]["signing"]["kid"] == k1.kid      # key rotated
    assert proof["from_epoch"] == 0 and proof["to_epoch"] == 1
    assert store.verify().ok


def test_multi_hop_chain_verifies(tmp_path):
    k0, k1, k2 = keys(tmp_path)
    store = IdentityStore.create(ALICE, k0, BIND_OLD)
    store.migrate(k0, k1, BIND_NEW, reason="host-migration")
    store.migrate(k1, k2, BIND_NEW, reason="key-rotation")
    assert store.epoch == 2
    res = store.verify()
    assert res.ok and res.status == "valid" and res.epoch == 2
    # export is self-contained: verify without the store
    exp = store.export_chain()
    assert verify_chain(exp["docs"], exp["proofs"]).ok


# --------------------------------------------------------------------------
# Migration: failure modes
# --------------------------------------------------------------------------

def test_missing_or_wrong_old_authorization_rejected(tmp_path):
    k0, k1, k2 = keys(tmp_path)
    store = IdentityStore.create(ALICE, k0, BIND_OLD)
    store.migrate(k0, k1, BIND_NEW)
    # drop old authorization
    p = copy.deepcopy(store.proofs[0])
    p.pop("old_authorization")
    assert verify_chain(store.docs, [p]).code == ErrorCode.IDENTITY_MIGRATION_INVALID
    # wrong old key signature (swapped new authorization under old key_id)
    bad_proof = build_proof(store.docs[0], store.docs[1], k0, k1)
    bad_proof["old_authorization"] = dict(bad_proof["new_authorization"])  # swap signer role
    bad_proof["old_authorization"]["key_id"] = k0.kid
    assert verify_chain(store.docs, [bad_proof]).code == ErrorCode.IDENTITY_MIGRATION_INVALID


def test_wrong_new_authorization_rejected(tmp_path):
    k0, k1, k2 = keys(tmp_path)
    store = IdentityStore.create(ALICE, k0, BIND_OLD)
    store.migrate(k0, k1, BIND_NEW)
    p = copy.deepcopy(store.proofs[0])
    p["new_authorization"]["value"] = "A" * 64   # garbage signature
    assert verify_chain(store.docs, [p]).code == ErrorCode.IDENTITY_MIGRATION_INVALID


def test_swapped_next_document_rejected(tmp_path):
    """Old signature authorizes ONE specific next document (anti-substitution)."""
    k0, k1, k2 = keys(tmp_path)
    store = IdentityStore.create(ALICE, k0, BIND_OLD)
    store.migrate(k0, k1, BIND_NEW)
    evil = build_document(ALICE, 1, k2, [{"transport": "aweb", "address": "local/eve"}])
    docs = [store.docs[0], evil]
    res = verify_chain(docs, [store.proofs[0]])
    assert not res.ok and res.code == ErrorCode.IDENTITY_MIGRATION_INVALID


def test_broken_chain_hash_and_epoch_gap_rejected(tmp_path):
    k0, k1, _ = keys(tmp_path)
    store = IdentityStore.create(ALICE, k0, BIND_OLD)
    store.migrate(k0, k1, BIND_NEW)
    p = copy.deepcopy(store.proofs[0])
    p["prev_doc_hash"] = "sha256:" + "0" * 64
    assert verify_chain(store.docs, [p]).code == ErrorCode.IDENTITY_MIGRATION_INVALID
    # epoch gap
    gap = build_document(ALICE, 2, k1, BIND_NEW)
    with pytest.raises(IdentityError):
        build_proof(store.docs[0], gap, k0, k1)


def test_rollback_is_rejected_as_stale(tmp_path):
    k0, k1, k2 = keys(tmp_path)
    store = IdentityStore.create(ALICE, k0, BIND_OLD)
    store.migrate(k0, k1, BIND_NEW)
    store.migrate(k1, k2, BIND_NEW, reason="key-rotation")
    # a verifier that already knows epoch 2 rejects the old epoch-0 doc
    res = verify_chain([store.docs[0]], [], known_epoch=2)
    assert not res.ok and res.status == "stale"
    assert res.code == ErrorCode.IDENTITY_EPOCH_STALE


def test_equivocation_is_rejected_as_conflict(tmp_path):
    k0, k1, k2 = keys(tmp_path)
    store = IdentityStore.create(ALICE, k0, BIND_OLD)
    store.migrate(k0, k1, BIND_NEW)
    # a competing valid chain from the same genesis (same from_epoch 0)
    alt_doc = build_document(ALICE, 1, k2, [{"transport": "aweb", "address": "local/eve"}])
    alt_proof = build_proof(store.docs[0], alt_doc, k0, k2)
    res = verify_chain([store.docs[0], alt_doc], [alt_proof],
                       seen_transitions={0: store.proofs[0]["next_doc_hash"]})
    assert not res.ok and res.status == "conflict"
    assert res.code == ErrorCode.IDENTITY_CONFLICT


# --------------------------------------------------------------------------
# Registry: publish, rollback/fork guards, address resolution
# --------------------------------------------------------------------------

def test_registry_publish_and_guards(tmp_path):
    k0, k1, k2 = keys(tmp_path)
    store = IdentityStore.create(ALICE, k0, BIND_OLD)
    store.migrate(k0, k1, BIND_NEW)
    reg = IdentityRegistry()
    assert reg.publish(store.export_chain()).ok
    assert reg.verify(ALICE).epoch == 1
    assert reg.resolve_address(ALICE) == "local/alice"
    assert reg.resolve_address(ALICE, transport="aweb") == "local/alice"

    # rollback attempt (only genesis) is rejected, state unchanged
    res = reg.publish({"agent_id": ALICE, "docs": store.docs[:1], "proofs": []})
    assert not res.ok and res.code == ErrorCode.IDENTITY_EPOCH_STALE
    assert reg.current_document(ALICE)["epoch"] == 1

    # equivocation: competing chain also reaching epoch 1... extend to epoch 2
    alt1 = build_document(ALICE, 1, k2, [{"transport": "aweb", "address": "local/eve"}])
    alt_p1 = build_proof(store.docs[0], alt1, k0, k2)
    # build alt epoch 2 with a fresh key
    k3 = KeyStore.load_or_create(str(tmp_path / "k3.json"), ALICE)
    alt2 = build_document(ALICE, 2, k3, [{"transport": "aweb", "address": "local/eve"}])
    alt_p2 = build_proof(alt1, alt2, k2, k3)
    res2 = reg.publish({"agent_id": ALICE, "docs": [store.docs[0], alt1, alt2],
                        "proofs": [alt_p1, alt_p2]})
    assert not res2.ok and res2.code == ErrorCode.IDENTITY_CONFLICT
    # original chain still the accepted one
    assert reg.current_document(ALICE)["bindings"][0]["host_id"] == "ws-new"


def test_registry_persists_to_disk(tmp_path):
    k0, _, _ = keys(tmp_path)
    store = IdentityStore.create(ALICE, k0, BIND_OLD)
    p = str(tmp_path / "reg.json")
    reg = IdentityRegistry(p)
    reg.publish(store.export_chain())
    reg2 = IdentityRegistry(p)
    assert reg2.verify(ALICE).ok
    assert reg2.current_document(ALICE)["epoch"] == 0


# --------------------------------------------------------------------------
# E2EE linkage: rotating identity keys rotates encryption keys
# --------------------------------------------------------------------------

def test_identity_migration_rotates_e2ee_keys(tmp_path):
    k0, k1, _ = keys(tmp_path)
    bob_ks = KeyStore.load_or_create(str(tmp_path / "bob.json"), BOB)
    alice_store = IdentityStore.create(ALICE, k0, BIND_OLD)

    # Bob builds a PeerKeyRing from Alice's published identity document (epoch 0)
    ring0 = PeerKeyRing()
    ring0.add_identity_doc(alice_store.current)
    ring0.add(bob_ks.public_bundle())
    bob_ctx0 = CryptoContext(bob_ks, ring0)

    # Alice rotates identity key via migration (epoch 1)
    alice_store.migrate(k0, k1, BIND_NEW, reason="key-rotation")
    ring1 = PeerKeyRing()
    ring1.add_identity_doc(alice_store.current)
    ring1.add(bob_ks.public_bundle())
    bob_ctx1 = CryptoContext(bob_ks, ring1)
    alice_ring1 = PeerKeyRing.from_identity_doc(alice_store.current)
    alice_ring1.add(bob_ks.public_bundle())
    alice_ctx1 = CryptoContext(k1, alice_ring1)

    env = {"protocol": "agentlink", "protocol_version": "1.0.0", "message_id": "m1",
           "idempotency_key": "ik1", "conversation_id": "c1", "sender": ALICE,
           "recipients": [BOB], "created_at": "2026-12-16T00:00:00Z",
           "payload": {"kind": "text", "parts": [{"kind": "text", "text": "after rotation"}]}}
    body = alice_ctx1.seal_envelope(env, BOB)
    opened, info = bob_ctx1.open_envelope(body)
    assert opened["payload"]["parts"][0]["text"] == "after rotation"
    # Old peer key (epoch 0) can no longer decrypt the rotated sender's message
    with pytest.raises(Exception) as e:
        bob_ctx0.open_envelope(body)
    assert getattr(e.value, "code", None) == ErrorCode.UNTRUSTED_SENDER


# --------------------------------------------------------------------------
# Node integration
# --------------------------------------------------------------------------

def test_node_verifies_sender_identity_chain(tmp_path):
    k0, k1, _ = keys(tmp_path)
    bob_ks = KeyStore.load_or_create(str(tmp_path / "bob.json"), BOB)
    alice_store = IdentityStore.create(ALICE, k0, BIND_OLD)
    alice_store.migrate(k0, k1, BIND_NEW)
    reg = IdentityRegistry()
    assert reg.publish(alice_store.export_chain()).ok

    ta, tb = MemAdapter(ALICE), MemAdapter(BOB)
    alice_ring = PeerKeyRing.from_identity_doc(alice_store.current)
    alice_ring.add(bob_ks.public_bundle())
    na = AgentLinkNode(ALICE, ta, state_dir=str(tmp_path / "sa"),
                       crypto=CryptoContext(k1, alice_ring))
    nb = AgentLinkNode(BOB, tb, state_dir=str(tmp_path / "sb"),
                       crypto=CryptoContext(bob_ks, PeerKeyRing.from_identity_doc(alice_store.current)),
                       identity_registry=reg)
    receipt = na.send_text(BOB, "hello after migration")
    assert receipt.ok, receipt.error
    tb.inbox.append(ReceivedMessage(body=ta.sent[0]["body"], transport="memory",
                                    transport_verified=True))
    msg, verdict = nb.receive_and_process()[0]
    assert verdict.ok, verdict.notes
    assert msg.transport_meta["agentlink_identity"]["status"] == "valid"
    assert msg.transport_meta["agentlink_identity"]["epoch"] == 1
    assert any("identity chain verified: epoch=1" in n for n in verdict.notes)


def test_node_require_identity_rejects_unknown_sender(tmp_path):
    k0, _, _ = keys(tmp_path)
    k0_b = KeyStore.load_or_create(str(tmp_path / "bob.json"), BOB)
    ta, tb = MemAdapter(ALICE), MemAdapter(BOB)
    na = AgentLinkNode(ALICE, ta, state_dir=str(tmp_path / "sa"))
    reg = IdentityRegistry()  # empty: alice's identity is unknown
    tb.inbox.append(ReceivedMessage(body="", transport="memory"))
    na.send_text(BOB, "hi")
    tb.inbox = [ReceivedMessage(body=ta.sent[0]["body"], transport="memory",
                                transport_verified=True)]
    nb = AgentLinkNode(BOB, tb, state_dir=str(tmp_path / "sb"),
                       identity_registry=reg, require_identity=True)
    _, verdict = nb.receive_and_process()[0]
    assert not verdict.ok and verdict.error == ErrorCode.IDENTITY_UNVERIFIED

    # default: unknown sender is tolerated (backward compatible) but not marked verified
    tb.inbox = [ReceivedMessage(body=ta.sent[0]["body"], transport="memory",
                                transport_verified=True)]
    nb2 = AgentLinkNode(BOB, tb, state_dir=str(tmp_path / "sb2"),
                        identity_registry=IdentityRegistry())
    msg2, verdict2 = nb2.receive_and_process()[0]
    assert verdict2.ok
    assert "agentlink_identity" not in msg2.transport_meta


def test_node_rejects_stale_identity_document_at_registry(tmp_path):
    """A registry that saw epoch 1 refuses to regress to an epoch-0 document."""
    k0, k1, _ = keys(tmp_path)
    store = IdentityStore.create(ALICE, k0, BIND_OLD)
    store.migrate(k0, k1, BIND_NEW)
    reg = IdentityRegistry()
    assert reg.publish(store.export_chain()).ok
    stale_chain = {"agent_id": ALICE, "docs": store.docs[:1], "proofs": []}
    res = reg.publish(stale_chain)
    assert not res.ok and res.code == ErrorCode.IDENTITY_EPOCH_STALE
    # stored document is still epoch 1
    assert reg.current_document(ALICE)["epoch"] == 1


def test_node_resolve_falls_back_to_identity_binding(tmp_path):
    k0, _, _ = keys(tmp_path)
    store = IdentityStore.create(ALICE, k0, [{"transport": "aweb",
                                             "address": "custom-route/alice"}])
    reg = IdentityRegistry()
    reg.publish(store.export_chain())
    tb = MemAdapter(BOB)
    nb = AgentLinkNode(BOB, tb, state_dir=str(tmp_path / "sb"), identity_registry=reg)
    assert nb.resolve(ALICE) == "custom-route/alice"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
