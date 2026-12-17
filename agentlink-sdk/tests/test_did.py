"""Tests for DID public-key assertion binding (SPEC §12.5)."""
import copy
import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentlink import (
    ErrorCode, IdentityStore, KeyStore, build_document, verify_chain, verify_document,
)
from agentlink.did import (
    b58decode, b58encode, build_did_binding, did_key_from_public,
    did_key_of_private_key, ed25519_public_from_did_key, load_aweb_signing_key,
    verify_did_binding,
)
from cryptography.hazmat.primitives.asymmetric import ed25519

ALICE = "agentlink://local/alice"
BIND = [{"transport": "aweb", "address": "local/alice", "host_id": "ws", "did": "did:key:zTest"}]
POC = os.path.normpath(os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "..", "agentlink-poc"))


def _keys(tmp):
    ks = KeyStore.load_or_create(os.path.join(tmp, "id.json"), ALICE)
    return ks


def _did_priv(seed_byte=7):
    return ed25519.Ed25519PrivateKey.from_private_bytes(bytes([seed_byte]) * 32)


def test_base58_and_did_key_roundtrip():
    for seed in (b"\x01" * 32, b"\x00" * 32, bytes(range(32))):
        assert b58decode(b58encode(seed)) == seed
    pub = _did_priv().public_key().public_bytes_raw() if hasattr(
        _did_priv().public_key(), "public_bytes_raw") else None
    from cryptography.hazmat.primitives import serialization as ser
    raw = _did_priv().public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    did = did_key_from_public(raw)
    assert did.startswith("did:key:z6Mk")
    assert ed25519_public_from_did_key(did) == raw
    with pytest.raises(ValueError):
        ed25519_public_from_did_key("did:key:not-z")
    with pytest.raises(ValueError):
        ed25519_public_from_did_key("did:web:example.com")


def test_did_binding_roundtrip():
    ks = _keys(tempfile.mkdtemp(prefix="did-"))
    dp = _did_priv()
    did = did_key_of_private_key(dp)
    b = build_did_binding(ALICE, 0, _b64(ks.s_pub), dp, did=did)
    assert b["did"] == did and b["payload"] == {
        "agent_id": ALICE, "epoch": 0, "signing_key": _b64(ks.s_pub), "did": did}
    ok, why = verify_did_binding(b, agent_id=ALICE, epoch=0, signing_key_b64=_b64(ks.s_pub))
    assert ok, why


def _b64(b):
    import base64
    return base64.b64encode(b).decode()


def test_did_binding_rejects_field_tampering():
    ks = _keys(tempfile.mkdtemp(prefix="did-"))
    dp = _did_priv()
    base = build_did_binding(ALICE, 0, _b64(ks.s_pub), dp)

    for name, mut in [
        ("agent_id", lambda b: b["payload"].update(agent_id="agentlink://local/eve")),
        ("epoch", lambda b: b["payload"].update(epoch=1)),
        ("signing_key", lambda b: b["payload"].update(signing_key="AAAA")),
        ("did", lambda b: (b.update(did=did_key_of_private_key(_did_priv(9))),
                           b["payload"].update(did=b["did"]))),
        ("signature", lambda b: b["signature"].update(value="AAAA")),
    ]:
        bad = copy.deepcopy(base)
        mut(bad)
        ok, _ = verify_did_binding(bad, agent_id=ALICE, epoch=0, signing_key_b64=_b64(ks.s_pub))
        assert ok is False, name


def test_wrong_did_private_key_rejected():
    ks = _keys(tempfile.mkdtemp(prefix="did-"))
    alice_did_priv = _did_priv(1)
    b = build_did_binding(ALICE, 0, _b64(ks.s_pub), _did_priv(2))
    # attacker re-labels the binding as alice's DID without possessing her key
    b["did"] = did_key_of_private_key(alice_did_priv)
    b["payload"]["did"] = b["did"]
    ok, _ = verify_did_binding(b, agent_id=ALICE, epoch=0, signing_key_b64=_b64(ks.s_pub))
    assert ok is False


def test_document_carries_did_binding_and_require_flag():
    ks = _keys(tempfile.mkdtemp(prefix="did-"))
    dp = _did_priv()
    did = did_key_of_private_key(dp)
    b = build_did_binding(ALICE, 0, _b64(ks.s_pub), dp)
    doc = build_document(ALICE, 0, ks, BIND, did_binding=b)
    assert verify_document(doc)[0] is True
    assert verify_document(doc, require_did_binding=True, expected_did=did)[0] is True
    assert verify_document(doc, expected_did=did_key_of_private_key(_did_priv(9)))[0] is False

    # doc without assertion fails when required
    plain = build_document(ALICE, 0, ks, BIND)
    assert verify_document(plain, require_did_binding=True)[0] is False
    res = verify_chain([plain], [], require_did_binding=True)
    assert not res.ok and res.code == ErrorCode.DID_ASSERTION_INVALID


def test_store_chain_with_did_binding_and_migration():
    tmp = tempfile.mkdtemp(prefix="did-")
    ks0 = KeyStore.load_or_create(os.path.join(tmp, "k0.json"), ALICE)
    ks1 = KeyStore.load_or_create(os.path.join(tmp, "k1.json"), ALICE)
    dp = _did_priv()
    did = did_key_of_private_key(dp)

    b0 = build_did_binding(ALICE, 0, _b64(ks0.s_pub), dp)
    store = IdentityStore.create(ALICE, ks0, BIND, did_binding=b0)
    assert store.verify(require_did_binding=True, expected_did=did).ok

    # migration without a fresh assertion (epoch mismatch would be caught)
    store.migrate(ks0, ks1, BIND)
    assert not store.verify(require_did_binding=True).ok
    # the stale epoch-0 binding cannot be replayed into epoch 1
    stale = copy.deepcopy(b0)
    stale_doc = build_document(ALICE, 1, ks1, BIND, did_binding=stale)
    store2 = IdentityStore.create(ALICE, ks0, BIND, did_binding=b0)
    store2.docs.append(stale_doc)
    # proof not needed for the document check; verify_document catches epoch mismatch directly
    assert verify_document(stale_doc, require_did_binding=True)[0] is False


def test_store_migration_with_fresh_did_binding_verifies():
    tmp = tempfile.mkdtemp(prefix="did-")
    ks0 = KeyStore.load_or_create(os.path.join(tmp, "k0.json"), ALICE)
    ks1 = KeyStore.load_or_create(os.path.join(tmp, "k1.json"), ALICE)
    dp = _did_priv()
    did = did_key_of_private_key(dp)
    store = IdentityStore.create(ALICE, ks0, BIND,
                                 did_binding=build_did_binding(ALICE, 0, _b64(ks0.s_pub), dp))
    store.migrate(ks0, ks1, BIND,
                  did_binding=build_did_binding(ALICE, 1, _b64(ks1.s_pub), dp))
    res = store.verify(require_did_binding=True, expected_did=did)
    assert res.ok, res.message


def test_attacker_rebuilt_chain_with_own_did_rejected_when_did_pinned():
    """Substituting a whole valid chain works only if the verifier does not pin the DID."""
    tmp = tempfile.mkdtemp(prefix="did-")
    alice_k = KeyStore.load_or_create(os.path.join(tmp, "a.json"), ALICE)
    alice_did = _did_priv(1)
    alice_did_str = did_key_of_private_key(alice_did)

    attacker_k = KeyStore.load_or_create(os.path.join(tmp, "x.json"), ALICE)
    attacker_did = _did_priv(2)
    fake_doc = build_document(
        ALICE, 0, attacker_k, BIND,
        did_binding=build_did_binding(ALICE, 0, _b64(attacker_k.s_pub), attacker_did))
    assert verify_chain([fake_doc], [], require_did_binding=True).ok          # valid by itself
    res = verify_chain([fake_doc], [], require_did_binding=True, expected_did=alice_did_str)
    assert not res.ok and res.code == ErrorCode.DID_ASSERTION_INVALID


def test_real_aweb_signing_key_asserts_did():
    """Read alice's real `.aw/signing.key`; its did:key must match the workspace."""
    key_path = os.path.join(POC, "workspaces", "alice", ".aw", "signing.key")
    if not os.path.exists(key_path):
        pytest.skip("alice aWeb workspace not present")
    dp = load_aweb_signing_key(key_path)
    did = did_key_of_private_key(dp)
    assert did.startswith("did:key:z6Mk")

    ks = KeyStore.load_or_create(os.path.join(tempfile.mkdtemp(prefix="did-"), "id.json"), ALICE)
    b = build_did_binding(ALICE, 0, _b64(ks.s_pub), dp)
    store = IdentityStore.create(ALICE, ks, [
        {"transport": "aweb", "address": "local/alice", "did": did}], did_binding=b)
    res = store.verify(require_did_binding=True, expected_did=did)
    assert res.ok, res.message
    # public key derived from did:key must verify the assertion
    ok, why = verify_did_binding(b, agent_id=ALICE, epoch=0, signing_key_b64=_b64(ks.s_pub))
    assert ok, why
    assert b["did"] == did


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
