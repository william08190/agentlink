"""Tests for signed offline verification bundles (SPEC §12.6)."""
import copy
import json
import os
import subprocess
import sys
import tempfile

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentlink import (
    BUNDLE_TYPE, BUNDLE_VERSION, CRYPTO_TAG, DidResolutionError,
    DidWebResolver, ErrorCode, IdentityStore, KeyStore, SnapshotDidResolver,
    build_did_binding, build_envelope, build_verification_bundle,
    canonical_json_bytes,
    did_key_of_private_key, document_sha256, now_rfc3339, sign_envelope,
    sign_receipt, verify_bundle,
)
from agentlink.did import b58encode

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(SDK, "tools", "verify_bundle.py")
ALICE = "agentlink://example.com/alice"
BOB = "agentlink://partner.org/bob"
WEB_DID = "did:web:example.com"


def _b64(b):
    import base64
    return base64.b64encode(b).decode()


def _did_priv(seed=7):
    return ed25519.Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)


def _multibase(pub):
    return "z" + b58encode(b"\xed\x01" + pub)


def _web_resolver(doc):
    return DidWebResolver(lambda url, timeout, max_bytes: json.dumps(doc).encode())


def _web_doc(did, pub, frag="key-1"):
    return {
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [{
            "id": f"{did}#{frag}", "type": "Multikey", "controller": did,
            "publicKeyMultibase": _multibase(pub),
        }],
        "assertionMethod": [f"{did}#{frag}"],
    }


def _keys(tmp, agent, name):
    return KeyStore.load_or_create(os.path.join(tmp, name), agent)


def _alice_chain_key(tmp):
    """Alice chain bound to a did:key, returning (keystore, chain, did)."""
    ks = _keys(tmp, ALICE, "alice.json")
    dp = _did_priv(1)
    did = did_key_of_private_key(dp)
    binding = build_did_binding(ALICE, 0, _b64(ks.s_pub), dp)
    store = IdentityStore.create(
        ALICE, ks,
        [{"transport": "aweb", "address": "example.com/alice", "did": did}],
        did_binding=binding)
    return ks, store.export_chain(), did


def _bob_chain(tmp, with_binding=True):
    ks = _keys(tmp, BOB, "bob.json")
    binding = None
    if with_binding:
        dp = _did_priv(2)
        did = did_key_of_private_key(dp)
        binding = build_did_binding(BOB, 0, _b64(ks.s_pub), dp)
        bindings = [{"transport": "aweb", "address": "partner.org/bob", "did": did}]
    else:
        bindings = [{"transport": "aweb", "address": "partner.org/bob"}]
    store = IdentityStore.create(BOB, ks, bindings, did_binding=binding)
    return ks, store.export_chain()


def _signed_env(ks, sender, recipients, text):
    return sign_envelope(build_envelope(sender=sender, recipients=recipients, text=text), ks)


def _receipt(env, actor, *, state="delivered", ks=None):
    r = {"protocol": "agentlink", "protocol_version": "1.0.0",
         "message_id": env["message_id"], "state": state, "actor": actor,
         "occurred_at": now_rfc3339(), "detail": "ok"}
    return sign_receipt(r, ks) if ks is not None else r


def _bundle(tmp, **kw):
    alice_ks, alice_chain, alice_did = _alice_chain_key(tmp)
    bob_ks, bob_chain = _bob_chain(tmp)
    kw.setdefault("keystore", alice_ks)
    kw.setdefault("messages", [])
    kw.setdefault("require_did_binding", True)
    kw.setdefault("expected_dids", {ALICE: alice_did})
    return build_verification_bundle([alice_chain, bob_chain], **kw), alice_ks, bob_ks, alice_chain, bob_chain


# --------------------------------------------------------------------------
# Happy path & report
# --------------------------------------------------------------------------

def test_build_and_verify_happy_path():
    tmp = tempfile.mkdtemp(prefix="bundle-")
    alice_ks = _keys(tmp, ALICE, "alice.json")
    bob_ks, bob_chain = _bob_chain(tmp)
    dp = _did_priv(1)
    did = did_key_of_private_key(dp)
    alice_chain = IdentityStore.create(
        ALICE, alice_ks,
        [{"transport": "aweb", "address": "example.com/alice", "did": did}],
        did_binding=build_did_binding(ALICE, 0, _b64(alice_ks.s_pub), dp)).export_chain()

    env = _signed_env(alice_ks, ALICE, [BOB], "hello bundle")
    msg = {"envelope": env,
           "receipts": [_receipt(env, ALICE, ks=alice_ks), _receipt(env, BOB)]}
    bundle = build_verification_bundle(
        [alice_chain, bob_chain], keystore=alice_ks, messages=[msg],
        require_did_binding=True, expected_dids={ALICE: did})

    assert bundle["protocol"] == "agentlink"
    assert bundle["bundle_type"] == BUNDLE_TYPE and bundle["version"] == BUNDLE_VERSION
    assert bundle["exporter"] == {"agent_id": ALICE, "epoch": 0, "key_id": alice_ks.kid}
    assert bundle["verification_policy"]["expected_dids"] == {ALICE: did}
    assert set(bundle["manifest"]) == {"payload", "signature"}
    # bundle never carries private key material
    raw = json.dumps(bundle)
    assert "ed25519_private" not in raw and "x25519_private" not in raw

    res = verify_bundle(bundle)
    assert res.ok, res.to_text()
    names = {c.name for c in res.checks}
    assert {"format", "manifest", "identities", "did_documents", "message[0]"} <= names
    assert res.summary["agents"][ALICE]["ok"] and res.summary["agents"][BOB]["ok"]
    assert res.summary["messages"] == 1
    assert res.summary["receipts"] == 2 and res.summary["signed_receipts"] == 1

    text = res.to_text()
    assert "PASS" in text and ALICE in text and "[PASS] manifest" in text
    data = res.to_dict()
    assert data["ok"] is True and json.dumps(data)  # JSON-serializable

    # explicit verifier flags that agree still pass
    res2 = verify_bundle(bundle, require_did_binding=True,
                         expected_dids={ALICE: did}, require_did_host_match=False)
    assert res2.ok, res2.to_text()


def test_empty_messages_bundle_ok():
    tmp = tempfile.mkdtemp(prefix="bundle-")
    bundle, *_ = _bundle(tmp)
    res = verify_bundle(bundle)
    assert res.ok, res.to_text()
    assert res.summary["messages"] == 0
    assert any(c.name == "messages" and c.ok for c in res.checks)


# --------------------------------------------------------------------------
# Manifest & content tampering
# --------------------------------------------------------------------------

def test_manifest_tampering_detected():
    tmp = tempfile.mkdtemp(prefix="bundle-")
    env = None
    alice_ks = _keys(tmp, ALICE, "alice.json")
    bob_ks = _keys(tmp, BOB, "bob.json")
    dp = _did_priv(1)
    did = did_key_of_private_key(dp)
    alice_chain = IdentityStore.create(
        ALICE, alice_ks, [{"transport": "aweb", "address": "example.com/alice"}],
        did_binding=build_did_binding(ALICE, 0, _b64(alice_ks.s_pub), dp)).export_chain()
    env = _signed_env(alice_ks, ALICE, [BOB], "original")
    bundle = build_verification_bundle(
        alice_chain, keystore=alice_ks, messages=[env],
        require_did_binding=True, expected_dids={ALICE: did})

    # modify envelope payload -> manifest digest mismatch (and message sig mismatch)
    t1 = copy.deepcopy(bundle)
    t1["messages"][0]["envelope"]["payload"]["parts"][0]["text"] = "tampered"
    r1 = verify_bundle(t1)
    assert not r1.ok
    assert any(c.name == "manifest" and not c.ok for c in r1.checks)
    assert any(c.name == "message[0]" and not c.ok for c in r1.checks)

    # append a message -> manifest digest mismatch
    t2 = copy.deepcopy(bundle)
    t2["messages"].append({"envelope": env, "receipts": []})
    r2 = verify_bundle(t2)
    assert not r2.ok and any(c.name == "manifest" and not c.ok for c in r2.checks)

    # weaken the advisory policy -> manifest digest mismatch
    t3 = copy.deepcopy(bundle)
    t3["verification_policy"]["require_did_binding"] = False
    r3 = verify_bundle(t3)
    assert not r3.ok and any(c.name == "manifest" and not c.ok for c in r3.checks)

    # rewrite the content AND the manifest digest/payload without the exporter
    # key -> the Ed25519 signature over the manifest payload fails
    t4 = copy.deepcopy(bundle)
    t4["verification_policy"]["require_did_binding"] = False
    unsigned = {k: v for k, v in t4.items() if k != "manifest"}
    t4["manifest"]["payload"]["content_digest"] = document_sha256(unsigned)
    t4["manifest"]["signature"]["signed_payload"] = canonical_json_bytes(
        t4["manifest"]["payload"]).decode("utf-8")
    r4 = verify_bundle(t4)
    assert not r4.ok and any(c.name == "manifest" and not c.ok for c in r4.checks)


def test_identity_chain_tampering_detected():
    tmp = tempfile.mkdtemp(prefix="bundle-")
    bundle, *_ = _bundle(tmp)
    tampered = copy.deepcopy(bundle)
    tampered["identities"][0]["docs"][0]["bindings"][0]["address"] = "evil.example/x"
    res = verify_bundle(tampered)
    assert not res.ok
    assert any(c.name == "identities" and not c.ok for c in res.checks)
    assert any(c.name == "manifest" and not c.ok for c in res.checks)


def test_builder_requires_keystore_of_latest_epoch():
    tmp = tempfile.mkdtemp(prefix="bundle-")
    alice_ks, alice_chain, alice_did = _alice_chain_key(tmp)
    other_ks = _keys(tmp, ALICE, "other.json")
    with pytest.raises(ValueError) as ei:
        build_verification_bundle(alice_chain, keystore=other_ks)
    assert "latest identity document signing key" in str(ei.value)

    # rotate to epoch 1 with a fresh keystore; old key can no longer sign bundles
    ks1 = _keys(tmp, ALICE, "alice1.json")
    store = IdentityStore(ALICE, alice_chain["docs"], alice_chain["proofs"])
    dp = _did_priv(1)
    store.migrate(alice_ks, ks1, [{"transport": "aweb", "address": "example.com/alice"}],
                  reason="key-rotation",
                  did_binding=build_did_binding(ALICE, 1, _b64(ks1.s_pub), dp))
    rotated = store.export_chain()
    with pytest.raises(ValueError):
        build_verification_bundle(rotated, keystore=alice_ks)
    b = build_verification_bundle(rotated, keystore=ks1, require_did_binding=True,
                                  expected_dids={ALICE: alice_did})
    assert verify_bundle(b).ok
    assert b["exporter"]["epoch"] == 1

    # historical message signed with epoch-0 key still verifies against old doc key
    env0 = _signed_env(alice_ks, ALICE, [BOB], "from epoch 0")
    b2 = build_verification_bundle(rotated, keystore=ks1, messages=[env0],
                                   require_did_binding=True, expected_dids={ALICE: alice_did})
    r = verify_bundle(b2)
    assert r.ok, r.to_text()


# --------------------------------------------------------------------------
# Messages & receipts
# --------------------------------------------------------------------------

def test_message_tampering_and_attribution_failures():
    tmp = tempfile.mkdtemp(prefix="bundle-")
    bundle, alice_ks, bob_ks, alice_chain, bob_chain = _bundle(tmp)
    base_env = _signed_env(alice_ks, ALICE, [BOB], "hi")
    valid_bundle = build_verification_bundle(
        [alice_chain, bob_chain], keystore=alice_ks, messages=[base_env],
        require_did_binding=True,
        expected_dids={ALICE: did_key_of_private_key(_did_priv(1))})
    assert verify_bundle(valid_bundle).ok

    # text tampered after signing
    t = copy.deepcopy(valid_bundle)
    t["messages"][0]["envelope"]["payload"]["parts"][0]["text"] = "evil"
    r = verify_bundle(t)
    assert not r.ok and any(c.name == "message[0]" and not c.ok for c in r.checks)

    # signed by bob but attributed to alice
    wrong = _signed_env(bob_ks, ALICE, [BOB], "spoof")
    b = build_verification_bundle([alice_chain, bob_chain], keystore=alice_ks,
                                  messages=[wrong], require_did_binding=True,
                                  expected_dids={ALICE: did_key_of_private_key(_did_priv(1))})
    r = verify_bundle(b)
    assert not r.ok and any(c.name == "message[0]" and not c.ok for c in r.checks)

    # unsigned envelope
    unsigned = build_envelope(sender=ALICE, recipients=[BOB], text="no sig")
    b = build_verification_bundle([alice_chain, bob_chain], keystore=alice_ks,
                                  messages=[unsigned], require_did_binding=True,
                                  expected_dids={ALICE: did_key_of_private_key(_did_priv(1))})
    r = verify_bundle(b)
    assert not r.ok and any("no signature" in c.detail for c in r.checks if c.name == "message[0]")

    # sender identity chain absent from bundle
    stranger = sign_envelope(
        build_envelope(sender="agentlink://example.com/mallory", recipients=[BOB], text="boo"),
        _keys(tmp, "agentlink://example.com/mallory", "mallory.json"))
    b = build_verification_bundle(alice_chain, keystore=alice_ks, messages=[stranger],
                                  require_did_binding=True,
                                  expected_dids={ALICE: did_key_of_private_key(_did_priv(1))})
    r = verify_bundle(b)
    assert not r.ok and any("not in bundle" in c.detail for c in r.checks if c.name == "message[0]")

    # duplicate message_id
    dup = {"envelope": base_env, "receipts": []}
    b = build_verification_bundle([alice_chain, bob_chain], keystore=alice_ks,
                                  messages=[base_env, dup], require_did_binding=True,
                                  expected_dids={ALICE: did_key_of_private_key(_did_priv(1))})
    r = verify_bundle(b)
    assert not r.ok and any("duplicate message_id" in c.detail for c in r.checks)

    # schema-invalid envelope
    bad_env = copy.deepcopy(base_env)
    del bad_env["payload"]
    b = build_verification_bundle([alice_chain, bob_chain], keystore=alice_ks,
                                  messages=[bad_env], require_did_binding=True,
                                  expected_dids={ALICE: did_key_of_private_key(_did_priv(1))})
    r = verify_bundle(b)
    assert not r.ok and any("schema" in c.detail for c in r.checks if c.name == "message[0]")


def test_encrypted_envelope_rejected_by_builder():
    tmp = tempfile.mkdtemp(prefix="bundle-")
    alice_ks, alice_chain, alice_did = _alice_chain_key(tmp)
    with pytest.raises(ValueError) as ei:
        build_verification_bundle(
            alice_chain, keystore=alice_ks,
            messages=[{"envelope": {"crypto": CRYPTO_TAG}, "receipts": []}])
    assert "E2EE" in str(ei.value)


def test_receipt_verification():
    tmp = tempfile.mkdtemp(prefix="bundle-")
    alice_ks = _keys(tmp, ALICE, "alice.json")
    bob_ks = _keys(tmp, BOB, "bob.json")
    dp = _did_priv(1)
    did = did_key_of_private_key(dp)
    alice_chain = IdentityStore.create(
        ALICE, alice_ks, [{"transport": "aweb", "address": "example.com/alice"}],
        did_binding=build_did_binding(ALICE, 0, _b64(alice_ks.s_pub), dp)).export_chain()
    bob_chain = _bob_chain(tmp)[1]
    env = _signed_env(alice_ks, ALICE, [BOB], "receipt test")

    good_signed_alice = _receipt(env, ALICE, ks=alice_ks)
    good_signed_bob = _receipt(env, BOB, state="read", ks=bob_ks)
    unsigned = _receipt(env, "server", state="accepted")
    bundle = build_verification_bundle(
        [alice_chain, bob_chain], keystore=alice_ks,
        messages=[{"envelope": env, "receipts": [good_signed_alice, good_signed_bob, unsigned]}],
        require_did_binding=True, expected_dids={ALICE: did})
    r = verify_bundle(bundle)
    assert r.ok, r.to_text()
    assert r.summary["receipts"] == 3 and r.summary["signed_receipts"] == 2

    def _one_receipt(receipt, chains=(alice_chain, bob_chain)):
        b = build_verification_bundle(
            list(chains), keystore=alice_ks,
            messages=[{"envelope": env, "receipts": [receipt]}],
            require_did_binding=True, expected_dids={ALICE: did})
        return verify_bundle(b)

    # invalid receipt state -> schema failure
    r = _one_receipt(dict(_receipt(env, ALICE), state="teleported"))
    assert not r.ok and any(c.name == "message[0]" and not c.ok for c in r.checks)
    # mismatched message_id
    bad_mid = copy.deepcopy(good_signed_alice)
    bad_mid["message_id"] = "0199a1b2-c3d4-7e5f-8a90-112233445566"
    # recompute signature so only the mismatch is under test? keep signature -> fails anyway; test unsigned mismatch
    r = _one_receipt(dict(unsigned, message_id="0199a1b2-c3d4-7e5f-8a90-112233445566"))
    assert not r.ok and any("does not match envelope" in c.detail for c in r.checks)
    # signed receipt tampered
    tampered = copy.deepcopy(good_signed_alice)
    tampered["detail"] = "changed"
    r = _one_receipt(tampered)
    assert not r.ok and any(c.name == "message[0]" and not c.ok for c in r.checks)
    # signed receipt by an actor whose chain is absent
    r = _one_receipt(good_signed_bob, chains=(alice_chain,))
    assert not r.ok and any(c.name == "message[0]" and not c.ok for c in r.checks)


# --------------------------------------------------------------------------
# did:web snapshots, offline verification, trust anchors
# --------------------------------------------------------------------------

def _web_setup(tmp, agent_id=ALICE, did=WEB_DID, seed=7):
    ks = _keys(tmp, agent_id, "web-" + str(seed) + ".json")
    dp = _did_priv(seed)
    doc = _web_doc(did, dp.public_key().public_bytes_raw())
    binding = build_did_binding(agent_id, 0, _b64(ks.s_pub), dp, did=did)
    store = IdentityStore.create(
        agent_id, ks,
        [{"transport": "aweb", "address": agent_id.split("://", 1)[1], "did": did}],
        did_binding=binding)
    return ks, store.export_chain(), doc


def test_did_web_bundle_verifies_offline_from_snapshot():
    tmp = tempfile.mkdtemp(prefix="bundle-")
    ks, chain, doc = _web_setup(tmp)
    env = _signed_env(ks, ALICE, [BOB], "did:web offline")
    bundle = build_verification_bundle(
        chain, keystore=ks, messages=[env], did_resolver=_web_resolver(doc),
        require_did_binding=True, expected_dids={ALICE: WEB_DID},
        require_did_host_match=True)
    assert len(bundle["did_documents"]) == 1
    snap = bundle["did_documents"][0]
    assert snap["did"] == WEB_DID
    assert snap["url"] == "https://example.com/.well-known/did.json"
    assert snap["sha256"] == document_sha256(doc)
    assert snap["document"]["id"] == WEB_DID

    res = verify_bundle(bundle)  # no resolver, no network
    assert res.ok, res.to_text()
    assert res.summary["did_documents"] == 1
    assert res.summary["agents"][ALICE]["epoch"] == 0

    # live/injected resolver path works too
    res_live = verify_bundle(bundle, resolver=_web_resolver(doc))
    assert res_live.ok, res_live.to_text()


def test_did_web_bundle_without_snapshot_fails_offline_but_live_resolver_works():
    tmp = tempfile.mkdtemp(prefix="bundle-")
    ks, chain, doc = _web_setup(tmp)
    bundle = build_verification_bundle(
        chain, keystore=ks, snapshot_did_web=False,
        require_did_binding=True, expected_dids={ALICE: WEB_DID})
    assert bundle["did_documents"] == []
    res = verify_bundle(bundle)
    assert not res.ok
    bad = [c for c in res.checks if c.name == "identities" and not c.ok]
    assert bad and "offline DID document snapshot" in bad[0].detail

    live = verify_bundle(bundle, resolver=_web_resolver(doc))
    assert live.ok, live.to_text()


def test_did_web_snapshot_integrity_checks():
    tmp = tempfile.mkdtemp(prefix="bundle-")
    ks, chain, doc = _web_setup(tmp)
    bundle = build_verification_bundle(
        chain, keystore=ks, did_resolver=_web_resolver(doc),
        require_did_binding=True, expected_dids={ALICE: WEB_DID})

    t = copy.deepcopy(bundle)
    t["did_documents"][0]["document"]["verificationMethod"][0]["publicKeyMultibase"] = \
        _multibase(_did_priv(9).public_key().public_bytes_raw())
    r = verify_bundle(t)
    assert not r.ok and any(c.name == "did_documents" and not c.ok for c in r.checks)
    assert any(c.name == "manifest" and not c.ok for c in r.checks)

    t2 = copy.deepcopy(bundle)
    t2["did_documents"][0]["sha256"] = "sha256:" + "0" * 64
    r2 = verify_bundle(t2)
    assert not r2.ok and any(c.name == "did_documents" and not c.ok for c in r2.checks)

    t3 = copy.deepcopy(bundle)
    t3["did_documents"][0]["url"] = "https://evil.com/.well-known/did.json"
    r3 = verify_bundle(t3)
    assert not r3.ok and any(c.name == "did_documents" and not c.ok for c in r3.checks)


def test_did_web_host_match_and_expected_did_policy():
    tmp = tempfile.mkdtemp(prefix="bundle-")
    # same domain -> host match passes
    ks, chain, doc = _web_setup(tmp)
    bundle = build_verification_bundle(
        chain, keystore=ks, did_resolver=_web_resolver(doc),
        require_did_binding=True, expected_dids={ALICE: WEB_DID},
        require_did_host_match=True)
    assert verify_bundle(bundle).ok
    # verifier can force the stricter flag even if bundle policy omitted it
    ks2, chain2, doc2 = _web_setup(tmp, seed=8)
    b2 = build_verification_bundle(
        chain2, keystore=ks2, did_resolver=_web_resolver(doc2),
        require_did_binding=True, expected_dids={ALICE: WEB_DID})
    assert verify_bundle(b2).ok
    assert verify_bundle(b2, require_did_host_match=True).ok

    # mismatch: agent on other.com bound to did:web:example.com
    other_agent = "agentlink://other.com/alice"
    ks3, chain3, doc3 = _web_setup(tmp, agent_id=other_agent, seed=9)
    b3 = build_verification_bundle(
        chain3, keystore=ks3, did_resolver=_web_resolver(doc3),
        require_did_binding=True, expected_dids={other_agent: WEB_DID})
    r = verify_bundle(b3, require_did_host_match=True)
    assert not r.ok and any("does not match" in c.detail for c in r.checks if c.name == "identities")
    assert verify_bundle(b3, require_did_host_match=False).ok

    # wrong expected DID pinned by verifier
    r = verify_bundle(bundle, expected_dids={ALICE: "did:web:other.example"})
    assert not r.ok and any(c.name == "identities" and not c.ok for c in r.checks)


def test_policy_override_require_did_binding():
    tmp = tempfile.mkdtemp(prefix="bundle-")
    bob_ks, bob_chain = _bob_chain(tmp, with_binding=False)  # no did_binding
    b = build_verification_bundle(bob_chain, keystore=bob_ks)  # policy says false
    assert verify_bundle(b).ok
    r = verify_bundle(b, require_did_binding=True)
    assert not r.ok
    failed = [c for c in r.checks if c.name == "identities" and not c.ok]
    assert failed and ErrorCode.DID_ASSERTION_INVALID in failed[0].detail


def test_snapshot_resolver_direct():
    dp = _did_priv(5)
    doc = _web_doc(WEB_DID, dp.public_key().public_bytes_raw())
    entry = {"did": WEB_DID, "url": "https://example.com/.well-known/did.json",
             "retrieved_at": now_rfc3339(), "sha256": document_sha256(doc),
             "document": doc}
    res = SnapshotDidResolver([entry])
    assert res.resolve_public_key(WEB_DID) == dp.public_key().public_bytes_raw()
    assert res.resolve_public_key(WEB_DID + "#key-1") == dp.public_key().public_bytes_raw()
    with pytest.raises(DidResolutionError):
        res.resolve_public_key("did:web:unknown.example")
    with pytest.raises(DidResolutionError):
        SnapshotDidResolver([dict(entry, sha256="sha256:" + "0" * 64)])
    with pytest.raises(DidResolutionError):
        SnapshotDidResolver([entry, entry])
    with pytest.raises(DidResolutionError):
        SnapshotDidResolver([dict(entry, did=WEB_DID + "#key-1")])


def test_malformed_bundles_fail_cleanly():
    for bad in (None, "x", [], {}, {"protocol": "agentlink"}):
        res = verify_bundle(bad)
        assert not res.ok and res.checks
        assert "FAIL" in res.to_text()
    # valid-looking structure but bad policy type
    tmp = tempfile.mkdtemp(prefix="bundle-")
    bundle, *_ = _bundle(tmp)
    b = copy.deepcopy(bundle)
    b["verification_policy"]["expected_dids"] = ["not", "a", "dict"]
    res = verify_bundle(b)
    assert not res.ok and any(c.name == "format" and not c.ok for c in res.checks)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def test_cli_build_and_verify(tmp=None):
    tmp = tempfile.mkdtemp(prefix="bundle-cli-")
    alice_ks, alice_chain, alice_did = _alice_chain_key(tmp)
    bob_ks, bob_chain = _bob_chain(tmp)
    env = _signed_env(alice_ks, ALICE, [BOB], "cli hello")
    msg = {"envelope": env, "receipts": [_receipt(env, ALICE, ks=alice_ks)]}

    chain_path = os.path.join(tmp, "alice-chain.json")
    with open(chain_path, "w", encoding="utf-8") as fh:
        json.dump(alice_chain, fh)
    messages_path = os.path.join(tmp, "messages.json")
    with open(messages_path, "w", encoding="utf-8") as fh:
        json.dump([msg], fh)
    out_path = os.path.join(tmp, "bundle.json")
    p = subprocess.run(
        [sys.executable, CLI, "build", "--chain", chain_path,
         "--keystore", os.path.join(tmp, "alice.json"),
         "--messages", messages_path, "-o", out_path,
         "--require-did-binding", "--expected-did", f"{ALICE}={alice_did}"],
        capture_output=True, text=True, cwd=SDK)
    assert p.returncode == 0, p.stderr
    assert os.path.exists(out_path)

    v = subprocess.run([sys.executable, CLI, "verify", out_path],
                       capture_output=True, text=True, cwd=SDK)
    assert v.returncode == 0, v.stdout + v.stderr
    assert "PASS" in v.stdout and ALICE in v.stdout

    vj = subprocess.run([sys.executable, CLI, "verify", out_path, "--json"],
                        capture_output=True, text=True, cwd=SDK)
    assert vj.returncode == 0
    parsed = json.loads(vj.stdout)
    assert parsed["ok"] is True and parsed["summary"]["messages"] == 1

    # tamper bundle on disk -> exit code 1 and FAIL report
    bundle = json.load(open(out_path, encoding="utf-8"))
    bundle["messages"][0]["envelope"]["payload"]["parts"][0]["text"] = "changed"
    bad_path = os.path.join(tmp, "bad-bundle.json")
    with open(bad_path, "w", encoding="utf-8") as fh:
        json.dump(bundle, fh)
    vb = subprocess.run([sys.executable, CLI, "verify", bad_path],
                        capture_output=True, text=True, cwd=SDK)
    assert vb.returncode == 1
    assert "FAIL" in vb.stdout
    vbj = subprocess.run([sys.executable, CLI, "verify", bad_path, "--json"],
                         capture_output=True, text=True, cwd=SDK)
    assert vbj.returncode == 1
    assert json.loads(vbj.stdout)["ok"] is False

    # unreadable bundle -> exit code 2
    mv = subprocess.run([sys.executable, CLI, "verify", os.path.join(tmp, "missing.json")],
                        capture_output=True, text=True, cwd=SDK)
    assert mv.returncode == 2


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
