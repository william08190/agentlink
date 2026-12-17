"""Tests for did:web multi-type DID assertions (SPEC §12.5)."""
import base64
import copy
import json
import os
import sys
import tempfile

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentlink import (
    DidResolutionError, DidWebResolver, ErrorCode, IdentityRegistry,
    IdentityStore, KeyStore, build_did_binding, build_document, did_web_url,
    ed25519_public_from_did_web_document, resolve_did_public_key, verify_chain,
    verify_did_binding, verify_document,
)
from agentlink.did import b58encode, did_key_of_private_key

WEB_DID = "did:web:example.com"
AGENT = "agentlink://example.com/alice"
BIND = [{"transport": "aweb", "address": "example.com/alice",
         "host_id": "ws", "did": WEB_DID}]


def _priv(seed=7):
    return ed25519.Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)


def _pub(priv):
    return priv.public_key().public_bytes_raw()


def _b64(b):
    return base64.b64encode(b).decode()


def _b64url(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _multibase(pub):
    return "z" + b58encode(b"\xed\x01" + pub)


def _vm(did, pub, *, frag="key-1", vtype="Multikey", **override):
    vm = {"id": f"{did}#{frag}", "type": vtype, "controller": did,
          "publicKeyMultibase": _multibase(pub)}
    vm.update(override)
    return vm


def _doc(did, methods, *, assertion=None):
    doc = {
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": methods,
    }
    if assertion is not None:
        doc["assertionMethod"] = assertion
    return doc


def _resolver(doc, calls=None, **kw):
    def fetcher(url, timeout, max_bytes):
        if calls is not None:
            calls.append(url)
        return json.dumps(doc).encode("utf-8")
    return DidWebResolver(fetcher, **kw)


# --------------------------------------------------------------------------
# URL derivation
# --------------------------------------------------------------------------

def test_did_web_url_vectors():
    assert did_web_url("did:web:example.com") == \
        "https://example.com/.well-known/did.json"
    assert did_web_url("did:web:example.com#key-1") == \
        "https://example.com/.well-known/did.json"
    assert did_web_url("did:web:example.com:u:alice") == \
        "https://example.com/u/alice/did.json"
    assert did_web_url("did:web:example.com:org:team:a") == \
        "https://example.com/org/team/a/did.json"
    assert did_web_url("did:web:example.com%3A8443") == \
        "https://example.com:8443/.well-known/did.json"
    assert did_web_url("did:web:example.com%3A8443:u:alice") == \
        "https://example.com:8443/u/alice/did.json"
    assert did_web_url("did:web:EXAMPLE.com") == \
        "https://example.com/.well-known/did.json"


@pytest.mark.parametrize("bad", [
    "did:key:z6Mkabc",
    "did:web:",
    "did:web:example.com:",
    "did:web::example.com",
    "did:web:example.com#",
    "did:web:example.com#bad fragment",
    "did:web:example.com:..:did.json",
    "did:web:example.com:a%2Fb",
    "did:web:example.com:a%5Cb",
    "did:web:example.com:a%3Fb",
    "did:web:example.com%2Fevil",
    "did:web:user%40example.com",
    "did:web:example.com%3A99999",
    "did:web:example.com%3Aabc",
    "did:web:example.com%ZZ",
    "did:web:exa mple.com",
    "did:web:https://example.com",
    "did:web:exämple.com",
])
def test_did_web_url_rejects_malformed_and_injection(bad):
    with pytest.raises(DidResolutionError):
        did_web_url(bad)


def test_did_web_url_always_https():
    for did in ("did:web:example.com", "did:web:example.com%3A80",
                "did:web:example.com:a:b"):
        assert did_web_url(did).startswith("https://")


# --------------------------------------------------------------------------
# Key encodings & verification methods
# --------------------------------------------------------------------------

def test_binding_roundtrip_via_did_web_multibase():
    ks = KeyStore.load_or_create(os.path.join(tempfile.mkdtemp(), "id.json"), AGENT)
    dp = _priv()
    did = WEB_DID
    calls = []
    res = _resolver(_doc(did, [_vm(did, _pub(dp))]), calls)
    binding = build_did_binding(AGENT, 0, _b64(ks.s_pub), dp, did=did)
    assert binding["did"] == did
    assert binding["payload"]["did"] == did
    ok, why = verify_did_binding(binding, agent_id=AGENT, epoch=0,
                                 signing_key_b64=_b64(ks.s_pub), resolver=res)
    assert ok, why
    assert calls == ["https://example.com/.well-known/did.json"]
    # payload keys now include did exactly as before (same wire shape)
    assert set(binding["payload"]) == {"agent_id", "epoch", "signing_key", "did"}
    assert set(binding["signature"]) == {"algorithm", "value"}


def test_key_encoding_variants_accepted():
    dp = _priv(3)
    pub = _pub(dp)
    ks = KeyStore.load_or_create(os.path.join(tempfile.mkdtemp(), "id.json"), AGENT)
    binding = build_did_binding(AGENT, 0, _b64(ks.s_pub), dp, did=WEB_DID)

    variants = {
        "multibase-z": {"type": "Multikey",
                        "publicKeyMultibase": "z" + b58encode(b"\xed\x01" + pub)},
        "multibase-u": {"type": "Multikey",
                        "publicKeyMultibase": "u" + _b64url(b"\xed\x01" + pub)},
        "jwk": {"type": "JsonWebKey2020",
                "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": _b64url(pub)}},
        "base58-legacy": {"type": "Ed25519VerificationKey2018",
                          "publicKeyBase58": b58encode(pub)},
        "vk2020": {"type": "Ed25519VerificationKey2020",
                   "publicKeyMultibase": _multibase(pub)},
    }
    for name, material in variants.items():
        vm = {"id": WEB_DID + "#k", "controller": WEB_DID}
        vm.update(material)
        res = _resolver(_doc(WEB_DID, [vm]))
        ok, why = verify_did_binding(binding, agent_id=AGENT, epoch=0,
                                     signing_key_b64=_b64(ks.s_pub), resolver=res)
        assert ok, f"{name}: {why}"


@pytest.mark.parametrize("material", [
    {"type": "Multikey", "publicKeyMultibase": "z" + b58encode(b"\xec\x01" + b"\x01" * 32)},
    {"type": "Multikey", "publicKeyMultibase": "z" + b58encode(b"\x01" * 31)},
    {"type": "Multikey", "publicKeyMultibase": "mabc"},
    {"type": "JsonWebKey2020", "publicKeyJwk": {"kty": "OKP", "crv": "X25519", "x": _b64url(b"\x01" * 32)}},
    {"type": "JsonWebKey2020", "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": _b64url(b"\x01" * 31)}},
    {"type": "JsonWebKey2020", "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519",
                                                "x": _b64url(b"\x01" * 32), "d": "AAAA"}},
    {"type": "Ed25519VerificationKey2018", "publicKeyBase58": b58encode(b"\x01" * 31)},
    {"type": "X25519KeyAgreementKey2020", "publicKeyMultibase": _multibase(b"\x01" * 32)},
    {"type": "Multikey"},
])
def test_unsupported_or_malformed_key_material_rejected(material):
    vm = {"id": WEB_DID + "#k", "controller": WEB_DID}
    vm.update(material)
    doc = _doc(WEB_DID, [vm])
    with pytest.raises(DidResolutionError):
        ed25519_public_from_did_web_document(doc, WEB_DID)


# --------------------------------------------------------------------------
# Selection, assertionMethod, fragments, structure
# --------------------------------------------------------------------------

def test_fragment_selects_matching_key_and_wrong_key_fails():
    ks = KeyStore.load_or_create(os.path.join(tempfile.mkdtemp(), "id.json"), AGENT)
    dp1, dp2 = _priv(1), _priv(2)
    doc = _doc(WEB_DID, [_vm(WEB_DID, _pub(dp2), frag="key-1"),
                         _vm(WEB_DID, _pub(dp1), frag="key-2")])
    res = _resolver(doc)

    b1 = build_did_binding(AGENT, 0, _b64(ks.s_pub), dp1,
                           did=WEB_DID + "#key-2")
    ok, why = verify_did_binding(b1, agent_id=AGENT, epoch=0,
                                 signing_key_b64=_b64(ks.s_pub), resolver=res)
    assert ok, why

    # without fragment: two Ed25519 keys -> ambiguous
    b_plain = build_did_binding(AGENT, 0, _b64(ks.s_pub), dp1, did=WEB_DID)
    ok, why = verify_did_binding(b_plain, agent_id=AGENT, epoch=0,
                                 signing_key_b64=_b64(ks.s_pub), resolver=res)
    assert not ok and "ambiguous" in why

    # signing with key-2's private key (dp1) under key-1 fragment fails
    b_wrong = build_did_binding(AGENT, 0, _b64(ks.s_pub), dp1,
                                did=WEB_DID + "#key-1")
    ok, _ = verify_did_binding(b_wrong, agent_id=AGENT, epoch=0,
                               signing_key_b64=_b64(ks.s_pub), resolver=res)
    assert not ok

    # unknown fragment
    b_missing = build_did_binding(AGENT, 0, _b64(ks.s_pub), dp1,
                                  did=WEB_DID + "#nope")
    ok, why = verify_did_binding(b_missing, agent_id=AGENT, epoch=0,
                                 signing_key_b64=_b64(ks.s_pub), resolver=res)
    assert not ok and "not found" in why


def test_assertion_method_restricts_eligible_keys():
    ks = KeyStore.load_or_create(os.path.join(tempfile.mkdtemp(), "id.json"), AGENT)
    dp = _priv()
    vm_no_assert = _vm(WEB_DID, _pub(dp), frag="key-1")
    vm_assert = _vm(WEB_DID, _pub(dp), frag="key-2")
    doc = _doc(WEB_DID, [vm_no_assert, vm_assert], assertion=[WEB_DID + "#key-2"])
    res = _resolver(doc)
    binding = build_did_binding(AGENT, 0, _b64(ks.s_pub), dp, did=WEB_DID)
    ok, why = verify_did_binding(binding, agent_id=AGENT, epoch=0,
                                 signing_key_b64=_b64(ks.s_pub), resolver=res)
    assert ok, why

    # only key-1 exists but assertionMethod authorizes key-2 -> no key
    doc2 = _doc(WEB_DID, [vm_no_assert], assertion=[WEB_DID + "#key-2"])
    ok, why = verify_did_binding(binding, agent_id=AGENT, epoch=0,
                                 signing_key_b64=_b64(ks.s_pub),
                                 resolver=_resolver(doc2))
    assert not ok and "no usable" in why

    # pinning a non-assertion key fragment explicitly fails
    b_frag = build_did_binding(AGENT, 0, _b64(ks.s_pub), dp,
                               did=WEB_DID + "#key-1")
    ok, why = verify_did_binding(b_frag, agent_id=AGENT, epoch=0,
                                 signing_key_b64=_b64(ks.s_pub), resolver=res)
    assert not ok and "not authorized" in why


def test_assertion_method_embedded_object_allowed():
    ks = KeyStore.load_or_create(os.path.join(tempfile.mkdtemp(), "id.json"), AGENT)
    dp = _priv(4)
    embedded = _vm(WEB_DID, _pub(dp), frag="embedded-1")
    doc = _doc(WEB_DID, [_vm(WEB_DID, _pub(_priv(9)), frag="decoy")],
               assertion=[embedded])
    res = _resolver(doc)
    binding = build_did_binding(AGENT, 0, _b64(ks.s_pub), dp, did=WEB_DID)
    ok, why = verify_did_binding(binding, agent_id=AGENT, epoch=0,
                                 signing_key_b64=_b64(ks.s_pub), resolver=res)
    assert ok, why


def test_mixed_key_types_in_assertion_pick_ed25519():
    """A P-256 entry in assertionMethod is ignored while a unique Ed25519 key remains."""
    ks = KeyStore.load_or_create(os.path.join(tempfile.mkdtemp(), "id.json"), AGENT)
    dp = _priv(5)
    other = {"id": WEB_DID + "#p256", "type": "JsonWebKey2020", "controller": WEB_DID,
             "publicKeyJwk": {"kty": "EC", "crv": "P-256", "x": "AA", "y": "BB"}}
    ed = _vm(WEB_DID, _pub(dp), frag="ed")
    doc = _doc(WEB_DID, [other, ed], assertion=[WEB_DID + "#p256", WEB_DID + "#ed"])
    binding = build_did_binding(AGENT, 0, _b64(ks.s_pub), dp, did=WEB_DID)
    ok, why = verify_did_binding(binding, agent_id=AGENT, epoch=0,
                                 signing_key_b64=_b64(ks.s_pub),
                                 resolver=_resolver(doc))
    assert ok, why


def test_document_structure_checks():
    dp = _priv()
    vm = _vm(WEB_DID, _pub(dp))
    cases = {
        "wrong-id": dict(_doc("did:web:evil.com", [vm])),
        "deactivated": dict(_doc(WEB_DID, [vm]), deactivated=True),
        "no-vm": {"id": WEB_DID},
        "empty-vm": {"id": WEB_DID, "verificationMethod": []},
        "duplicate-id": _doc(WEB_DID, [vm, vm]),
        "vm-wrong-controller": _doc(WEB_DID, [dict(vm, controller="did:web:evil.com")]),
        "vm-id-other": _doc(WEB_DID, [dict(vm, id="did:web:evil.com#k")]),
        "vm-no-fragment": _doc(WEB_DID, [dict(vm, id=WEB_DID)]),
        "assertion-empty": _doc(WEB_DID, [vm], assertion=[]),
        "assertion-bad": _doc(WEB_DID, [vm], assertion=[123]),
    }
    for name, doc in cases.items():
        with pytest.raises(DidResolutionError):
            ed25519_public_from_did_web_document(doc, WEB_DID)
        assert True, name
    # multiple distinct Ed25519 assertion keys -> ambiguous
    doc = _doc(WEB_DID, [_vm(WEB_DID, _pub(_priv(1)), frag="a"),
                         _vm(WEB_DID, _pub(_priv(2)), frag="b")])
    with pytest.raises(DidResolutionError):
        ed25519_public_from_did_web_document(doc, WEB_DID)


def test_resolver_rejects_bad_payloads():
    for payload in (b"not json", b"[]", b"", "[1,2,3]"):
        res = DidWebResolver(lambda url, timeout, max_bytes, p=payload: p)
        with pytest.raises(DidResolutionError):
            res.resolve_document(WEB_DID)
    # fetched document is cached immutably; mutating result does not poison cache
    doc = _doc(WEB_DID, [_vm(WEB_DID, _pub(_priv()))])
    calls = []
    res = _resolver(doc, calls)
    got = res.resolve_document(WEB_DID)
    got["id"] = "tampered"
    assert res.resolve_document(WEB_DID)["id"] == WEB_DID
    assert len(calls) == 1


# --------------------------------------------------------------------------
# Tampering / replay
# --------------------------------------------------------------------------

def test_did_web_binding_rejects_tampering_and_wrong_key():
    ks = KeyStore.load_or_create(os.path.join(tempfile.mkdtemp(), "id.json"), AGENT)
    dp = _priv(7)
    res = _resolver(_doc(WEB_DID, [_vm(WEB_DID, _pub(dp))]))
    base = build_did_binding(AGENT, 0, _b64(ks.s_pub), dp, did=WEB_DID)

    for name, mut in [
        ("agent_id", lambda b: b["payload"].update(agent_id="agentlink://example.com/eve")),
        ("epoch", lambda b: b["payload"].update(epoch=1)),
        ("signing_key", lambda b: b["payload"].update(signing_key="AAAA")),
        ("did", lambda b: (b.update(did="did:web:example.com#other"),
                           b["payload"].update(did=b["did"]))),
        ("signature", lambda b: b["signature"].update(value="AAAA")),
    ]:
        bad = copy.deepcopy(base)
        mut(bad)
        ok, _ = verify_did_binding(bad, agent_id=AGENT, epoch=0,
                                   signing_key_b64=_b64(ks.s_pub), resolver=res)
        assert ok is False, name

    # document publishes a different key than the one that signed
    wrong_res = _resolver(_doc(WEB_DID, [_vm(WEB_DID, _pub(_priv(8)))]))
    ok, why = verify_did_binding(base, agent_id=AGENT, epoch=0,
                                 signing_key_b64=_b64(ks.s_pub), resolver=wrong_res)
    assert not ok and "signature invalid" in why


def test_store_chain_with_did_web_and_migration():
    tmp = tempfile.mkdtemp()
    ks0 = KeyStore.load_or_create(os.path.join(tmp, "k0.json"), AGENT)
    ks1 = KeyStore.load_or_create(os.path.join(tmp, "k1.json"), AGENT)
    dp = _priv()
    res = _resolver(_doc(WEB_DID, [_vm(WEB_DID, _pub(dp))]))

    b0 = build_did_binding(AGENT, 0, _b64(ks0.s_pub), dp, did=WEB_DID)
    store = IdentityStore.create(AGENT, ks0, BIND, did_binding=b0)
    ver = store.verify(require_did_binding=True, expected_did=WEB_DID,
                       resolver=res, require_did_host_match=True)
    assert ver.ok, ver.message

    # stale epoch-0 assertion replayed into epoch 1 fails
    b1_stale = copy.deepcopy(b0)
    stale_doc = build_document(AGENT, 1, ks1, BIND, did_binding=b1_stale)
    assert verify_document(stale_doc, require_did_binding=True,
                           resolver=res)[0] is False

    # migration with a fresh epoch-1 assertion succeeds
    b1 = build_did_binding(AGENT, 1, _b64(ks1.s_pub), dp, did=WEB_DID)
    store.migrate(ks0, ks1, BIND, did_binding=b1, resolver=res,
                  require_did_host_match=True)
    ver = store.verify(require_did_binding=True, expected_did=WEB_DID,
                       resolver=res, require_did_host_match=True)
    assert ver.ok, ver.message

    # registry accepts the exported chain with the resolver
    reg = IdentityRegistry()
    ver = reg.publish(store.export_chain(), require_did_binding=True,
                      expected_did=WEB_DID, resolver=res,
                      require_did_host_match=True)
    assert ver.ok, ver.message
    assert reg.verify(AGENT, require_did_binding=True, resolver=res).ok


def test_missing_binding_reports_did_error_code():
    ks = KeyStore.load_or_create(os.path.join(tempfile.mkdtemp(), "id.json"), AGENT)
    doc = build_document(AGENT, 0, ks, BIND)
    res = verify_chain([doc], [], require_did_binding=True)
    assert not res.ok and res.code == ErrorCode.DID_ASSERTION_INVALID


def test_expected_did_pin_with_did_web_rejects_other_did():
    ks = KeyStore.load_or_create(os.path.join(tempfile.mkdtemp(), "id.json"), AGENT)
    dp = _priv()
    other_did = "did:web:other.example"
    doc = _doc(WEB_DID, [_vm(WEB_DID, _pub(dp))])
    res = _resolver(doc)  # only example.com doc configured; other.example fetch would fail
    doc_a = build_document(AGENT, 0, ks, BIND,
                           did_binding=build_did_binding(AGENT, 0, _b64(ks.s_pub), dp, did=WEB_DID))
    assert verify_document(doc_a, expected_did=WEB_DID, resolver=res)[0]
    ok, why = verify_document(doc_a, expected_did=other_did, resolver=res)
    assert not ok and "expected" in why


# --------------------------------------------------------------------------
# Trust anchors: host match + allowed_domains
# --------------------------------------------------------------------------

def test_require_did_host_match_against_agent_domain():
    ks = KeyStore.load_or_create(os.path.join(tempfile.mkdtemp(), "id.json"), AGENT)
    dp = _priv()
    res = _resolver(_doc(WEB_DID, [_vm(WEB_DID, _pub(dp))]))
    binding = build_did_binding(AGENT, 0, _b64(ks.s_pub), dp, did=WEB_DID)

    ok, _ = verify_did_binding(binding, agent_id=AGENT, epoch=0,
                               signing_key_b64=_b64(ks.s_pub), resolver=res,
                               require_did_host_match=True)
    assert ok
    ok, why = verify_did_binding(
        binding, agent_id="agentlink://evil.com/alice", epoch=0,
        signing_key_b64=_b64(ks.s_pub), resolver=res,
        require_did_host_match=True)
    assert not ok and "does not match" in why

    # port and case normalization
    port_did = "did:web:Example.com%3A8443"
    dp2 = _priv(2)
    res2 = _resolver(_doc(port_did, [_vm(port_did, _pub(dp2))]))
    b2 = build_did_binding("agentlink://example.com:8443/alice", 0,
                           _b64(ks.s_pub), dp2, did=port_did)
    ok, why = verify_did_binding(b2, agent_id="agentlink://example.com:8443/alice",
                                 epoch=0, signing_key_b64=_b64(ks.s_pub),
                                 resolver=res2, require_did_host_match=True)
    assert ok, why
    ok, _ = verify_did_binding(b2, agent_id="agentlink://example.com:9443/alice",
                               epoch=0, signing_key_b64=_b64(ks.s_pub),
                               resolver=res2, require_did_host_match=True)
    assert not ok

    # did:key is self-contained and unaffected by the host-match flag
    did_k = did_key_of_private_key(dp)
    bk = build_did_binding(AGENT, 0, _b64(ks.s_pub), dp, did=did_k)
    ok, why = verify_did_binding(bk, agent_id=AGENT, epoch=0,
                                 signing_key_b64=_b64(ks.s_pub),
                                 require_did_host_match=True)
    assert ok, why


def test_allowed_domains_whitelist_blocks_before_fetch():
    calls = []
    doc = _doc(WEB_DID, [_vm(WEB_DID, _pub(_priv()))])
    res = _resolver(doc, calls, allowed_domains=["example.com"])
    res.resolve_document(WEB_DID)
    sub_did = "did:web:agents.example.com"
    res.resolve_document(sub_did)  # subdomain allowed, just fetch (different doc id)
    assert len(calls) == 2

    calls2 = []
    res2 = _resolver(doc, calls2, allowed_domains=["example.com"])
    with pytest.raises(DidResolutionError) as ei:
        res2.resolve_document("did:web:evil.com")
    assert "allowed_domains" in str(ei.value)
    assert calls2 == []


# --------------------------------------------------------------------------
# Caching
# --------------------------------------------------------------------------

def test_cache_ttl_invalidate_and_force_refresh():
    now = [100.0]
    calls = []
    dp = _priv()
    doc = _doc(WEB_DID, [_vm(WEB_DID, _pub(dp))])
    res = _resolver(doc, calls, ttl=10.0, clock=lambda: now[0])
    res.resolve_document(WEB_DID)
    res.resolve_document(WEB_DID + "#key-1")
    assert len(calls) == 1
    now[0] += 9.9
    res.resolve_document(WEB_DID)
    assert len(calls) == 1
    now[0] += 0.2  # expired
    res.resolve_document(WEB_DID)
    assert len(calls) == 2
    res.invalidate(WEB_DID)
    res.resolve_document(WEB_DID)
    assert len(calls) == 3
    res.resolve_document(WEB_DID, force_refresh=True)
    assert len(calls) == 4

    # ttl=0 disables caching
    calls2 = []
    res0 = _resolver(doc, calls2, ttl=0)
    res0.resolve_document(WEB_DID)
    res0.resolve_document(WEB_DID)
    assert len(calls2) == 2
    res0.clear()


def test_fetch_failures_become_did_resolution_error():
    def boom(url, timeout, max_bytes):
        raise RuntimeError("network down")
    res = DidWebResolver(boom)
    with pytest.raises(DidResolutionError):
        res.resolve_document(WEB_DID)

    ks = KeyStore.load_or_create(os.path.join(tempfile.mkdtemp(), "id.json"), AGENT)
    dp = _priv()
    binding = build_did_binding(AGENT, 0, _b64(ks.s_pub), dp, did=WEB_DID)
    ok, why = verify_did_binding(binding, agent_id=AGENT, epoch=0,
                                 signing_key_b64=_b64(ks.s_pub), resolver=res)
    assert not ok and "invalid DID" in why


def test_oversized_document_rejected():
    doc = _doc(WEB_DID, [_vm(WEB_DID, _pub(_priv()))])
    raw = json.dumps(doc).encode()
    res = DidWebResolver(lambda url, timeout, max_bytes: raw, max_bytes=32)
    with pytest.raises(DidResolutionError) as ei:
        res.resolve_document(WEB_DID)
    assert "size limit" in str(ei.value)


# --------------------------------------------------------------------------
# Misc: did:key path unchanged, did:aw still unsupported, default fetcher guard
# --------------------------------------------------------------------------

def test_resolve_did_public_key_dispatch():
    dp = _priv()
    did_k = did_key_of_private_key(dp)
    assert resolve_did_public_key(did_k) == _pub(dp)

    res = _resolver(_doc(WEB_DID, [_vm(WEB_DID, _pub(dp))]))
    assert resolve_did_public_key(WEB_DID, resolver=res) == _pub(dp)

    with pytest.raises(DidResolutionError) as ei:
        resolve_did_public_key("did:aw:abc123")
    assert "did:aw" in str(ei.value)
    with pytest.raises(DidResolutionError):
        resolve_did_public_key("did:example:123")


def test_verify_rejects_did_aw_binding():
    ks = KeyStore.load_or_create(os.path.join(tempfile.mkdtemp(), "id.json"), AGENT)
    dp = _priv()
    b = build_did_binding(AGENT, 0, _b64(ks.s_pub), dp, did="did:aw:abc123")
    ok, why = verify_did_binding(b, agent_id=AGENT, epoch=0,
                                 signing_key_b64=_b64(ks.s_pub))
    assert not ok and "invalid DID" in why


def test_default_fetcher_requires_https():
    from agentlink.did import _default_fetcher
    with pytest.raises(DidResolutionError):
        _default_fetcher("http://example.com/.well-known/did.json", 1.0, 1024)
    with pytest.raises(DidResolutionError):
        _default_fetcher("file:///etc/passwd", 1.0, 1024)


def test_build_binding_validates_did_web_syntax():
    dp = _priv()
    with pytest.raises(DidResolutionError):
        build_did_binding(AGENT, 0, "AAAA", dp, did="did:web:example.com:%2e%2e")
    with pytest.raises(ValueError):
        build_did_binding(AGENT, 0, "AAAA", dp, did=123)  # type: ignore[arg-type]


def test_live_did_web_samples_optional():
    """Real-world did:web documents over HTTPS (skipped when offline)."""
    res = DidWebResolver(timeout=6)
    try:
        res.resolve_document("did:web:veramo.io")
    except DidResolutionError as ex:
        pytest.skip(f"network unavailable: {ex}")
    k2 = resolve_did_public_key("did:web:veramo.io#root-2", resolver=res)
    k3 = resolve_did_public_key("did:web:veramo.io#root-3", resolver=res)
    assert len(k2) == 32 and k2 == k3  # legacy base58 and multibase agree
    with pytest.raises(DidResolutionError):
        resolve_did_public_key("did:web:veramo.io#root-1", resolver=res)  # secp256k1
    with pytest.raises(DidResolutionError):
        resolve_did_public_key("did:web:identity.foundation", resolver=res)  # P-256 only


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
