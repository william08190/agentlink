"""Tests for the unified §7 signature model (plaintext envelope + E2EE app_signature)."""
import copy
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentlink import (
    KeyStore, PeerKeyRing, build_envelope, canonical_json_bytes, open_crypto, seal,
    sign_envelope, signed_payload_for, verify_envelope_signature,
)
from agentlink.crypto import CryptoError, _aad, _b64d, _b64e, _derive_key
from agentlink.crypto import AESGCM
from cryptography.hazmat.primitives.asymmetric import x25519

ALICE = "agentlink://local/alice"
BOB = "agentlink://local/bob"


def _ks(tmp):
    d = tempfile.mkdtemp(prefix="agentlink-sig-")
    a = KeyStore.load_or_create(os.path.join(d, "a.json"), ALICE)
    b = KeyStore.load_or_create(os.path.join(d, "b.json"), BOB)
    return a, b


def _ring(a, b):
    r = PeerKeyRing()
    r.add(a.public_bundle())
    r.add(b.public_bundle())
    return r


def test_sign_envelope_shape_and_roundtrip():
    alice, _ = _ks(None)
    env = build_envelope(sender=ALICE, recipients=[BOB], text="hello")
    signed = sign_envelope(env, alice)
    sig = signed["signature"]
    assert set(sig) == {"signed_payload", "value", "key_id", "algorithm"}
    assert sig["algorithm"] == "Ed25519" and sig["key_id"] == alice.kid
    assert sig["signed_payload"] == signed_payload_for(env)
    assert json.loads(sig["signed_payload"]) == env
    ok, why = verify_envelope_signature(signed, _b64e(alice.s_pub))
    assert ok, why


def test_signature_binds_envelope_content():
    alice, _ = _ks(None)
    env = build_envelope(sender=ALICE, recipients=[BOB], text="hello")
    signed = sign_envelope(env, alice)

    tampered = copy.deepcopy(signed)
    tampered["payload"]["parts"][0]["text"] = "evil"
    ok, why = verify_envelope_signature(tampered, _b64e(alice.s_pub))
    assert not ok and "signed_payload" in why

    tampered2 = copy.deepcopy(signed)
    tampered2["signature"]["signed_payload"] = signed_payload_for(tampered)
    ok2, _ = verify_envelope_signature(tampered2, _b64e(alice.s_pub))
    assert not ok2


def test_signature_wrong_key_and_key_id_rejected():
    alice, bob = _ks(None)
    signed = sign_envelope(build_envelope(sender=ALICE, recipients=[BOB], text="x"), alice)
    assert verify_envelope_signature(signed, _b64e(bob.s_pub))[0] is False
    assert verify_envelope_signature(signed, _b64e(alice.s_pub), key_id=bob.kid)[0] is False
    assert verify_envelope_signature(signed, _b64e(alice.s_pub), key_id=alice.kid)[0] is True


def test_signature_missing_or_unsupported_algorithm():
    alice, _ = _ks(None)
    assert verify_envelope_signature({}, _b64e(alice.s_pub))[0] is False
    signed = sign_envelope(build_envelope(sender=ALICE, recipients=[BOB], text="x"), alice)
    signed["signature"]["algorithm"] = "RSA"
    assert verify_envelope_signature(signed, _b64e(alice.s_pub))[0] is False


def test_re_sign_replaces_previous_signature():
    alice, bob = _ks(None)
    env = build_envelope(sender=ALICE, recipients=[BOB], text="x")
    once = sign_envelope(env, alice)
    twice = sign_envelope(once, bob)                       # signature field is not covered
    assert twice["signature"]["key_id"] == bob.kid
    assert verify_envelope_signature(twice, _b64e(bob.s_pub))[0] is True


def test_e2ee_inner_app_signature_is_sec7_structure():
    alice, bob = _ks(None)
    ring = _ring(alice, bob)
    env = build_envelope(sender=ALICE, recipients=[BOB], text="secret")
    ce = seal(env, alice, ring.get(BOB))
    opened, info = open_crypto(json.dumps(ce), bob, ring)
    assert opened == env and info["app_signature_verified"] is True

    # inspect the decrypted inner payload directly: app_signature must be a §7 object
    epk = _b64d(ce["ephemeral_pub"], field="epk")
    nonce = _b64d(ce["nonce"], field="nonce")
    shared = bob.x_priv.exchange(x25519.X25519PublicKey.from_public_bytes(epk))
    key = _derive_key(shared, epk, bob.x_pub, ALICE, BOB)
    inner = json.loads(AESGCM(key).decrypt(nonce, _b64d(ce["ciphertext"], field="ct"), _aad(ce)))
    sig = inner["app_signature"]
    assert isinstance(sig, dict)
    assert set(sig) == {"signed_payload", "value", "key_id", "algorithm"}
    assert sig["kid" if "kid" in sig else "key_id"] == alice.kid
    assert sig["signed_payload"] == signed_payload_for(env)


def test_e2ee_accepts_legacy_bare_base64_app_signature():
    """Ciphertexts produced by P1-E2EE (bare base64 app_signature) still open."""
    alice, bob = _ks(None)
    ring = _ring(alice, bob)
    env = build_envelope(sender=ALICE, recipients=[BOB], text="legacy")
    ce = seal(env, alice, ring.get(BOB))

    # rebuild inner with the old bare-base64 form, keep the same envelope key
    epk = _b64d(ce["ephemeral_pub"], field="epk")
    nonce = _b64d(ce["nonce"], field="nonce")
    shared = bob.x_priv.exchange(x25519.X25519PublicKey.from_public_bytes(epk))
    key = _derive_key(shared, epk, bob.x_pub, ALICE, BOB)
    legacy_sig = _b64e(alice.s_priv.sign(canonical_json_bytes(env)))
    inner = {"envelope": env, "app_signature": legacy_sig}
    ce2 = dict(ce)
    ce2["ciphertext"] = _b64e(AESGCM(key).encrypt(nonce, canonical_json_bytes(inner), _aad(ce)))
    opened, info = open_crypto(json.dumps(ce2), bob, ring)
    assert opened == env and info["app_signature_verified"] is True


def test_e2ee_rejects_tampered_app_signature():
    alice, bob = _ks(None)
    ring = _ring(alice, bob)
    env = build_envelope(sender=ALICE, recipients=[BOB], text="secret")
    ce = seal(env, alice, ring.get(BOB))
    # tamper the decrypted inner: wrong signer value
    epk = _b64d(ce["ephemeral_pub"], field="epk")
    nonce = _b64d(ce["nonce"], field="nonce")
    shared = bob.x_priv.exchange(x25519.X25519PublicKey.from_public_bytes(epk))
    key = _derive_key(shared, epk, bob.x_pub, ALICE, BOB)
    inner = json.loads(AESGCM(key).decrypt(nonce, _b64d(ce["ciphertext"], field="ct"), _aad(ce)))
    inner["app_signature"] = sign_envelope(env, bob)["signature"]  # signed by bob, not alice
    ce2 = dict(ce)
    ce2["ciphertext"] = _b64e(AESGCM(key).encrypt(nonce, canonical_json_bytes(inner), _aad(ce)))
    try:
        open_crypto(json.dumps(ce2), bob, ring)
        raise AssertionError("expected UNTRUSTED_SENDER")
    except CryptoError as e:
        assert e.code == "ERR_UNTRUSTED_SENDER"


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
