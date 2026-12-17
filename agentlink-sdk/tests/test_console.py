"""Tests for the human console tool (tools/console.py)."""
import base64
import json
import os
import shutil
import sys
import tempfile
import threading
import urllib.error
import urllib.request

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))

import console  # noqa: E402
from agentlink import IdentityRegistry, IdentityStore, KeyStore  # noqa: E402

ALICE = "agentlink://local/alice"
DEFAULT_POLICY = os.path.join(SDK, "policies", "default.json")


def _setup():
    d = tempfile.mkdtemp(prefix="agentlink-console-")
    k0 = KeyStore.load_or_create(os.path.join(d, "k0.json"), ALICE)
    k1 = KeyStore.load_or_create(os.path.join(d, "k1.json"), ALICE)
    store = IdentityStore.create(
        ALICE, k0,
        [{"transport": "aweb", "address": "local/alice", "host_id": "ws-1",
          "did": "did:key:z6Mktest"}],
        path=os.path.join(d, "identity.json"))
    store.migrate(k0, k1, [{"transport": "aweb", "address": "local/alice",
                            "host_id": "ws-2", "did": "did:key:z6Mktest"}],
                  reason="host-migration")
    reg = IdentityRegistry(os.path.join(d, "registry.json"))
    assert reg.publish(store.export_chain()).ok
    policy = os.path.join(d, "policy.json")
    shutil.copyfile(DEFAULT_POLICY, policy)
    return {
        "policy_path": policy,
        "identity_path": os.path.join(d, "identity.json"),
        "registry_path": os.path.join(d, "registry.json"),
        "keystore_path": os.path.join(d, "k1.json"),
        "_k1": k1,
    }


def _private_key_b64(ks: KeyStore):
    return base64.b64encode(ks.s_priv.private_bytes_raw()).decode()


def test_load_state_shape_and_no_private_material():
    p = _setup()
    ks = p.pop("_k1")
    state = console.load_state(**p)
    ident = state["identity"]
    assert ident["agent_id"] == ALICE and ident["epoch"] == 1
    assert ident["verification"]["ok"] is True
    assert ident["verification"]["status"] == "valid"
    assert ident["keys"]["signing"]["fingerprint"].startswith("SHA256:")
    assert ident["did_binding"] == {"present": False} or ident["did_binding"]["present"] is False
    assert state["policy"]["valid"] is True
    assert state["registry"]["count"] == 1
    assert state["registry"]["agents"][ALICE]["status"] == "valid"
    assert state["keystore"]["private_key_present"] is True
    assert not state["warnings"], state["warnings"]

    blob = json.dumps(state)
    assert "x25519_private" not in blob and "ed25519_private" not in blob
    assert _private_key_b64(ks) not in blob
    raw = json.loads(open(p["keystore_path"]).read())
    assert raw["ed25519_private"] not in blob and raw["x25519_private"] not in blob


def test_render_status_and_report():
    p = _setup()
    ks = p.pop("_k1")
    state = console.load_state(**p)
    text = console.render_status(state)
    assert ALICE in text and "verification=valid" in text and "epoch=1" in text
    assert "did_binding: absent" in text
    assert "host-migration" in text

    html = console.render_report_html(state)
    assert "<!doctype html>" in html.lower()
    assert ALICE in html and "Identity chain" in html and "Policy editor" not in html
    assert "SHA256:" in html
    assert _private_key_b64(ks) not in html


def test_report_escapes_html_and_never_leaks_private_keys():
    p = _setup()
    p.pop("_k1")
    policy = json.load(open(p["policy_path"]))
    policy["roles"]["<img src=x onerror=alert(1)>"] = "guest"
    policy["send"]["rules"][0]["reason"] = '<script>alert("x")</script>'
    with open(p["policy_path"], "w") as f:
        json.dump(policy, f)
    state = console.load_state(**p)
    html = console.render_report_html(state)
    assert "<script>alert" not in html and "<img src=x" not in html
    assert "&lt;script&gt;" in html and "&lt;img src=x" in html


def test_validate_and_save_policy():
    p = _setup()
    ok, err = console.validate_policy(json.load(open(DEFAULT_POLICY)))
    assert ok, err
    for bad in (
        {"version": 2, "roles": {}, "send": {"default": "member", "rules": []},
         "actions": {"default": "deny", "rules": []}},
        {"version": 1, "roles": {"a": "wizard"}, "send": {"default": "member", "rules": []},
         "actions": {"default": "deny", "rules": []}},
        {"version": 1, "roles": {}, "send": {"default": "member", "rules": []},
         "actions": {"default": "maybe", "rules": []}},
    ):
        assert console.validate_policy(bad)[0] is False

    new = json.load(open(DEFAULT_POLICY))
    new["roles"]["carol"] = "admin"
    ok, err = console.save_policy(p["policy_path"], new)
    assert ok, err
    assert json.load(open(p["policy_path"]))["roles"]["carol"] == "admin"
    assert os.path.exists(p["policy_path"] + ".bak")
    before = open(p["policy_path"]).read()
    ok2, _ = console.save_policy(p["policy_path"], {"version": 1})
    assert ok2 is False and open(p["policy_path"]).read() == before


def _request(url, data=None, headers=None, method=None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read().decode()


def test_http_console_endpoints_and_policy_save():
    p = _setup()
    paths = {k: v for k, v in p.items() if not k.startswith("_")}
    srv = console.make_server("127.0.0.1", 0, **paths)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        code, ctype, body = _request(base + "/")
        assert code == 200 and "text/html" in ctype
        assert "Policy editor" in body and ALICE in body

        code, _, body = _request(base + "/api/state")
        assert code == 200
        st = json.loads(body)
        assert st["identity"]["epoch"] == 1 and st["identity"]["verification"]["ok"]

        code, _, body = _request(base + "/api/verify")
        assert code == 200 and json.loads(body)["identity"]["status"] == "valid"

        # wrong content type -> 415
        code, _, _ = _request(base + "/api/policy", data=b"{}",
                              headers={"Content-Type": "text/plain"}, method="POST")
        assert code == 415

        # invalid policy -> 400, file untouched
        before = open(paths["policy_path"]).read()
        code, _, body = _request(base + "/api/policy", data=b'{"version":1}',
                                 headers={"Content-Type": "application/json"}, method="POST")
        assert code == 400 and json.loads(body)["ok"] is False
        assert open(paths["policy_path"]).read() == before

        # valid policy -> 200, saved
        new = json.load(open(DEFAULT_POLICY))
        new["roles"]["carol"] = "admin"
        code, _, body = _request(base + "/api/policy",
                                 data=json.dumps(new).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
        assert code == 200 and json.loads(body)["ok"] is True
        assert json.load(open(paths["policy_path"]))["roles"]["carol"] == "admin"

        code, _, _ = _request(base + "/nope")
        assert code == 404
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)


def test_cli_status_and_export_main(tmp_path=None):
    p = _setup()
    out = os.path.join(os.path.dirname(p["policy_path"]), "report.html")
    rc = console.main(["export", "-o", out, "--policy", p["policy_path"],
                       "--identity", p["identity_path"], "--registry", p["registry_path"],
                       "--keystore", p["keystore_path"]])
    assert rc == 0 and os.path.exists(out)
    html = open(out).read()
    assert ALICE in html and "Identity chain" in html
    rc = console.main(["status", "--policy", p["policy_path"], "--identity", p["identity_path"]])
    assert rc == 0


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
