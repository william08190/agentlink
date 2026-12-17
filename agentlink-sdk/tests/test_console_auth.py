"""Tests for console multi-user authentication and audit logging (tools/console.py)."""
import contextlib
import http.client
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))

import console  # noqa: E402

DEFAULT_POLICY = os.path.join(SDK, "policies", "default.json")
ALICE_PW = "alice-secret-123"
BOB_PW = "bob-secret-456"


def _setup():
    d = tempfile.mkdtemp(prefix="agentlink-console-auth-")
    users = os.path.join(d, "users.json")
    console.add_user(users, "alice", ALICE_PW, "admin")
    console.add_user(users, "bob", BOB_PW, "viewer")
    policy = os.path.join(d, "policy.json")
    shutil.copyfile(DEFAULT_POLICY, policy)
    return {
        "users_path": users,
        "policy_path": policy,
        "audit_log": os.path.join(d, "audit.jsonl"),
        "_dir": d,
    }


def _paths(p):
    return {k: v for k, v in p.items() if not k.startswith("_")}


def _req(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    if isinstance(body, str):
        body = body.encode("utf-8")
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read().decode("utf-8")
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    cookies = [v for k, v in resp.getheaders() if k.lower() == "set-cookie"]
    status = resp.status
    conn.close()
    return status, hdrs, data, cookies


def _login_json(port, username, password):
    st, hdrs, body, cookies = _req(
        port, "POST", "/login",
        json.dumps({"username": username, "password": password}),
        {"Content-Type": "application/json"})
    cookie = cookies[0].split(";", 1)[0] if cookies else ""
    return st, body, cookie, cookies[0] if cookies else "", hdrs


@contextlib.contextmanager
def _server(**kw):
    srv = console.make_server("127.0.0.1", 0, **kw)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield srv, port
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)


def _audit_entries(path):
    if not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


# --------------------------------------------------------------------------
# Password hashing / users file
# --------------------------------------------------------------------------

def test_password_hash_and_verify():
    salt = b"0123456789abcdef"
    h = console.hash_password("correct horse", salt=salt, iterations=10_000)
    assert h.startswith("pbkdf2_sha256$10000$")
    assert h == console.hash_password("correct horse", salt=salt, iterations=10_000)
    assert h != console.hash_password("correct horse", salt=b"different-salt-1", iterations=10_000)
    assert h != console.hash_password("other horse", salt=salt, iterations=10_000)
    assert console.verify_password("correct horse", h) is True
    assert console.verify_password("wrong horse", h) is False
    assert console.verify_password("", h) is False
    assert console.verify_password("x", "not-a-hash") is False
    assert console.verify_password("x", "pbkdf2_sha256$1000$AAAA$AAAA") is False
    assert console.verify_password("x", "scrypt$10000$AAAA$AAAA") is False
    with pytest.raises(ValueError):
        console.hash_password("")
    with pytest.raises(ValueError):
        console.hash_password("x", iterations=100)


def test_add_user_and_load_users_validation():
    d = tempfile.mkdtemp(prefix="agentlink-users-")
    path = os.path.join(d, "users.json")
    console.add_user(path, "alice", ALICE_PW, "admin")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    users = console.load_users(path)
    assert users["alice"]["role"] == "admin"
    assert console.verify_password(ALICE_PW, users["alice"]["password_hash"])
    # update existing user
    console.add_user(path, "alice", "new-alice-pass", "viewer")
    users = console.load_users(path)
    assert users["alice"]["role"] == "viewer"
    assert console.verify_password("new-alice-pass", users["alice"]["password_hash"])
    assert not console.verify_password(ALICE_PW, users["alice"]["password_hash"])

    for name, pw, role in [("bad name", "longenough", "admin"),
                           ("carol", "short", "admin"),
                           ("carol", "longenough", "root"),
                           ("", "longenough", "admin")]:
        with pytest.raises(ValueError):
            console.add_user(path, name, pw, role)

    # malformed users files are rejected
    bad_cases = [
        "not json",
        json.dumps([]),
        json.dumps({"version": 2, "users": {}}),
        json.dumps({"version": 1, "users": {}}),
        json.dumps({"version": 1, "users": {"a": {"role": "wizard",
                                                  "password_hash": users["alice"]["password_hash"]}}}),
        json.dumps({"version": 1, "users": {"a": {"role": "admin", "password_hash": "plain"}}}),
        json.dumps({"version": 1, "users": {"bad name": {"role": "admin",
                                                         "password_hash": users["alice"]["password_hash"]}}}),
    ]
    for i, text in enumerate(bad_cases):
        bad_path = os.path.join(d, f"bad{i}.json")
        with open(bad_path, "w") as fh:
            fh.write(text)
        with pytest.raises(ValueError):
            console.load_users(bad_path)
    # make_server fails fast on an invalid users file
    with pytest.raises(ValueError):
        console.make_server("127.0.0.1", 0, users_path=os.path.join(d, "bad0.json"))


def test_session_manager_ttl_and_logout():
    now = [1000.0]
    tmp_users = os.path.join(tempfile.mkdtemp(prefix="agentlink-sess-"), "users.json")
    console.add_user(tmp_users, "alice", ALICE_PW, "admin")
    users = console.load_users(tmp_users)
    sm = console.SessionManager(users, ttl=30.0, clock=lambda: now[0])
    assert sm.login("alice", "wrong") is None
    assert sm.login("ghost", "whatever") is None
    token = sm.login("alice", ALICE_PW)
    assert token and len(token) >= 32
    sess = sm.get(token)
    assert sess["username"] == "alice" and sess["role"] == "admin" and len(sess["csrf"]) >= 32
    token2 = sm.login("alice", ALICE_PW)
    assert sm.get(token2)["csrf"] != sess["csrf"]
    now[0] += 29.9
    assert sm.get(token) is not None
    now[0] += 0.2
    assert sm.get(token) is None  # expired and purged
    token3 = sm.login("alice", ALICE_PW)
    sm.logout(token3)
    assert sm.get(token3) is None
    with pytest.raises(ValueError):
        console.SessionManager(users, ttl=0)


# --------------------------------------------------------------------------
# HTTP auth flow
# --------------------------------------------------------------------------

def test_auth_required_and_login_flow():
    p = _setup()
    paths = _paths(p)
    with _server(**paths) as (_, port):
        # unauthenticated requests
        st, hdrs, body, _ = _req(port, "GET", "/")
        assert st == 303 and hdrs.get("location") == "/login"
        st, _, body, _ = _req(port, "GET", "/login")
        assert st == 200 and "Sign in" in body and 'name="password"' in body
        st, _, body, _ = _req(port, "GET", "/api/state")
        assert st == 401 and json.loads(body)["ok"] is False
        st, _, body, _ = _req(port, "GET", "/api/verify")
        assert st == 401
        st, _, body, _ = _req(port, "POST", "/api/policy", "{}",
                              {"Content-Type": "application/json"})
        assert st == 401
        st, hdrs, _, _ = _req(port, "GET", "/audit")
        assert st == 303 and hdrs["location"] == "/login"

        # wrong password / unknown user
        st, body, cookie, _, _ = _login_json(port, "alice", "wrong-password")
        assert st == 401 and cookie == "" and json.loads(body)["ok"] is False
        st, _, cookie, _, _ = _login_json(port, "nobody", "whatever")
        assert st == 401 and cookie == ""
        # oversized login body -> 413
        st, _, _, _ = _req(port, "POST", "/login", "x" * 20000,
                           {"Content-Type": "application/json"})
        assert st == 413

        # valid JSON login
        st, body, cookie, raw_cookie, _ = _login_json(port, "alice", ALICE_PW)
        assert st == 200
        data = json.loads(body)
        assert data["ok"] is True and data["username"] == "alice"
        assert data["role"] == "admin" and len(data["csrf_token"]) >= 32
        assert cookie.startswith("al_console_session=")
        assert "HttpOnly" in raw_cookie and "SameSite=Strict" in raw_cookie
        assert "Path=/" in raw_cookie and "Max-Age=" in raw_cookie

        # authenticated pages
        st, hdrs, body, _ = _req(port, "GET", "/", headers={"Cookie": cookie})
        assert st == 200 and "text/html" in hdrs["content-type"]
        assert "Signed in as" in body and "alice" in body and "Policy editor" in body
        assert 'name="csrf-token"' in body
        assert data["csrf_token"] in body
        assert hdrs.get("x-frame-options") == "DENY"
        assert hdrs.get("x-content-type-options") == "nosniff"
        st, _, body, _ = _req(port, "GET", "/report.html", headers={"Cookie": cookie})
        assert st == 200 and "Policy" in body
        st, _, body, _ = _req(port, "GET", "/api/me", headers={"Cookie": cookie})
        me = json.loads(body)
        assert me["username"] == "alice" and me["role"] == "admin"
        assert me["csrf_token"] == data["csrf_token"] and me["auth_required"] is True
        st, _, body, _ = _req(port, "GET", "/api/state", headers={"Cookie": cookie})
        assert st == 200 and json.loads(body)["policy"]["valid"] is True
        # already-logged-in /login redirects to /
        st, hdrs, _, _ = _req(port, "GET", "/login", headers={"Cookie": cookie})
        assert st == 303 and hdrs["location"] == "/"

        # form login redirects and sets cookie on 303
        form = "username=alice&password=" + ALICE_PW
        st, hdrs, _, cookies = _req(
            port, "POST", "/login", form,
            {"Content-Type": "application/x-www-form-urlencoded"})
        assert st == 303 and hdrs["location"] == "/"
        assert cookies and "al_console_session=" in cookies[0]
        # bad form login renders login page again
        st, _, body, _ = _req(port, "POST", "/login", "username=alice&password=nope",
                              {"Content-Type": "application/x-www-form-urlencoded"})
        assert st == 401 and "Invalid username or password" in body

    entries = _audit_entries(p["audit_log"])
    actions = [(e["action"], e["outcome"]) for e in entries]
    assert ("login", "failure") in actions
    assert ("login", "success") in actions
    assert any(e["action"] == "access.denied" for e in entries)
    blob = open(p["audit_log"], encoding="utf-8").read()
    assert ALICE_PW not in blob and "wrong-password" not in blob
    assert stat.S_IMODE(os.stat(p["audit_log"]).st_mode) == 0o600


def test_viewer_is_read_only_and_audited():
    p = _setup()
    paths = _paths(p)
    with _server(**paths) as (_, port):
        st, body, cookie, _, _ = _login_json(port, "bob", BOB_PW)
        assert st == 200 and json.loads(body)["role"] == "viewer"
        csrf = json.loads(body)["csrf_token"]

        st, _, body, _ = _req(port, "GET", "/", headers={"Cookie": cookie})
        assert st == 200
        assert "Read-only: policy editing requires the admin role." in body
        assert "Validate &amp; save" not in body
        assert "Signed in as" in body and "bob" in body

        # viewer cannot save policy, even with a valid CSRF token
        before = open(p["policy_path"], encoding="utf-8").read()
        new = json.load(open(DEFAULT_POLICY))
        new["roles"]["carol"] = "admin"
        st, _, body, _ = _req(
            port, "POST", "/api/policy", json.dumps(new),
            {"Content-Type": "application/json", "Cookie": cookie,
             "X-CSRF-Token": csrf})
        assert st == 403 and "admin role required" in json.loads(body)["error"]
        assert open(p["policy_path"], encoding="utf-8").read() == before

        # viewer can read state/verify but not audit
        st, _, _, _ = _req(port, "GET", "/api/state", headers={"Cookie": cookie})
        assert st == 200
        st, _, body, _ = _req(port, "GET", "/api/verify", headers={"Cookie": cookie})
        assert st == 200 and json.loads(body)["identity"] is None
        st, _, body, _ = _req(port, "GET", "/api/audit", headers={"Cookie": cookie})
        assert st == 403 and "admin role required" in json.loads(body)["error"]
        st, _, body, _ = _req(port, "GET", "/audit", headers={"Cookie": cookie})
        assert st == 403 and "403 Forbidden" in body

    entries = _audit_entries(p["audit_log"])
    denied_policy = [e for e in entries if e["action"] == "policy.save" and e["outcome"] == "denied"]
    assert denied_policy and denied_policy[0]["actor"] == "bob"
    assert any(e["action"] == "verify.run" and e["actor"] == "bob" for e in entries)
    assert any(e["action"] == "access.denied" and e["actor"] == "bob" for e in entries)


def test_admin_policy_save_requires_csrf_and_is_audited():
    p = _setup()
    paths = _paths(p)
    with _server(**paths) as (_, port):
        st, body, cookie, _, _ = _login_json(port, "alice", ALICE_PW)
        assert st == 200
        csrf = json.loads(body)["csrf_token"]
        auth = {"Cookie": cookie, "Content-Type": "application/json"}
        new = json.load(open(DEFAULT_POLICY))
        new["roles"]["carol"] = "admin"
        payload = json.dumps(new)

        # missing / wrong CSRF
        st, _, body, _ = _req(port, "POST", "/api/policy", payload,
                              {"Cookie": cookie, "Content-Type": "application/json"})
        assert st == 403 and "CSRF" in json.loads(body)["error"]
        st, _, body, _ = _req(port, "POST", "/api/policy", payload,
                              dict(auth, **{"X-CSRF-Token": "wrong"}))
        assert st == 403 and "CSRF" in json.loads(body)["error"]

        # wrong content type / invalid JSON / invalid policy
        st, _, _, _ = _req(port, "POST", "/api/policy", payload,
                           {"Cookie": cookie, "Content-Type": "text/plain",
                            "X-CSRF-Token": csrf})
        assert st == 415
        st, _, body, _ = _req(port, "POST", "/api/policy", "{bad json",
                              dict(auth, **{"X-CSRF-Token": csrf}))
        assert st == 400 and json.loads(body)["ok"] is False
        before = open(p["policy_path"], encoding="utf-8").read()
        st, _, body, _ = _req(port, "POST", "/api/policy", '{"version": 1}',
                              dict(auth, **{"X-CSRF-Token": csrf}))
        assert st == 400 and json.loads(body)["ok"] is False
        assert open(p["policy_path"], encoding="utf-8").read() == before

        # valid save
        st, _, body, _ = _req(port, "POST", "/api/policy", payload,
                              dict(auth, **{"X-CSRF-Token": csrf}))
        assert st == 200 and json.loads(body)["ok"] is True
        assert json.load(open(p["policy_path"]))["roles"]["carol"] == "admin"
        assert os.path.exists(p["policy_path"] + ".bak")

    entries = _audit_entries(p["audit_log"])
    policy_events = [e for e in entries if e["action"] == "policy.save"]
    assert any(e["outcome"] == "denied" and "CSRF" in e["detail"] for e in policy_events)
    assert any(e["outcome"] == "failure" and "invalid JSON" in e["detail"] for e in policy_events)
    assert any(e["outcome"] == "failure" and "validation rejected" in e["detail"] for e in policy_events)
    success = [e for e in policy_events if e["outcome"] == "success"]
    assert success and success[0]["actor"] == "alice" and success[0]["role"] == "admin"
    assert all("password" not in e for e in entries)


def test_audit_api_and_html_escape():
    p = _setup()
    paths = _paths(p)
    with _server(**paths) as (_, port):
        # malicious username in a failed login must be escaped in audit HTML
        xss_user = "<img src=x onerror=alert(1)>"
        st, _, _, _, _ = _login_json(port, xss_user, "badpass")
        assert st == 401
        st, body, cookie, _, _ = _login_json(port, "alice", ALICE_PW)
        csrf = json.loads(body)["csrf_token"]
        cookie = cookie
        hdr = {"Cookie": cookie}

        st, _, _, _ = _req(port, "GET", "/api/verify", headers=hdr)
        assert st == 200

        st, _, body, _ = _req(port, "GET", "/api/audit?limit=50", headers=hdr)
        assert st == 200
        data = json.loads(body)
        assert data["ok"] is True and data["count"] == len(data["entries"]) >= 3
        assert data["entries"][0]["action"] == "audit.read" or \
            any(e["action"] in ("audit.read", "verify.run", "login") for e in data["entries"])
        # newest first
        assert data["entries"][0]["ts"] >= data["entries"][-1]["ts"]
        # bad limit falls back, huge limit clamped
        st, _, body, _ = _req(port, "GET", "/api/audit?limit=abc", headers=hdr)
        assert st == 200 and json.loads(body)["ok"] is True
        st, _, body, _ = _req(port, "GET", "/api/audit?limit=99999", headers=hdr)
        assert st == 200 and json.loads(body)["count"] <= 500

        st, _, body, _ = _req(port, "GET", "/audit", headers=hdr)
        assert st == 200 and "Audit log" in body
        assert "<img src=x" not in body and "&lt;img src=x" in body
        assert "login" in body and "verify.run" in body

    entries = _audit_entries(p["audit_log"])
    assert any(e["action"] == "audit.read" and e["outcome"] == "success" for e in entries)


def test_logout_requires_csrf_and_invalidates_session():
    p = _setup()
    paths = _paths(p)
    with _server(**paths) as (_, port):
        st, body, cookie, _, _ = _login_json(port, "alice", ALICE_PW)
        csrf = json.loads(body)["csrf_token"]
        hdr = {"Cookie": cookie}

        st, _, body, _ = _req(port, "POST", "/logout", "", hdr)
        assert st == 403 and "CSRF" in json.loads(body)["error"]
        st, _, _, _ = _req(port, "GET", "/api/state", headers=hdr)
        assert st == 200  # session still valid after rejected logout

        st, _, body, cookies = _req(port, "POST", "/logout", "",
                                    dict(hdr, **{"X-CSRF-Token": csrf}))
        assert st == 200 and json.loads(body)["ok"] is True
        assert cookies and "Max-Age=0" in cookies[0] and "al_console_session=;" in cookies[0]

        st, _, _, _ = _req(port, "GET", "/api/state", headers=hdr)
        assert st == 401  # old cookie no longer accepted

    entries = _audit_entries(p["audit_log"])
    assert any(e["action"] == "logout" and e["outcome"] == "denied" for e in entries)
    assert any(e["action"] == "logout" and e["outcome"] == "success" for e in entries)


def test_open_mode_without_users_file_stays_trusted_local():
    p = _setup()
    paths = _paths(p)
    paths.pop("users_path")
    with _server(**paths) as (_, port):
        st, _, body, _ = _req(port, "GET", "/")
        assert st == 200 and "Policy editor" in body and "Signed in as" not in body
        st, _, body, _ = _req(port, "GET", "/api/me")
        me = json.loads(body)
        assert me["username"] == "local" and me["role"] == "admin"
        assert me["auth_required"] is False
        new = json.load(open(DEFAULT_POLICY))
        new["roles"]["carol"] = "admin"
        st, _, body, _ = _req(port, "POST", "/api/policy", json.dumps(new),
                              {"Content-Type": "application/json"})
        assert st == 200 and json.loads(body)["ok"] is True
        assert any(e["actor"] == "local" and e["action"] == "policy.save"
                   for e in _audit_entries(p["audit_log"]))
        st, _, body, _ = _req(port, "GET", "/api/audit")
        assert st == 200 and json.loads(body)["ok"] is True


def test_cli_add_user_and_serve_errors(capsys):
    d = tempfile.mkdtemp(prefix="agentlink-cli-auth-")
    users = os.path.join(d, "users.json")
    script = os.path.join(SDK, "tools", "console.py")
    p = subprocess.run(
        [sys.executable, script, "add-user", "--users", users,
         "--username", "carol", "--role", "admin", "--password-stdin"],
        input="carol-secret-123\n", capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    assert "user added: carol (admin)" in p.stdout
    assert stat.S_IMODE(os.stat(users).st_mode) == 0o600
    loaded = console.load_users(users)
    assert loaded["carol"]["role"] == "admin"
    assert console.verify_password("carol-secret-123", loaded["carol"]["password_hash"])

    # weak password rejected with exit code 2
    p2 = subprocess.run(
        [sys.executable, script, "add-user", "--users", users,
         "--username", "dave", "--role", "viewer", "--password-stdin"],
        input="short\n", capture_output=True, text=True)
    assert p2.returncode == 2 and "at least 8" in p2.stderr

    # invalid role is rejected by argparse (exit 2)
    p3 = subprocess.run(
        [sys.executable, script, "add-user", "--users", users,
         "--username", "dave", "--role", "root", "--password-stdin"],
        input="longenough-pass\n", capture_output=True, text=True)
    assert p3.returncode == 2

    # serve fails fast with an invalid users file (exit 2, no server started)
    bad = os.path.join(d, "bad-users.json")
    with open(bad, "w") as fh:
        json.dump({"version": 2, "users": {}}, fh)
    rc = console.main(["serve", "--users", bad, "--host", "127.0.0.1",
                       "--port", "0", "--policy", os.path.join(d, "p.json")])
    assert rc == 2
    captured = capsys.readouterr()
    assert "console serve failed" in captured.err


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
