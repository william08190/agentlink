"""Console approval queue HTTP tests: admin+CSRF, audit, viewer denial."""
import contextlib
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))

import console  # noqa: E402
from agentlink import ApprovalStore  # noqa: E402


def _req(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    if isinstance(body, str):
        body = body.encode("utf-8")
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data, status = resp.read().decode("utf-8"), resp.status
    cookies = [v for k, v in resp.getheaders() if k.lower() == "set-cookie"]
    conn.close()
    return status, data, cookies


@contextlib.contextmanager
def _server(**kw):
    srv = console.make_server("127.0.0.1", 0, **kw)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


def _login(port, user, password):
    st, body, cookies = _req(port, "POST", "/login",
                             json.dumps({"username": user, "password": password}),
                             {"Content-Type": "application/json"})
    assert st == 200, (st, body)
    return {"Cookie": cookies[0].split(";", 1)[0],
            "Content-Type": "application/json",
            "X-CSRF-Token": json.loads(body)["csrf_token"]}


def test_approval_queue_admin_flow_and_audit():
    with tempfile.TemporaryDirectory(prefix="agentlink-console-approval-") as d:
        users = os.path.join(d, "users.json")
        console.add_user(users, "admin", "admin-pass-123", "admin")
        console.add_user(users, "viewer", "viewer-pass-123", "viewer")
        policy = os.path.join(d, "policy.json")
        shutil.copyfile(os.path.join(SDK, "policies", "default.json"), policy)
        approvals = os.path.join(d, "approvals.json")
        audit = os.path.join(d, "audit.jsonl")
        store = ApprovalStore(approvals)
        req = store.create(message_id="msg-1", sender="agentlink://local/bob",
                           target="agentlink://local/hermes", action="request_approval",
                           risk="high", text="请批准部署")
        with _server(users_path=users, policy_path=policy, audit_log=audit,
                     approvals_path=approvals) as port:
            admin = _login(port, "admin", "admin-pass-123")
            st, body, _ = _req(port, "GET", "/api/approvals", headers=admin)
            assert st == 200 and json.loads(body)["count"] == 1
            st, page, _ = _req(port, "GET", "/approvals", headers=admin)
            assert st == 200 and "Approval queue" in page and req["id"] in page
            st, body, _ = _req(port, "POST", f"/api/approvals/{req['id']}/approve",
                               json.dumps({"note": "ok"}), admin)
            assert st == 200 and json.loads(body)["request"]["status"] == "approved"
            assert store.get(req["id"])["status"] == "approved"
            st, body, _ = _req(port, "POST", f"/api/approvals/{req['id']}/deny",
                               json.dumps({}), admin)
            assert st == 400 and "not pending" in body
            viewer = _login(port, "viewer", "viewer-pass-123")
            st, body, _ = _req(port, "GET", "/api/approvals", headers=viewer)
            assert st == 403
            st, body, _ = _req(port, "POST", "/api/approvals/missing/approve",
                               json.dumps({}), viewer)
            assert st == 403
        entries = [json.loads(line) for line in open(audit, encoding="utf-8")]
        assert any(e.get("action") == "approval.approve" and e.get("outcome") == "success"
                   for e in entries)


def test_approval_api_requires_csrf_and_queue_optional():
    with tempfile.TemporaryDirectory(prefix="agentlink-console-approval-") as d:
        users = os.path.join(d, "users.json")
        console.add_user(users, "admin", "admin-pass-123", "admin")
        policy = os.path.join(d, "policy.json")
        shutil.copyfile(os.path.join(SDK, "policies", "default.json"), policy)
        approvals = os.path.join(d, "approvals.json")
        store = ApprovalStore(approvals)
        req = store.create(message_id="msg-2", sender="agentlink://local/bob",
                           target="agentlink://local/hermes", action="request_approval",
                           risk="high", text="请批准")
        with _server(users_path=users, policy_path=policy,
                     audit_log=os.path.join(d, "a.jsonl"), approvals_path=approvals) as port:
            session = _login(port, "admin", "admin-pass-123")
            no_csrf = dict(session)
            no_csrf.pop("X-CSRF-Token")
            st, body, _ = _req(port, "POST", f"/api/approvals/{req['id']}/deny",
                               json.dumps({}), no_csrf)
            assert st == 403 and "CSRF" in body
            assert store.get(req["id"])["status"] == "pending"
        with _server(users_path=users, policy_path=policy) as port:
            admin = _login(port, "admin", "admin-pass-123")
            st, body, _ = _req(port, "GET", "/api/approvals", headers=admin)
            assert st == 404
