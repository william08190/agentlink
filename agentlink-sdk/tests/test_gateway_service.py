"""Standalone gateway service tests: core + HTTP API (stdlib, no external deps)."""
import contextlib
import http.client
import json
import os
import sys
import tempfile
import threading
from pathlib import Path

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))

from agentlink import KeyStore, build_envelope, sign_envelope  # noqa: E402
from agentlink.service import GatewayService, ServiceError  # noqa: E402
from gateway_server import make_server  # noqa: E402

ALICE = "agentlink://local/alice"
BOB = "agentlink://local/bob"
CAROL = "agentlink://local/carol"


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="agentlink-service-") as d:
        yield Path(d)


def service(tmp_path):
    return GatewayService(str(tmp_path / "gateway.db"), state_dir=str(tmp_path / "state"))


def register(svc, agent_id, **kwargs):
    return svc.register_agent(agent_id, display_name=agent_id.rsplit("/", 1)[-1], **kwargs)


def test_register_directory_and_token_auth(tmp_path):
    svc = service(tmp_path)
    a = register(svc, ALICE, capabilities=["chat", "code"])
    b = register(svc, BOB)
    assert a["token"] and a["token"] != b["token"]
    assert "token" not in json.dumps(a["agent"])
    assert svc.get_agent(ALICE)["capabilities"] == ["chat", "code"]
    assert len(svc.list_agents(search="ali")) == 1
    assert svc.authenticate(a["token"]) == ALICE
    with pytest.raises(ServiceError) as ex:
        svc.authenticate("wrong-token")
    assert ex.value.status == 401
    with pytest.raises(ServiceError):
        register(svc, ALICE)
    with pytest.raises(ServiceError):
        svc.register_agent("alice")


def test_send_inbox_receipts_and_idempotency(tmp_path):
    svc = service(tmp_path)
    ta = register(svc, ALICE)["token"]
    tb = register(svc, BOB)["token"]
    assert svc.authenticate(ta) == ALICE

    sent = svc.send_message(ALICE, {
        "text": "你好 bob", "recipients": [BOB], "idempotency_key": "idem-1"})
    mid = sent["message_id"]
    assert sent["ok"] is True and sent["status"] == "accepted"
    assert svc.inbox(BOB)[0]["message_id"] == mid
    assert svc.inbox(ALICE) == []
    assert svc.get_message(BOB, mid)["envelope"]["sender"] == ALICE

    # Duplicate key -> 409 and no second message.
    with pytest.raises(ServiceError) as ex:
        svc.send_message(ALICE, {
            "text": "again", "recipients": [BOB], "idempotency_key": "idem-1"})
    assert ex.value.status == 409 and ex.value.code == "ERR_DUPLICATE"

    # Receipts: read marks the inbox entry as read; unread=False still lists it.
    svc.add_receipt(mid, "read", BOB, "displayed")
    assert svc.inbox(BOB) == []
    assert len(svc.inbox(BOB, only_unread=False)) == 1
    states = [r["state"] for r in svc.list_receipts(BOB, mid)]
    assert states == ["accepted", "read"]
    svc.add_receipt(mid, "read", BOB, "repeat")  # unique -> no error
    with pytest.raises(ServiceError):
        svc.add_receipt(mid, "bogus", BOB)
    with pytest.raises(ServiceError):
        svc.add_receipt(mid, "read", CAROL)

    # Unregistered recipient is rejected before any insert.
    with pytest.raises(ServiceError) as ex:
        svc.send_message(ALICE, {"text": "x", "recipients": [CAROL]})
    assert ex.value.status == 404
    assert ta and tb  # tokens are used above via authenticate for alice


def test_signed_control_and_envelope_submission(tmp_path):
    svc = service(tmp_path)
    register(svc, ALICE)
    register(svc, BOB)
    keys = KeyStore.load_or_create(str(tmp_path / "alice-keystore.json"), ALICE)

    env = build_envelope(
        sender=ALICE, recipients=[BOB], text="signed control",
        extra={"control": {"action": "request_approval", "target": BOB,
                           "args": {}, "risk": "high",
                           "approval": {"required": True, "status": "approved"}}})
    signed = sign_envelope(env, keys)
    out = svc.send_message(ALICE, {"envelope": signed})
    assert out["ok"] is True
    assert svc.inbox(BOB)[0]["envelope"]["signature"]["value"] == signed["signature"]["value"]

    # Unsigned control is rejected by the protocol gateway.
    with pytest.raises(ServiceError) as ex:
        svc.send_message(ALICE, {"envelope": env})
    assert ex.value.code == "ERR_IDENTITY_UNVERIFIED"

    # Pending high-risk approval is rejected.
    pending = dict(signed)
    pending["control"] = dict(signed["control"])
    pending["control"]["approval"] = {"required": True, "status": "pending"}
    with pytest.raises(ServiceError) as ex:
        svc.send_message(ALICE, {"envelope": pending})
    assert ex.value.code == "ERR_APPROVAL_REQUIRED"

    # Envelope sender must match the bearer identity.
    with pytest.raises(ServiceError) as ex:
        svc.send_message(BOB, {"envelope": signed})
    assert ex.value.status == 403


@contextlib.contextmanager
def http_server(tmp_path):
    srv = make_server("127.0.0.1", 0, db_path=str(tmp_path / "http.db"))
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


def req(port, method, path, body=None, token=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {}
    payload = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    conn.request(method, path, body=payload, headers=headers)
    resp = conn.getresponse()
    data = resp.read().decode("utf-8")
    status = resp.status
    conn.close()
    return status, json.loads(data)


def test_http_api_end_to_end(tmp_path):
    with http_server(tmp_path) as port:
        st, body = req(port, "GET", "/healthz")
        assert st == 200 and body["ok"] is True

        st, body = req(port, "GET", "/v1/agents")
        assert st == 200 and body["count"] == 0

        st, body = req(port, "POST", "/v1/agents", {"agent_id": ALICE, "display_name": "Alice"})
        assert st == 201
        alice_token = body["token"]
        st, body = req(port, "POST", "/v1/agents", {"agent_id": BOB})
        assert st == 201
        bob_token = body["token"]
        st, body = req(port, "GET", "/v1/agents?search=ali")
        assert st == 200 and body["count"] == 1

        st, body = req(port, "POST", "/v1/messages", {"text": "hello", "recipients": [BOB]})
        assert st == 401 and body["error"] == "ERR_IDENTITY_UNVERIFIED"

        st, body = req(port, "POST", "/v1/messages",
                       {"text": "hello", "recipients": [BOB], "idempotency_key": "http-1"},
                       token=alice_token)
        assert st == 201
        mid = body["message_id"]

        st, body = req(port, "GET", "/v1/messages/inbox", token=bob_token)
        assert st == 200 and body["count"] == 1 and body["messages"][0]["message_id"] == mid

        st, body = req(port, "POST", "/v1/receipts",
                       {"message_id": mid, "state": "read"}, token=bob_token)
        assert st == 201 and body["state"] == "read"
        st, body = req(port, "GET", "/v1/messages/inbox", token=bob_token)
        assert body["count"] == 0
        st, body = req(port, "GET", f"/v1/messages/{mid}/receipts", token=bob_token)
        assert st == 200 and len(body["receipts"]) == 2

        st, body = req(port, "GET", "/v1/messages/nope", token=bob_token)
        assert st == 404
