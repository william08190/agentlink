"""Store/Bus compatibility layer: SQLite backend + protocol gate."""
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)

from agentlink import KeyStore, build_envelope, sign_envelope  # noqa: E402
from agentlink.compat import (  # noqa: E402
    EventBus, GatewayStore, MultiNodeGatewayService, PostgresGatewayStore,
    RedisEventBus, SQLiteGatewayStore, build_sqlite_service,
)
from agentlink.loopguard import AutoReplyGuard  # noqa: E402
from agentlink.realtime import RealtimeHub  # noqa: E402
from agentlink.service import ServiceError  # noqa: E402

ALICE = "agentlink://local/alice"
BOB = "agentlink://local/bob"


def _cid(seed: str) -> str:
    import hashlib
    h = hashlib.sha256(seed.encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-7{h[13:16]}-8{h[17:20]}-{h[20:32]}"


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="agentlink-compat-") as d:
        yield Path(d)


def test_protocols_and_sqlite_backend(tmp_path: Path):
    service = build_sqlite_service(str(tmp_path / "gateway.db"),
                                   state_dir=str(tmp_path / "state"))
    assert isinstance(service.store, GatewayStore)
    assert isinstance(service.bus, EventBus)
    assert isinstance(service, MultiNodeGatewayService)

    a = service.register_agent(ALICE)
    b = service.register_agent(BOB)
    assert service.authenticate(b["token"]) == BOB
    queue = service.bus.subscribe(BOB)
    try:
        sent = service.send_message(ALICE, {
            "text": "compat hello", "recipients": [BOB]})
        event = None
        deadline = time.time() + 3
        while time.time() < deadline:
            candidate = queue.get(timeout=3)
            if candidate.type == "message":
                event = candidate
                break
        assert event is not None
        assert event.payload["message_id"] == sent["message_id"]
        assert service.inbox(BOB)[0]["message_id"] == sent["message_id"]
    finally:
        service.bus.unsubscribe(BOB, queue)


def test_channel_and_sensitive_action_interception(tmp_path: Path):
    service = build_sqlite_service(str(tmp_path / "gateway.db"),
                                   state_dir=str(tmp_path / "state"))
    service.register_agent(ALICE)
    service.register_agent(BOB)
    channel = service.create_channel(ALICE, "compat-room", members=[BOB])
    cid = channel["channel"]["channel_id"]
    result = service.send_channel_message(ALICE, cid, {"text": "hi @bob"})
    assert result["mentions"] == [BOB]
    assert len(service.channel_history(BOB, cid)) == 1

    expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    control = {"action": "grant_permission", "target": BOB,
               "args": {"scope": "shell.exec"}, "risk": "high",
               "approval": {"required": True, "status": "pending",
                            "expires_at": expires}}
    unsigned = build_envelope(sender=ALICE, recipients=[BOB],
                              text="sensitive", extra={"control": control})
    with pytest.raises(ServiceError) as ex:
        service.send_message(ALICE, {"envelope": unsigned})
    assert ex.value.code == "ERR_IDENTITY_UNVERIFIED"

    keystore = KeyStore.load_or_create(str(tmp_path / "alice.json"), ALICE)
    signed = sign_envelope(unsigned, keystore)
    with pytest.raises(ServiceError) as ex2:
        service.send_message(ALICE, {"envelope": signed})
    assert ex2.value.code == "ERR_APPROVAL_REQUIRED"

    approved = dict(control)
    approved["approval"] = dict(control["approval"], status="approved")
    approved_env = sign_envelope(build_envelope(
        sender=ALICE, recipients=[BOB], text="approved",
        extra={"control": approved}), keystore)
    assert service.send_message(ALICE, {"envelope": approved_env})["ok"] is True


def _auto_reply_payload(cid, *, meta=None):
    metadata = {"auto_reply": True, "hop": 1, **(meta or {})}
    return {"text": "auto", "recipients": [BOB],
            "conversation_id": cid, "metadata": metadata}


def test_loop_guard_off_by_default_does_not_change_single_node(tmp_path: Path):
    service = build_sqlite_service(str(tmp_path / "gateway.db"),
                                   state_dir=str(tmp_path / "state"))
    assert service.loop_guard is None
    service.register_agent(ALICE)
    service.register_agent(BOB)
    # Without a guard, an auto_reply-marked message is an ordinary send and the
    # response body is byte-for-byte the historical shape.
    result = service.send_message(ALICE, _auto_reply_payload(_cid("default-off")))
    assert result["ok"] is True
    assert "loop_guard" not in result


def test_loop_guard_auto_wired_and_budget_blocking(tmp_path: Path):
    service = build_sqlite_service(
        str(tmp_path / "gateway.db"), state_dir=str(tmp_path / "state"),
        enable_loop_guard=True,
        guard_config={"max_replies_per_window": 1})
    assert isinstance(service.loop_guard, AutoReplyGuard)
    service.register_agent(ALICE)
    service.register_agent(BOB)

    with pytest.raises(ServiceError) as ex:
        service.send_message(ALICE, _auto_reply_payload(_cid("no-pending")))
    assert ex.value.status == 429
    assert ex.value.code == "ERR_RATE_LIMIT"
    assert "no observed inbound message" in ex.value.detail

    observed = service.send_message(ALICE, {
        "text": "human", "recipients": [BOB], "conversation_id": _cid("budget"),
        "metadata": {"auto_reply": False, "hop": 0}})
    assert observed["loop_guard"]["observe"]["allow"] is True
    allowed = service.send_message(ALICE, _auto_reply_payload(_cid("budget")))
    assert allowed["loop_guard"]["reserve"]["allow"] is True
    with pytest.raises(ServiceError) as blocked:
        service.send_message(ALICE, _auto_reply_payload(_cid("budget")))
    assert blocked.value.status == 429
    assert "budget exhausted" in blocked.value.detail


@pytest.mark.parametrize("meta, reason", [
    ({"reply_policy": "no_reply"}, "no_reply"),
    ({"hop": 4}, "hop limit"),
])
def test_loop_guard_no_reply_and_hop_blocking(tmp_path: Path, meta, reason):
    service = build_sqlite_service(
        str(tmp_path / "gateway.db"), state_dir=str(tmp_path / "state"),
        enable_loop_guard=True, guard_config={"max_hop": 4})
    service.register_agent(ALICE)
    service.register_agent(BOB)
    cid = _cid(f"block-{reason}")
    service.send_message(ALICE, {
        "text": "inbound", "recipients": [BOB], "conversation_id": cid,
        "metadata": meta})
    with pytest.raises(ServiceError) as ex:
        service.send_message(ALICE, _auto_reply_payload(cid))
    assert ex.value.status == 429
    assert reason in ex.value.detail


def test_loop_guard_explicit_instance_is_used(tmp_path: Path):
    class SpyGuard:
        def __init__(self):
            self.calls = []

        def observe_inbound(self, env):
            self.calls.append(("observe", env.get("conversation_id")))
            from agentlink.loopguard import AutoReplyDecision
            return AutoReplyDecision(True, "spy", env.get("conversation_id"), 0, 1, 3)

        def reserve_reply(self, cid):
            self.calls.append(("reserve", cid))
            from agentlink.loopguard import AutoReplyDecision
            return AutoReplyDecision(True, "spy", cid, 0, 1, 2)

    spy = SpyGuard()
    service = build_sqlite_service(str(tmp_path / "gateway.db"),
                                   state_dir=str(tmp_path / "state"),
                                   auto_reply_guard=spy)
    assert service.loop_guard is spy
    service.register_agent(ALICE)
    service.register_agent(BOB)
    service.send_message(ALICE, {"text": "hi", "recipients": [BOB],
                                 "conversation_id": _cid("spy")})
    service.send_message(ALICE, _auto_reply_payload(_cid("spy")))
    assert ("observe", _cid("spy")) in spy.calls
    assert ("reserve", _cid("spy")) in spy.calls


@pytest.mark.skipif(not (os.environ.get("AGENTLINK_PG_DSN") and
                         os.environ.get("AGENTLINK_REDIS_URL")),
                    reason="set AGENTLINK_PG_DSN/REDIS_URL for live compat test")
def test_postgres_redis_backend_shape():
    from agentlink.compat import build_postgres_service
    service = build_postgres_service(os.environ["AGENTLINK_PG_DSN"],
                                     os.environ["AGENTLINK_REDIS_URL"])
    assert isinstance(service.store, PostgresGatewayStore)
    assert isinstance(service.bus, RedisEventBus)
