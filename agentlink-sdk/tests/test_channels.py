"""Channel/group model, @mention routing and channel-scoped realtime feeds."""
import os
import sys
import tempfile
import time
from pathlib import Path

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))

from agentlink import GatewayService, ServiceError  # noqa: E402
from agentlink.channels import parse_mentions  # noqa: E402
from agentlink.realtime import RealtimeHub  # noqa: E402
from test_realtime import ALICE, BOB, req, server  # noqa: E402,F401

CAROL = "agentlink://local/carol"


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="agentlink-channels-") as d:
        yield Path(d)


def service(tmp_path, hub=None):
    svc = GatewayService(str(tmp_path / "gateway.db"),
                         state_dir=str(tmp_path / "state"), hub=hub)
    for agent in (ALICE, BOB, CAROL):
        svc.register_agent(agent, display_name=agent.rsplit("/", 1)[-1])
    return svc


def drain(queue):
    events = []
    while True:
        try:
            events.append(queue.get_nowait())
        except Exception:
            break
    return events


def collect_types(queue, wanted, timeout=1.5):
    """Drain the queue once and group events by the wanted types."""
    found = {name: [] for name in wanted}
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            event = queue.get(timeout=0.1)
        except Exception:
            continue
        if event.type in found:
            found[event.type].append(event)
    return found


def test_parse_mentions_resolves_members_all_and_unresolved():
    members = [ALICE, BOB, CAROL]
    resolved, unresolved = parse_mentions(
        "@bob 与 @carol 请看 @all；邮件 a@example.com 不算 @ghost", members, ALICE)
    assert resolved == [BOB, CAROL]  # @all excludes sender, dedupes
    assert set(unresolved) == {"ghost"}  # e-mail-like @ is ignored

    explicit, _ = parse_mentions("hello", members, ALICE, explicit=["bob", CAROL])
    assert explicit == [BOB, CAROL]
    with pytest.raises(ValueError):
        parse_mentions("hi", members, ALICE, explicit="bob")


def test_channel_membership_authorization_and_history(tmp_path):
    svc = service(tmp_path)
    created = svc.create_channel(ALICE, "ops-room", members=[BOB])
    cid = created["channel"]["channel_id"]
    assert created["channel"]["owner"] == ALICE
    assert [m["agent_id"] for m in created["channel"]["members"]] == [ALICE, BOB]
    assert [c["channel_id"] for c in svc.list_channels(agent_id=BOB)] == [cid]
    assert svc.get_channel(BOB, cid)["name"] == "ops-room"

    with pytest.raises(ServiceError) as ex:
        svc.get_channel(CAROL, cid)
    assert ex.value.status == 403
    with pytest.raises(ServiceError):
        svc.add_channel_member(BOB, cid, CAROL)  # only owner may add
    svc.add_channel_member(ALICE, cid, CAROL)
    assert len(svc.get_channel(ALICE, cid)["members"]) == 3
    with pytest.raises(ServiceError):
        svc.remove_channel_member(ALICE, cid, ALICE)  # owner cannot leave
    svc.remove_channel_member(ALICE, cid, BOB)
    assert not svc.is_channel_member(cid, BOB)
    with pytest.raises(ServiceError):
        svc.remove_channel_member(ALICE, cid, BOB)

    with pytest.raises(ServiceError):
        svc.create_channel(ALICE, "ops-room")  # duplicate name
    with pytest.raises(ServiceError):
        svc.create_channel(ALICE, "bad", members=["agentlink://local/unknown"])


def test_channel_message_routes_mentions_and_channel_events(tmp_path):
    hub = RealtimeHub()
    svc = service(tmp_path, hub=hub)
    cid = svc.create_channel(ALICE, "incident", members=[BOB, CAROL])["channel"]["channel_id"]
    q_bob = hub.subscribe(BOB)
    q_carol = hub.subscribe(CAROL)
    drain(q_bob)
    drain(q_carol)

    sent = svc.send_channel_message(ALICE, cid, {
        "text": "@bob 请处理，@carol 知悉，@ghost 不存在",
    })
    assert sent["ok"] is True
    assert sent["mentions"] == [BOB, CAROL]
    assert sent["unresolved_mentions"] == ["ghost"]
    assert sent["recipients"] == [ALICE, BOB, CAROL]
    env = svc.get_message(BOB, sent["message_id"])["envelope"]
    assert env["payload"]["metadata"]["channel_id"] == cid
    assert env["payload"]["metadata"]["mentions"] == [BOB, CAROL]

    bob_events = collect_types(q_bob, ("channel_message", "mention"))
    carol_events = collect_types(q_carol, ("channel_message", "mention"))
    assert any(e.channel_id == cid for e in bob_events["channel_message"])
    assert bob_events["mention"]
    assert carol_events["channel_message"]
    assert carol_events["mention"]

    # Explicit @mention of carol routes another mention event to her.
    svc.send_channel_message(ALICE, cid, {"text": "status", "mentions": [CAROL]})
    carol_events = collect_types(q_carol, ("mention",))
    assert any(e.channel_id == cid for e in carol_events["mention"])

    history = svc.channel_history(BOB, cid)
    assert len(history) == 2
    assert history[0]["message_id"] == sent["message_id"] or \
        history[1]["message_id"] == sent["message_id"]
    assert [e.channel_id for e in svc.events_since(BOB, channel_id=cid)] == [cid] * len(
        svc.events_since(BOB, channel_id=cid))
    assert svc.events_since(CAROL, channel_id=cid)


def test_channel_http_api_and_channel_scoped_replay(tmp_path):
    with server(tmp_path) as port:
        _, a, _ = req(port, "POST", "/v1/agents", {"agent_id": ALICE, "display_name": "Alice"})
        _, b, _ = req(port, "POST", "/v1/agents", {"agent_id": BOB, "display_name": "Bob"})
        _, c, _ = req(port, "POST", "/v1/agents", {"agent_id": CAROL, "display_name": "Carol"})
        at, bt, ct = a["token"], b["token"], c["token"]

        st, out, _ = req(port, "POST", "/v1/channels",
                         {"name": "eng", "members": [BOB]}, token=at)
        assert st == 201 and out["ok"]
        cid = out["channel"]["channel_id"]
        st, out, _ = req(port, "GET", "/v1/channels", token=bt)
        assert st == 200 and [x["channel_id"] for x in out["channels"]] == [cid]
        st, out, _ = req(port, "GET", f"/v1/channels/{cid}", token=ct)
        assert st == 403 and out["error"] == "ERR_FORBIDDEN"

        st, out, _ = req(port, "POST", f"/v1/channels/{cid}/members",
                         {"agent_id": CAROL}, token=at)
        assert st == 201 and len(out["channel"]["members"]) == 3
        st, out, _ = req(port, "POST", f"/v1/channels/{cid}/messages",
                         {"text": "hi @bob"}, token=at)
        assert st == 201 and out["mentions"] == [BOB]
        st, out, _ = req(port, "GET", f"/v1/channels/{cid}/messages", token=bt)
        assert st == 200 and out["count"] == 1
        st, out, _ = req(port, "GET", f"/v1/channels/{cid}/messages", token=ct)
        assert st == 200 and out["count"] == 1

        # Channel-scoped SSE replay: member sees only channel events, outsider is refused.
        conn_path = f"/v1/events?token={ct}&channel={cid}"
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/v1/events?token=bad&channel=" + cid)
        r = conn.getresponse()
        assert r.status == 401
        r.read()
        conn.close()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", conn_path, headers={"Last-Event-ID": "0"})
        r = conn.getresponse()
        assert r.status == 200
        payload = b""
        while payload.count(b"\n\n") < 3:
            chunk = r.fp.readline()
            if not chunk:
                break
            payload += chunk
        assert b"channel_message" in payload or b"channel" in payload
        conn.close()

        st, out, _ = req(port, "DELETE",
                         f"/v1/channels/{cid}/members/{CAROL}", token=at)
        assert st == 200 and out["ok"]
