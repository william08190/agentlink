"""Optional multi-node adapter tests: default SDK path stays untouched."""
import json
import os
import subprocess
import sys

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)

from agentlink.multinode import (  # noqa: E402
    MultiNodeConfig, MultiNodeGateway, RedisBroadcaster,
)


def test_default_sdk_does_not_import_multinode_or_drivers():
    code = """
import sys
import agentlink
assert 'agentlink.multinode' not in sys.modules
assert 'psycopg2' not in sys.modules
assert 'redis' not in sys.modules
print('ok')
"""
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True,
                          text=True, cwd=SDK, timeout=30)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "ok"


def test_config_defaults_and_next_event_parsing():
    cfg = MultiNodeConfig(pg_dsn="dbname=test", redis_url="redis://127.0.0.1:6379/0")
    assert cfg.node_id == "node-0"
    assert cfg.channel_prefix == "agentlink:events:"
    gateway = MultiNodeGateway(cfg)
    assert gateway.store.dsn == cfg.pg_dsn
    assert gateway.bus.prefix == cfg.channel_prefix

    class FakePubSub:
        def __init__(self, messages):
            self.messages = list(messages)

        def get_message(self, timeout=None, ignore_subscribe_messages=True):
            return self.messages.pop(0) if self.messages else None

    pubsub = FakePubSub([
        {"type": "subscribe", "data": 1},
        {"type": "message", "data": json.dumps({"type": "message", "seq": 7})},
    ])
    assert RedisBroadcaster.next_event(pubsub) == {"type": "message", "seq": 7}


@pytest.mark.skipif(not (os.environ.get("AGENTLINK_P24_PG_DSN") and
                         os.environ.get("AGENTLINK_P24_REDIS_URL")),
                    reason="set AGENTLINK_P24_PG_DSN/REDIS_URL for live adapter test")
def test_live_pg_redis_roundtrip():
    cfg = MultiNodeConfig(os.environ["AGENTLINK_P24_PG_DSN"],
                          os.environ["AGENTLINK_P24_REDIS_URL"])
    gateway = MultiNodeGateway(cfg)
    gateway.init_schema()
    pubsub = gateway.subscribe(["agentlink://local/test"])
    events = gateway.send_message(
        message_id="0199a1b0-0000-7000-8000-0000000000ff",
        sender="agentlink://local/other",
        envelope={"text": "live"}, recipients=["agentlink://local/test"],
        conversation_id="conv", idempotency_key="p24-test-" + os.urandom(4).hex(),
        created_at="2026-12-17T00:00:00+00:00")
    received = None
    for _ in range(20):
        received = gateway.bus.next_event(pubsub, timeout=0.5)
        if received and received.get("type") == "message":
            break
        received = None
    pubsub.close()
    assert received is not None
    replay = gateway.events_since("agentlink://local/test", after_seq=0)
    assert any(e["payload"].get("message_id") == events[0]["payload"]["message_id"]
               for e in replay)
