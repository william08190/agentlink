#!/usr/bin/env python3
"""P24 isolated multi-node prototype: PostgreSQL persistence + Redis fan-out.

Starts throwaway local containers on random host ports, runs two logical nodes
against a shared PG/Redis pair, and writes raw JSON evidence. Never touches
the existing SQLite default path or production services.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK not in sys.path:
    sys.path.insert(0, SDK)

from agentlink.multinode import MultiNodeConfig, MultiNodeGateway  # noqa: E402

ALICE = "agentlink://local/alice"
BOB = "agentlink://local/bob"
CAROL = "agentlink://local/carol"


def docker(*args: str, capture: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=capture,
                          text=True, timeout=120)


def start_container(name: str, image: str, port: int,
                    env: list[str] | None = None) -> tuple[str, int]:
    args = ["run", "-d", "--name", name, "--rm",
            "-p", f"127.0.0.1::{port}", *(env or []), image]
    proc = docker(*args)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr[:400])
    info = docker("port", name, f"{port}/tcp")
    host_port = int(info.stdout.strip().split(":")[-1])
    return name, host_port


def wait_for(check, timeout: float = 60.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if check():
            return True
        time.sleep(0.4)
    return False


def pg_ready(name: str) -> bool:
    proc = docker("exec", name, "pg_isready", "-U", "postgres", "-d", "postgres")
    return proc.returncode == 0 and "accepting connections" in proc.stdout


def redis_ready(name: str) -> bool:
    proc = docker("exec", name, "redis-cli", "ping")
    return proc.returncode == 0 and "PONG" in proc.stdout


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def run(out_path: Path) -> dict[str, Any]:
    suffix = f"{os.getpid()}-{uuid.uuid4().hex[:6]}"
    pg_name = f"agentlink-p24-pg-{suffix}"
    redis_name = f"agentlink-p24-redis-{suffix}"
    containers: list[str] = []
    result: dict[str, Any] = {
        "schema": "agentlink-p24-multinode-v1",
        "created_at": now(),
        "containers": {},
    }
    try:
        pg_name, pg_port = start_container(
            pg_name, "postgres:16-alpine", 5432,
            ["-e", "POSTGRES_PASSWORD=agentlink-test"])
        containers.append(pg_name)
        redis_name, redis_port = start_container(
            redis_name, "redis:7-alpine", 6379)
        containers.append(redis_name)
        result["containers"] = {"postgres_port": pg_port, "redis_port": redis_port}

        if not wait_for(lambda: pg_ready(pg_name)):
            raise RuntimeError("postgres did not become ready")
        if not wait_for(lambda: redis_ready(redis_name)):
            raise RuntimeError("redis did not become ready")
        time.sleep(2.0)  # postgres restarts once after initdb; wait for final server

        dsn = (f"dbname=postgres user=postgres password=agentlink-test "
               f"host=127.0.0.1 port={pg_port}")
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        nodes = [MultiNodeGateway(MultiNodeConfig(dsn, redis_url, node_id=f"node-{i}"))
                 for i in (1, 2)]
        for node in nodes:
            node.init_schema()
        tokens = {agent: hashlib.sha256(agent.encode()).hexdigest()
                  for agent in (ALICE, BOB, CAROL)}
        for agent, token_hash in tokens.items():
            nodes[0].store.register_agent(agent, token_hash, agent.rsplit("/", 1)[-1], now())
        result["registration"] = {agent: nodes[1].store.authenticate(token_hash)
                                  for agent, token_hash in tokens.items()}

        # Live cross-node delivery: node-1 sends, node-2 receives via Redis.
        pubsub = nodes[1].subscribe([BOB])
        preflight = None
        for _ in range(10):
            nodes[1].bus.publish({"agent_id": BOB, "type": "preflight",
                                  "payload": {"ok": True}})
            preflight = nodes[1].bus.next_event(pubsub, timeout=0.5)
            if preflight:
                break
        result["redis_preflight"] = {"received": bool(preflight), "event": preflight}
        t0 = time.monotonic()
        events_a = nodes[0].send_message(
            message_id=str(uuid.uuid4()), sender=ALICE,
            envelope={"sender": ALICE, "text": "cross-node"},
            recipients=[BOB], conversation_id="conv-p24",
            idempotency_key="p24-" + uuid.uuid4().hex, created_at=now())
        received = None
        for _ in range(30):
            received = nodes[1].bus.next_event(pubsub, timeout=0.5)
            if received and received.get("type") == "message":
                break
            received = None
        latency = round((time.monotonic() - t0) * 1000, 2)
        bob_seq = max(e["seq"] for e in events_a if e["agent_id"] == BOB)
        result["cross_node_delivery"] = {
            "published_events": len(events_a),
            "received_event": received,
            "latency_ms": latency,
            "pass": bool(received and received.get("payload", {}).get("message_id")),
        }
        pubsub.close()

        # Offline replay: no subscribers when the second message is sent.
        offline_mid = str(uuid.uuid4())
        nodes[0].send_message(
            message_id=offline_mid, sender=ALICE,
            envelope={"sender": ALICE, "text": "offline-replay"},
            recipients=[BOB], conversation_id="conv-p24",
            idempotency_key="p24-" + uuid.uuid4().hex, created_at=now())
        replay = nodes[1].events_since(BOB, after_seq=bob_seq)
        result["offline_replay"] = {
            "after_seq": bob_seq, "events": len(replay),
            "message_ids": [e["payload"].get("message_id") for e in replay],
            "pass": any(e["payload"].get("message_id") == offline_mid for e in replay),
        }

        # Group channel with @mention routing across nodes.
        cid = "channel-" + str(uuid.uuid4())
        nodes[0].store.create_channel(cid, "p24-room", ALICE, [ALICE, BOB, CAROL], now())
        members = nodes[1].store.channel_members(cid)
        mention_ids = []
        for i in range(3):
            mid = str(uuid.uuid4())
            mentions = [[BOB], [CAROL], [BOB, CAROL]][i]
            nodes[0].send_message(
                message_id=mid, sender=ALICE, envelope={"sender": ALICE, "text": "@mention"},
                recipients=[ALICE, BOB, CAROL], conversation_id=cid,
                idempotency_key="p24-" + uuid.uuid4().hex, created_at=now(),
                channel_id=cid, mentions=mentions)
            mention_ids.append(mid)
        per_member = {agent: len(nodes[1].events_since(agent, channel_id=cid))
                      for agent in (ALICE, BOB, CAROL)}
        mentions_routed = {agent: len(nodes[1].events_since(
            agent, channel_id=cid, after_seq=0)) for agent in (BOB, CAROL)}
        result["group_channel"] = {
            "channel_id": cid, "members": members,
            "channel_events_per_member": per_member,
            "messages": len(mention_ids),
            "pass": members == [ALICE, BOB, CAROL] and all(v >= 3 for v in per_member.values()),
        }

        # Idempotency and receipts.
        duplicate_key = "p24-" + uuid.uuid4().hex
        common = dict(sender=ALICE, envelope={"sender": ALICE, "text": "dup"},
                      recipients=[BOB], conversation_id="conv-p24",
                      idempotency_key=duplicate_key, created_at=now())
        nodes[0].send_message(message_id=str(uuid.uuid4()), **common)
        duplicate_rejected = False
        try:
            nodes[1].send_message(message_id=str(uuid.uuid4()), **common)
        except ValueError as ex:
            duplicate_rejected = str(ex) == "ERR_DUPLICATE"
        mid_for_receipt = str(uuid.uuid4())
        nodes[0].send_message(
            message_id=mid_for_receipt, sender=ALICE,
            envelope={"sender": ALICE, "text": "receipt"}, recipients=[BOB],
            conversation_id="conv-p24", idempotency_key="p24-" + uuid.uuid4().hex,
            created_at=now())
        first = nodes[1].store.add_receipt(mid_for_receipt, "read", BOB, now())
        second = nodes[1].store.add_receipt(mid_for_receipt, "read", BOB, now())
        result["idempotency_and_receipts"] = {
            "duplicate_rejected": duplicate_rejected,
            "receipt_first": first, "receipt_second": second,
            "pass": duplicate_rejected and first and not second,
        }

        # Presence from two nodes via Redis sets.
        for node in nodes:
            node.bus.mark_online(BOB, node.config.node_id)
        presence = nodes[1].bus.presence(BOB)
        result["presence"] = {"nodes": presence, "pass": len(presence) == 2}

        result["pass"] = all(item.get("pass") for item in (
            result["cross_node_delivery"], result["offline_replay"],
            result["group_channel"], result["idempotency_and_receipts"],
            result["presence"]))
        return result
    finally:
        for name in containers:
            docker("rm", "-f", name)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        import psycopg2  # noqa: F401
        import redis  # noqa: F401
    except ImportError as ex:
        print(json.dumps({"ok": False, "error": f"optional dependency missing: {ex}"}),
              file=sys.stderr)
        return 3
    payload = run(out)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if payload.get("pass") else 2


if __name__ == "__main__":
    raise SystemExit(main())
