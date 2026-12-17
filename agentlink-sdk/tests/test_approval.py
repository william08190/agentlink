"""Approval queue tests: file-backed, cross-process safe, atomic decisions."""
import json
import os
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="agentlink-approval-") as d:
        yield Path(d)

from agentlink import ApprovalStore  # noqa: E402


def make_store(tmp_path):
    return ApprovalStore(str(tmp_path / "approvals.json"))


def request(store, **kwargs):
    defaults = dict(message_id="0199a1b2-0000-7000-8000-000000000001",
                    sender="agentlink://local/bob", target="agentlink://local/hermes",
                    action="request_approval", risk="high", text="请批准执行部署命令",
                    conversation_id="0199a1b0-0000-7000-8000-0000000000aa",
                    envelope={"protocol": "agentlink"})
    defaults.update(kwargs)
    return store.create(**defaults)


def test_create_read_pending_and_filter(tmp_path):
    store = make_store(tmp_path)
    first = request(store)
    second = request(store, message_id="0199a1b2-0000-7000-8000-000000000002", risk="low")
    assert len(store.list()) == 2
    assert len(store.list(status="pending")) == 2
    assert store.get(first["id"])["text"] == "请批准执行部署命令"
    assert store.pending_for_message(first["message_id"])[0]["id"] == first["id"]
    assert second["risk"] == "low"


def test_decision_is_atomic_and_auditable(tmp_path):
    store = make_store(tmp_path)
    item = request(store)
    decided = store.decide(item["id"], "approve", actor="admin", note="已与负责人确认")
    assert (decided["status"], decided["decided_by"], decided["decision_note"]) == \
        ("approved", "admin", "已与负责人确认")
    assert decided["decided_at"].endswith("Z")
    assert store.list(status="pending") == []
    assert store.get(item["id"])["status"] == "approved"
    with open(store.path, encoding="utf-8") as f:
        raw = json.load(f)
    assert raw["requests"][0]["status"] == "approved"


def test_invalid_transitions_are_rejected(tmp_path):
    store = make_store(tmp_path)
    item = request(store)
    try:
        store.decide(item["id"], "maybe", actor="admin")
        assert False
    except ValueError:
        pass
    store.decide(item["id"], "deny", actor="admin")
    try:
        store.decide(item["id"], "approve", actor="admin")
        assert False
    except ValueError:
        pass
    try:
        store.decide("missing", "approve", actor="admin")
        assert False
    except KeyError:
        pass


def test_store_survives_corrupt_file_and_rejects_empty_path(tmp_path):
    store = make_store(tmp_path)
    request(store)
    with open(store.path, "w", encoding="utf-8") as f:
        f.write("{not json")
    assert store.list() == []
    try:
        ApprovalStore("")
        assert False
    except ValueError:
        pass
