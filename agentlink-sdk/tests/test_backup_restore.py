"""Backup/restore round-trip for a self-hosted AgentLink gateway."""
import contextlib
import json
import os
import subprocess
import sys
import threading
import tempfile
from pathlib import Path

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))
sys.path.insert(0, os.path.join(SDK, "tests"))

from gateway_server import make_server  # noqa: E402
from test_realtime import req  # noqa: E402,F401

TOOL = os.path.join(SDK, "tools", "backup_restore.py")


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="agentlink-backup-test-") as d:
        yield Path(d)


@contextlib.contextmanager
def running(db: Path, state: Path):
    srv = make_server("127.0.0.1", 0, db_path=str(db), state_dir=str(state))
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, TOOL, *args], capture_output=True,
                          text=True, timeout=60)


def test_backup_verify_restore_roundtrip(tmp_path: Path):
    db = tmp_path / "live" / "gateway.db"
    db.parent.mkdir(parents=True)
    with running(db, tmp_path / "live" / "state") as port:
        _, a, _ = req(port, "POST", "/v1/agents", {"agent_id": "agentlink://local/alice"})
        _, b, _ = req(port, "POST", "/v1/agents", {"agent_id": "agentlink://local/bob"})
        _, ch, _ = req(port, "POST", "/v1/channels",
                       {"name": "backup-room", "members": ["agentlink://local/bob"]},
                       token=a["token"])
        cid = ch["channel"]["channel_id"]
        req(port, "POST", f"/v1/channels/{cid}/messages",
            {"text": "persist me"}, token=a["token"])
        req(port, "POST", "/v1/messages",
            {"text": "private", "recipients": ["agentlink://local/bob"]},
            token=a["token"])
        req(port, "POST", "/v1/receipts",
            {"message_id": "unknown", "state": "read"}, token=b["token"])

    extra = tmp_path / "users.json"
    extra.write_text(json.dumps({"admin": "hash"}), encoding="utf-8")
    archive = tmp_path / "backups" / "agentlink.tar.gz"

    result = run("backup", "--db", str(db), "--out", str(archive),
                 "--extra", f"users.json={extra}")
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["counts"]["agents"] == 2
    assert payload["counts"]["channels"] == 1
    assert payload["extras"] == ["users.json"]
    assert archive.exists()

    verified = run("verify", "--archive", str(archive))
    assert verified.returncode == 0, verified.stderr
    assert json.loads(verified.stdout)["ok"] is True

    restored_db = tmp_path / "restored" / "gateway.db"
    restored_extra = tmp_path / "restored-extra"
    restored = run("restore", "--archive", str(archive), "--db", str(restored_db),
                   "--extra-dir", str(restored_extra))
    assert restored.returncode == 0, restored.stderr
    assert restored_db.exists()
    assert (restored_extra / "users.json").read_text(encoding="utf-8") == \
        extra.read_text(encoding="utf-8")

    # Overwriting existing data requires an explicit opt-in.
    refused = run("restore", "--archive", str(archive), "--db", str(restored_db))
    assert refused.returncode == 2
    assert "use --overwrite" in refused.stderr

    with running(restored_db, tmp_path / "restored" / "state") as port:
        st, agents, _ = req(port, "GET", "/v1/agents")
        assert st == 200 and agents["count"] == 2
        st, history, _ = req(port, "GET", f"/v1/channels/{cid}/messages",
                             token=a["token"])
        assert st == 200 and history["count"] == 1
        assert history["messages"][0]["envelope"]["payload"]["parts"][0]["text"] == \
            "persist me"

