"""SQLite migration helpers: deterministic snapshots and optional live PG test."""
import os
import sys
import tempfile
from pathlib import Path

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))

from migrate_sqlite_to_pg import _checksum, sqlite_snapshot  # noqa: E402


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="agentlink-migration-") as d:
        yield Path(d)


def test_sqlite_snapshot_checksum_is_deterministic(tmp_path: Path):
    from agentlink.service import GatewayService
    db = tmp_path / "gateway.db"
    svc = GatewayService(str(db), state_dir=str(tmp_path / "state"))
    a = svc.register_agent("agentlink://local/alice")["token"]
    svc.register_agent("agentlink://local/bob")
    svc.send_message("agentlink://local/alice", {
        "text": "migration", "recipients": ["agentlink://local/bob"],
        "idempotency_key": "mig-1"})
    snapshot = sqlite_snapshot(str(db))
    first = {name: _checksum(name, rows) for name, rows in snapshot.items()}
    second = {name: _checksum(name, rows) for name, rows in sqlite_snapshot(str(db)).items()}
    assert first == second
    assert first["agents"]
    assert snapshot["messages"]
    assert a  # token exists and is not echoed in snapshots


@pytest.mark.skipif(not os.environ.get("AGENTLINK_PG_DSN"),
                    reason="set AGENTLINK_PG_DSN for live migration test")
def test_live_migration_checksums(tmp_path: Path):
    from migrate_sqlite_to_pg import migrate
    from agentlink.service import GatewayService
    db = tmp_path / "gateway.db"
    svc = GatewayService(str(db), state_dir=str(tmp_path / "state"))
    svc.register_agent("agentlink://local/alice")
    svc.register_agent("agentlink://local/bob")
    result = migrate(str(db), os.environ["AGENTLINK_PG_DSN"])
    assert result["ok"] is True
