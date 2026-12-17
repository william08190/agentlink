#!/usr/bin/env python3
"""P28 isolated SQLite -> PostgreSQL migration/rollback drill.

Creates a temporary PostgreSQL container and two temporary databases, migrates
an original SQLite DB and a backup-restored copy, verifies counts/checksums,
checks token compatibility and exercises the SQLite rollback path.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK not in sys.path:
    sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))
sys.path.insert(0, os.path.join(SDK, "tests"))

from gateway_server import make_server  # noqa: E402
from migrate_sqlite_to_pg import migrate, verify  # noqa: E402
from multinode_prototype import docker, pg_ready, start_container, wait_for  # noqa: E402
from test_realtime import req  # noqa: E402

TOOL_BACKUP = os.path.join(SDK, "tools", "backup_restore.py")
ALICE = "agentlink://local/alice"
BOB = "agentlink://local/bob"


def run_tool(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, TOOL_BACKUP, *args],
                          capture_output=True, text=True, timeout=120)


def start_http(root: Path, name: str, *, db_path: str,
               backend: str = "sqlite", dsn: str = "", redis_url: str = ""):
    srv = make_server("127.0.0.1", 0, db_path=db_path, state_dir=str(root / name),
                      backend=backend, pg_dsn=dsn, redis_url=redis_url)
    thread = threading.Thread(target=srv.serve_forever, daemon=True, name=name)
    thread.start()
    return srv, thread, srv.server_address[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    suffix = uuid.uuid4().hex[:8]
    pg_name = f"agentlink-p28-pg-{suffix}"
    containers: list[str] = []
    servers: list[tuple[Any, threading.Thread]] = []
    result: dict[str, Any] = {"schema": "agentlink-p28-migration-v1",
                              "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    try:
        pg_name, pg_port = start_container(
            pg_name, "postgres:16-alpine", 5432,
            ["-e", "POSTGRES_PASSWORD=agentlink-test"])
        containers.append(pg_name)
        if not wait_for(lambda: pg_ready(pg_name)):
            raise RuntimeError("postgres not ready")
        time.sleep(2.0)
        import psycopg2
        base_dsn = (f"dbname=postgres user=postgres password=agentlink-test "
                    f"host=127.0.0.1 port={pg_port}")
        restore_db = f"agentlink_restore_{suffix}"
        admin = psycopg2.connect(base_dsn)
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(f"CREATE DATABASE {restore_db}")
        admin.close()
        restore_dsn = base_dsn.replace("dbname=postgres", f"dbname={restore_db}")

        with tempfile.TemporaryDirectory(prefix="agentlink-p28-") as td:
            root = Path(td)
            source_db = str(root / "source" / "gateway.db")
            Path(source_db).parent.mkdir(parents=True)
            srv, thread, port = start_http(root, "source", db_path=source_db)
            servers.append((srv, thread))
            _, a, _ = req(port, "POST", "/v1/agents", {"agent_id": ALICE})
            _, b, _ = req(port, "POST", "/v1/agents", {"agent_id": BOB})
            _, ch, _ = req(port, "POST", "/v1/channels",
                           {"name": "migration-room", "members": [BOB]},
                           token=a["token"])
            cid = ch["channel"]["channel_id"]
            _, sent, _ = req(port, "POST", f"/v1/channels/{cid}/messages",
                             {"text": "migrate me @bob"}, token=a["token"])
            _, priv, _ = req(port, "POST", "/v1/messages",
                             {"text": "private", "recipients": [BOB]},
                             token=a["token"])
            req(port, "POST", "/v1/receipts",
                {"message_id": priv["message_id"], "state": "read"},
                token=b["token"])
            srv.shutdown(); srv.server_close(); thread.join(timeout=5)
            servers.clear()

            archive = root / "backups" / "source.tar.gz"
            backup = run_tool("backup", "--db", source_db, "--out", str(archive))
            result["backup"] = {"returncode": backup.returncode,
                                "summary": json.loads(backup.stdout) if backup.returncode == 0
                                else backup.stderr[:300]}
            verified = run_tool("verify", "--archive", str(archive))
            result["backup_verify"] = {
                "returncode": verified.returncode,
                "ok": json.loads(verified.stdout).get("ok") if verified.returncode == 0 else False}

            restored_db = str(root / "restored" / "gateway.db")
            restored = run_tool("restore", "--archive", str(archive),
                                "--db", restored_db)
            result["restore"] = {"returncode": restored.returncode,
                                 "summary": json.loads(restored.stdout) if restored.returncode == 0
                                 else restored.stderr[:300]}

            original_migration = migrate(source_db, base_dsn)
            restored_migration = migrate(restored_db, restore_dsn)
            result["original_migration"] = original_migration
            result["restored_backup_migration"] = restored_migration

            # Token compatibility: original plaintext tokens authenticate on PG.
            pg_srv, pg_thread, pg_port_http = start_http(
                root / "pg-verify", "pg-verify", db_path=str(root / "unused.db"),
                backend="postgres", dsn=base_dsn,
                redis_url="redis://127.0.0.1:1/0")
            servers.append((pg_srv, pg_thread))
            st, agents, _ = req(pg_port_http, "GET", "/v1/agents",
                                token=a["token"])
            st_inbox, inbox, _ = req(pg_port_http, "GET",
                                     "/v1/messages/inbox?unread=false",
                                     token=b["token"])
            _, channel_history, _ = req(pg_port_http, "GET",
                                        f"/v1/channels/{cid}/messages",
                                        token=a["token"])
            result["token_compatibility"] = {
                "agent_status": st, "agents": agents.get("count"),
                "inbox_status": st_inbox, "inbox": inbox.get("count"),
                "channel_history": channel_history.get("count"),
                "pass": st == 200 and agents.get("count") == 2
                        and st_inbox == 200 and (inbox.get("count") or 0) >= 1
                        and (channel_history.get("count") or 0) == 1,
            }

            # Rollback: serve the restored SQLite copy with the default backend.
            back_srv, back_thread, back_port = start_http(
                root, "rollback", db_path=restored_db)
            servers.append((back_srv, back_thread))
            st_r, agents_r, _ = req(back_port, "GET", "/v1/agents", token=a["token"])
            st_ri, inbox_r, _ = req(back_port, "GET",
                                    "/v1/messages/inbox?unread=false", token=b["token"])
            result["rollback"] = {
                "agent_status": st_r, "agents": agents_r.get("count"),
                "inbox_status": st_ri, "inbox": inbox_r.get("count"),
                "pass": st_r == 200 and agents_r.get("count") == 2
                        and st_ri == 200 and (inbox_r.get("count") or 0) >= 1,
            }
            result["pass"] = all([
                result["backup"]["returncode"] == 0,
                result["backup_verify"]["ok"],
                result["restore"]["returncode"] == 0,
                original_migration["ok"], restored_migration["ok"],
                result["token_compatibility"]["pass"], result["rollback"]["pass"],
            ])
        return 0 if result["pass"] else 2
    except Exception as ex:
        import traceback
        result["error"] = traceback.format_exc()[-2500:]
        result["pass"] = False
        return 2
    finally:
        for srv, thread in servers:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=5)
        for name in containers:
            docker("rm", "-f", name)
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
