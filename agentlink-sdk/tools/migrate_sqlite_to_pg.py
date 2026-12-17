#!/usr/bin/env python3
"""SQLite -> PostgreSQL migration with row-count and checksum verification.

Operates on explicit paths/DSNs only; never touches a production service.
Optional driver: psycopg2-binary. The default SDK path remains SQLite.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK not in sys.path:
    sys.path.insert(0, SDK)

COLUMNS: dict[str, tuple[str, ...]] = {
    "agents": ("agent_id", "display_name", "capabilities", "transport_address",
               "public_key", "token_hash", "created_at"),
    "messages": ("message_id", "sender", "conversation_id", "dedup_key",
                 "envelope", "channel_id", "created_at"),
    "message_recipients": ("message_id", "recipient"),
    "receipts": ("message_id", "state", "actor", "occurred_at", "detail"),
    "channels": ("channel_id", "name", "kind", "owner", "created_at", "metadata"),
    "channel_members": ("channel_id", "agent_id", "role", "joined_at"),
    "events": ("seq", "agent_id", "type", "payload", "channel_id", "created_at"),
}
JSON_FIELDS = {"capabilities", "envelope", "payload", "metadata"}


def _pg(dsn: str):
    try:
        import psycopg2  # type: ignore
    except ImportError as ex:  # pragma: no cover
        raise RuntimeError("psycopg2-binary is required for migration") from ex
    return psycopg2.connect(dsn)


def _normalize(table: str, row: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in COLUMNS[table]:
        value = row.get(key)
        if key in JSON_FIELDS and isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                pass
        if value is None:
            value = ""
        out[key] = value
    return out


def _checksum(table: str, rows: list[dict[str, Any]]) -> str:
    keys = COLUMNS[table]
    ordered = sorted((_normalize(table, row) for row in rows),
                     key=lambda item: json.dumps(
                         [item.get(key) for key in keys[:3]], ensure_ascii=False,
                         sort_keys=True, default=str))
    payload = json.dumps(ordered, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def sqlite_snapshot(db_path: str) -> dict[str, list[dict[str, Any]]]:
    if not os.path.exists(db_path):
        raise FileNotFoundError(db_path)
    result: dict[str, list[dict[str, Any]]] = {}
    with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
        conn.row_factory = sqlite3.Row
        existing = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        for table, columns in COLUMNS.items():
            if table not in existing:
                result[table] = []
                continue
            available = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
            selected = [c for c in columns if c in available]
            rows = conn.execute(
                f"SELECT {','.join(selected)} FROM {table}").fetchall()
            result[table] = [dict(row) for row in rows]
    return result


def pg_snapshot(dsn: str) -> dict[str, list[dict[str, Any]]]:
    result: dict[str, list[dict[str, Any]]] = {}
    with _pg(dsn) as conn:
        with conn.cursor() as cur:
            for table, columns in COLUMNS.items():
                cur.execute(f"SELECT {','.join(columns)} FROM {table}")
                rows = cur.fetchall()
                result[table] = [dict(zip(columns, row)) for row in rows]
    return result


def _insert_rows(cur, table: str, rows: list[dict[str, Any]]) -> None:
    columns = COLUMNS[table]
    placeholders = ",".join(["%s"] * len(columns))
    sql = f"INSERT INTO {table}({','.join(columns)}) VALUES({placeholders}) " \
          "ON CONFLICT DO NOTHING"
    for row in rows:
        normalized = _normalize(table, row)
        values = []
        for column in columns:
            value = normalized[column]
            if column in JSON_FIELDS:
                value = json.dumps(value, ensure_ascii=False)
            values.append(value)
        cur.execute(sql, values)


def migrate(sqlite_path: str, dsn: str) -> dict[str, Any]:
    from agentlink.multinode import PostgresMessageStore
    PostgresMessageStore(dsn).init_schema()
    snapshot = sqlite_snapshot(sqlite_path)
    with _pg(dsn) as conn, conn.cursor() as cur:
        for table in ("agents", "channels", "channel_members", "messages",
                      "message_recipients", "receipts", "events"):
            _insert_rows(cur, table, snapshot.get(table, []))
        max_seq = max([int(r.get("seq") or 0)
                       for r in snapshot.get("events", [])] or [0])
        if max_seq:
            cur.execute("SELECT setval(pg_get_serial_sequence('events','seq'), %s, true)",
                        (max_seq,))
    return verify(sqlite_path, dsn)


def verify(sqlite_path: str, dsn: str) -> dict[str, Any]:
    source = sqlite_snapshot(sqlite_path)
    target = pg_snapshot(dsn)
    tables: dict[str, Any] = {}
    all_ok = True
    for table, columns in COLUMNS.items():
        src_rows, dst_rows = source.get(table, []), target.get(table, [])
        src_sum = _checksum(table, src_rows)
        dst_sum = _checksum(table, dst_rows)
        ok = len(src_rows) == len(dst_rows) and src_sum == dst_sum
        all_ok = all_ok and ok
        tables[table] = {"source_rows": len(src_rows), "target_rows": len(dst_rows),
                         "source_sha256": src_sum, "target_sha256": dst_sum,
                         "match": ok}
    return {"ok": all_ok, "sqlite": sqlite_path, "tables": tables}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sqlite", required=True)
    parser.add_argument("--pg-dsn", required=True)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--out", default="")
    args = parser.parse_args()
    result = verify(args.sqlite, args.pg_dsn) if args.verify_only else \
        migrate(args.sqlite, args.pg_dsn)
    payload = json.dumps(result, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).expanduser().resolve().write_text(payload, encoding="utf-8")
    print(payload)
    return 0 if result["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
