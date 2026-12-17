#!/usr/bin/env python3
"""Consistent SQLite backup / restore for a self-hosted AgentLink gateway.

Creates a tar.gz containing a SQLite online-backup copy of the gateway DB,
optional extra state files, and a SHA-256 manifest. Restore refuses to
overwrite an existing DB unless --overwrite is explicitly given.

Usage:
  backup_restore.py backup  --db state/gateway.db --out backups/agentlink.tar.gz \
                            --extra state/console/users.json \
                            --extra state/console/audit.jsonl
  backup_restore.py verify  --archive backups/agentlink.tar.gz
  backup_restore.py restore --archive backups/agentlink.tar.gz \
                            --db restored/gateway.db --extra-dir restored/extra
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MANIFEST = "manifest.json"
DB_NAME = "gateway.db"
FORMAT = "agentlink-backup-v1"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _counts(db: Path) -> dict[str, int]:
    tables = ("agents", "messages", "message_recipients", "receipts",
              "channels", "channel_members", "events")
    with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
        existing = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        return {name: int(conn.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0])
                for name in tables if name in existing}


def _write_manifest(root: Path, payload: dict[str, Any]) -> None:
    (root / MANIFEST).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _read_manifest(root: Path) -> dict[str, Any]:
    data = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    if data.get("format") != FORMAT:
        raise ValueError(f"unsupported backup format: {data.get('format')}")
    return data


def backup(args: argparse.Namespace) -> int:
    db = Path(args.db).expanduser().resolve()
    out = Path(args.out).expanduser().resolve()
    if not db.exists():
        raise FileNotFoundError(db)
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="agentlink-backup-") as tmp:
        root = Path(tmp)
        snapshot = root / DB_NAME
        source = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        target = sqlite3.connect(snapshot)
        try:
            source.backup(target)
        finally:
            target.close()
            source.close()
        extras: list[dict[str, str]] = []
        seen: set[str] = set()
        for raw in args.extra:
            if "=" in raw:
                alias, value = raw.split("=", 1)
            else:
                alias, value = Path(raw).name, raw
            path = Path(value).expanduser().resolve()
            if alias in seen or alias in (DB_NAME, MANIFEST):
                raise ValueError(f"duplicate or reserved backup alias: {alias}")
            seen.add(alias)
            if not path.exists():
                raise FileNotFoundError(path)
            dest = root / alias
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, dest)
            extras.append({"name": alias, "sha256": _sha256(dest),
                           "source": str(path)})
        manifest = {
            "format": FORMAT,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "database": {"name": DB_NAME, "sha256": _sha256(snapshot),
                         "counts": _counts(snapshot)},
            "extras": extras,
        }
        _write_manifest(root, manifest)
        if out.exists() and not args.overwrite:
            raise FileExistsError(f"archive exists: {out} (use --overwrite)")
        with tarfile.open(out, "w:gz") as tar:
            tar.add(snapshot, arcname=DB_NAME)
            tar.add(root / MANIFEST, arcname=MANIFEST)
            for item in extras:
                tar.add(root / item["name"], arcname=item["name"])
    print(json.dumps({"ok": True, "archive": str(out),
                      "counts": manifest["database"]["counts"],
                      "extras": [e["name"] for e in extras]},
                     ensure_ascii=False))
    return 0


def _unpack(archive: Path, root: Path) -> dict[str, Any]:
    with tarfile.open(archive, "r:gz") as tar:
        names = tar.getnames()
        if DB_NAME not in names or MANIFEST not in names:
            raise ValueError("archive missing gateway.db or manifest.json")
        for member in tar.getmembers():
            target = (root / member.name).resolve()
            if not str(target).startswith(str(root.resolve()) + os.sep) and target != root.resolve():
                raise ValueError(f"unsafe archive path: {member.name}")
        tar.extractall(root)
    return _read_manifest(root)


def verify(args: argparse.Namespace) -> int:
    archive = Path(args.archive).expanduser().resolve()
    with tempfile.TemporaryDirectory(prefix="agentlink-verify-") as tmp:
        root = Path(tmp)
        manifest = _unpack(archive, root)
        problems: list[str] = []
        for entry in [{"name": DB_NAME, "sha256": manifest["database"]["sha256"]},
                      *manifest["extras"]]:
            path = root / entry["name"]
            if not path.exists():
                problems.append(f"missing {entry['name']}")
            elif _sha256(path) != entry["sha256"]:
                problems.append(f"hash mismatch {entry['name']}")
        counts = _counts(root / DB_NAME)
        if counts != manifest["database"]["counts"]:
            problems.append("table counts mismatch")
        result = {"ok": not problems, "archive": str(archive),
                  "format": manifest["format"], "counts": counts,
                  "extras": [e["name"] for e in manifest["extras"]],
                  "problems": problems}
        print(json.dumps(result, ensure_ascii=False))
        return 0 if not problems else 2


def restore(args: argparse.Namespace) -> int:
    archive = Path(args.archive).expanduser().resolve()
    db = Path(args.db).expanduser().resolve()
    if db.exists() and not args.overwrite:
        raise FileExistsError(f"target DB exists: {db} (use --overwrite explicitly)")
    db.parent.mkdir(parents=True, exist_ok=True)
    extra_dir = Path(args.extra_dir).expanduser().resolve() if args.extra_dir else None
    with tempfile.TemporaryDirectory(prefix="agentlink-restore-") as tmp:
        root = Path(tmp)
        manifest = _unpack(archive, root)
        for entry in [{"name": DB_NAME, "sha256": manifest["database"]["sha256"]},
                      *manifest["extras"]]:
            if _sha256(root / entry["name"]) != entry["sha256"]:
                raise ValueError(f"archive integrity failure: {entry['name']}")
        tmp_db = db.with_suffix(db.suffix + ".restoring")
        shutil.copy2(root / DB_NAME, tmp_db)
        os.replace(tmp_db, db)
        restored_extras: list[str] = []
        for entry in manifest["extras"]:
            source = root / entry["name"]
            if extra_dir:
                dest = extra_dir / entry["name"]
            else:
                dest = Path(entry.get("source") or source.name)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, dest)
            restored_extras.append(str(dest))
    print(json.dumps({"ok": True, "db": str(db), "extras": restored_extras,
                      "counts": _counts(db)}, ensure_ascii=False))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_backup = sub.add_parser("backup", help="create a consistent tar.gz backup")
    p_backup.add_argument("--db", required=True)
    p_backup.add_argument("--out", required=True)
    p_backup.add_argument("--extra", action="append", default=[],
                          help="extra file, optionally as alias=path")
    p_backup.add_argument("--overwrite", action="store_true")
    p_backup.set_defaults(func=backup)

    p_verify = sub.add_parser("verify", help="verify archive hashes and counts")
    p_verify.add_argument("--archive", required=True)
    p_verify.set_defaults(func=verify)

    p_restore = sub.add_parser("restore", help="restore DB and optional extras")
    p_restore.add_argument("--archive", required=True)
    p_restore.add_argument("--db", required=True)
    p_restore.add_argument("--extra-dir", default=None)
    p_restore.add_argument("--overwrite", action="store_true")
    p_restore.set_defaults(func=restore)

    args = parser.parse_args()
    try:
        return args.func(args)
    except Exception as ex:
        print(json.dumps({"ok": False, "error": type(ex).__name__,
                          "detail": str(ex)[:300]}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
