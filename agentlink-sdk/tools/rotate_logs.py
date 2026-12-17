#!/usr/bin/env python3
"""Simple copytruncate log rotation for AgentLink local services.

copytruncate keeps the original inode, so a daemon holding an open file
descriptor continues writing to the live file. Rotate files by exact path;
no glob/recursive deletion is performed.

Usage:
  rotate_logs.py --file state/gateway.log --file state/bridge.log \
      --max-bytes 10485760 --keep 5 --log state/rotate.jsonl
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def rotate(path: Path, max_bytes: int, keep: int, *, dry_run: bool) -> dict[str, Any]:
    result: dict[str, Any] = {"file": str(path), "rotated": False}
    if not path.exists() or not path.is_file():
        result["skipped"] = "missing or not a regular file"
        return result
    size = path.stat().st_size
    result["size_before"] = size
    if size <= max_bytes:
        result["skipped"] = "below threshold"
        return result
    stamp = (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
             + f"-{os.getpid()}-{time.time_ns() % 100000:05d}")
    target = path.with_name(f"{path.name}.{stamp}.gz")
    if dry_run:
        result.update({"rotated": True, "dry_run": True, "target": str(target)})
        return result
    with open(path, "rb") as source, gzip.open(target, "wb") as sink:
        shutil.copyfileobj(source, sink)
    # Truncate in place: daemons with an open fd keep writing to the live path.
    with open(path, "wb"):
        pass
    os.chmod(target, 0o600)
    rotations = sorted(path.parent.glob(f"{path.name}.*.gz"))
    removed = []
    for old in rotations[:-keep] if keep > 0 else rotations:
        old.unlink()
        removed.append(old.name)
    result.update({"rotated": True, "target": str(target),
                   "size_after": path.stat().st_size, "removed": removed})
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", action="append", required=True,
                        help="exact log file path (repeatable; no globs)")
    parser.add_argument("--max-bytes", type=int, default=10 * 1024 * 1024)
    parser.add_argument("--keep", type=int, default=5,
                        help="number of compressed rotations to retain per file")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--log", default="", help="optional JSONL audit path")
    args = parser.parse_args()
    if args.max_bytes <= 0 or args.keep < 0:
        print("--max-bytes must be positive and --keep non-negative", file=sys.stderr)
        return 3

    started = time.monotonic()
    results = [rotate(Path(item).expanduser().resolve(), args.max_bytes, args.keep,
                      dry_run=args.dry_run) for item in args.file]
    payload = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "dry_run": args.dry_run,
        "elapsed_s": round(time.monotonic() - started, 3),
        "results": results,
    }
    line = json.dumps(payload, ensure_ascii=False)
    if args.log:
        log_path = Path(args.log).expanduser().resolve()
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
