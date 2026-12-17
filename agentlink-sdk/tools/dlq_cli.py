#!/usr/bin/env python3
"""Offline DLQ management CLI for Redis Streams dead letters.

Operates only on the Redis URL supplied on the command line. It does not
contact any gateway or production service.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK not in sys.path:
    sys.path.insert(0, SDK)

from agentlink.compat import RedisEventBus  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--redis-url", required=True)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list")
    p_list.add_argument("--limit", type=int, default=50)

    p_export = sub.add_parser("export")
    p_export.add_argument("--out", default="")
    p_export.add_argument("--limit", type=int, default=500)

    p_replay = sub.add_parser("replay")
    p_replay.add_argument("--id", action="append", required=True)
    p_replay.add_argument("--patch-json", default="{}")

    p_delete = sub.add_parser("delete")
    p_delete.add_argument("--id", required=True)

    args = parser.parse_args()
    bus = RedisEventBus(args.redis_url)
    if args.cmd == "list":
        out = bus.dead_letters(args.limit)
    elif args.cmd == "export":
        out = bus.export_dlq(args.limit)
        if args.out:
            Path(args.out).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).expanduser().resolve().write_text(
                json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    elif args.cmd == "replay":
        out = bus.replay_dlq(args.id, json.loads(args.patch_json))
    else:
        out = {"deleted": bus.delete_dlq(args.id), "id": args.id}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
