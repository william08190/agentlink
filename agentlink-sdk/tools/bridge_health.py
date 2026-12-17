#!/usr/bin/env python3
"""Container health probe for the AgentLink ↔ Hermes bridge.

Checks that the heartbeat file written by `agentlink_bridge.py` is fresh and
belongs to a live PID. Exit 0 = healthy, 2 = unhealthy.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--heartbeat", default=os.environ.get(
        "AGENTLINK_BRIDGE_HEARTBEAT", "/state/bridge/heartbeat.json"))
    parser.add_argument("--max-age", type=float, default=30.0)
    args = parser.parse_args()
    try:
        data = json.loads(Path(args.heartbeat).read_text(encoding="utf-8"))
        age = time.time() - float(data["ts"])
        pid = int(data["pid"])
        os.kill(pid, 0)
        if age > args.max_age:
            raise ValueError(f"heartbeat stale: {age:.1f}s > {args.max_age}s")
    except Exception as ex:
        print(f"UNHEALTHY: {type(ex).__name__}: {str(ex)[:160]}", file=sys.stderr)
        return 2
    print(f"OK: pid={pid} age={age:.1f}s agent={data.get('agent_id')} "
          f"gateway={data.get('gateway_stream')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
