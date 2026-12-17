#!/usr/bin/env python3
"""AgentLink local health/alert probe for gateway, console and bridge.

Exit codes:
  0 = all healthy
  1 = degraded (console unavailable)
  2 = critical (gateway unavailable, bridge process stale/dead)
  3 = configuration/usage error

Every probe result is appended as a JSON line to --log (default stdout only).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CRITICAL = 2
DEGRADED = 1
OK = 0


def _http(url: str, timeout: float) -> tuple[int, str]:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return resp.status, resp.read(4096).decode("utf-8", "replace")


def _probe_http(name: str, url: str, timeout: float, expect: int,
                critical: bool) -> dict[str, Any]:
    try:
        status, body = _http(url, timeout)
        healthy = status == expect
        return {"target": name, "status": "ok" if healthy else "fail",
                "detail": f"HTTP {status}", "severity": "critical" if critical else "degraded"}
    except Exception as ex:
        return {"target": name, "status": "fail",
                "detail": f"{type(ex).__name__}: {str(ex)[:160]}",
                "severity": "critical" if critical else "degraded"}


def _probe_bridge(log_path: str, pidfile: str, max_age: float) -> dict[str, Any]:
    detail: list[str] = []
    healthy = True
    if pidfile:
        try:
            pid = int(Path(pidfile).read_text(encoding="utf-8").strip())
            os.kill(pid, 0)
            detail.append(f"pid={pid} alive")
        except Exception as ex:
            healthy = False
            detail.append(f"pid check failed: {type(ex).__name__}: {str(ex)[:100]}")
    if log_path:
        try:
            path = Path(log_path)
            age = time.time() - path.stat().st_mtime
            if age > max_age:
                healthy = False
                detail.append(f"log stale {age:.0f}s > {max_age:.0f}s")
            else:
                detail.append(f"log age {age:.0f}s")
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[-80:]
            errors = [line for line in lines
                      if "Traceback" in line or "CRITICAL" in line]
            if errors:
                healthy = False
                detail.append(f"recent_errors={len(errors)}")
        except Exception as ex:
            healthy = False
            detail.append(f"log check failed: {type(ex).__name__}: {str(ex)[:100]}")
    if not pidfile and not log_path:
        return {"target": "bridge", "status": "skip",
                "detail": "no --bridge-log/--bridge-pidfile provided",
                "severity": "skip"}
    return {"target": "bridge", "status": "ok" if healthy else "fail",
            "detail": "; ".join(detail), "severity": "critical"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", default="http://127.0.0.1:8800/healthz")
    parser.add_argument("--console", default="http://127.0.0.1:8791/login")
    parser.add_argument("--bridge-log", default="")
    parser.add_argument("--bridge-pidfile", default="")
    parser.add_argument("--bridge-max-age", type=float, default=300.0)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--log", default="")
    parser.add_argument("--json", action="store_true", help="print one JSON line")
    args = parser.parse_args()

    results = [
        _probe_http("gateway", args.gateway, args.timeout, 200, critical=True),
        _probe_http("console", args.console, args.timeout, 200, critical=False),
        _probe_bridge(args.bridge_log, args.bridge_pidfile, args.bridge_max_age),
    ]
    code = OK
    for item in results:
        if item.get("severity") == "skip" or item["status"] == "ok":
            continue  # an intentionally skipped probe is not a health signal
        if item["severity"] == "critical":
            code = CRITICAL
        elif code == OK:
            code = DEGRADED

    stamp = datetime.now(timezone.utc).isoformat()
    payload = {"ts": stamp, "exit_code": code, "results": results}
    line = json.dumps(payload, ensure_ascii=False)
    if args.log:
        try:
            path = Path(args.log).expanduser().resolve()
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError as ex:
            print(f"healthcheck log write failed: {ex}", file=sys.stderr)
            return 3
    if args.json:
        print(line)
    else:
        for item in results:
            print(f"{item['target']:8s} {item['status']:4s} {item['detail']}")
        print(f"exit_code={code}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
