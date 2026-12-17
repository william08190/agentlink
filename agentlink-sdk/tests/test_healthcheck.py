"""Healthcheck CLI: exit codes and JSON log records."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(SDK, "tools", "healthcheck.py")


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="agentlink-health-") as d:
        yield Path(d)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass




def serve():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, thread


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, TOOL, *args], capture_output=True,
                          text=True, timeout=30)


def test_healthcheck_exit_codes_and_log(tmp_path: Path):
    gateway, gt = serve()
    console, ct = serve()
    bridge = tmp_path / "bridge.log"
    bridge.write_text("bridge online: gateway=on\n", encoding="utf-8")
    log = tmp_path / "health.jsonl"
    try:
        ok = run("--gateway", f"http://127.0.0.1:{gateway.server_address[1]}/healthz",
                 "--console", f"http://127.0.0.1:{console.server_address[1]}/login",
                 "--bridge-log", str(bridge), "--log", str(log), "--json")
        assert ok.returncode == 0, ok.stdout + ok.stderr
        record = json.loads(ok.stdout.strip().splitlines()[-1])
        assert [r["status"] for r in record["results"]] == ["ok", "ok", "ok"]
        assert len(log.read_text(encoding="utf-8").strip().splitlines()) == 1

        # Console down is degraded (exit 1), gateway and bridge remain ok.
        degraded = run("--gateway", f"http://127.0.0.1:{gateway.server_address[1]}/healthz",
                       "--console", "http://127.0.0.1:1/login",
                       "--bridge-log", str(bridge))
        assert degraded.returncode == 1, degraded.stdout

        # Gateway down is critical (exit 2).
        critical = run("--gateway", "http://127.0.0.1:1/healthz",
                       "--console", f"http://127.0.0.1:{console.server_address[1]}/login",
                       "--bridge-log", str(bridge))
        assert critical.returncode == 2, critical.stdout

        # Stale bridge log is also critical.
        old = time.time() - 10_000
        os.utime(bridge, (old, old))
        stale = run("--gateway", f"http://127.0.0.1:{gateway.server_address[1]}/healthz",
                    "--console", f"http://127.0.0.1:{console.server_address[1]}/login",
                    "--bridge-log", str(bridge), "--bridge-max-age", "60")
        assert stale.returncode == 2, stale.stdout
        # Skipped bridge probe (no bridge args) must not degrade health (P46/1.0).
        skipped = run("--gateway", f"http://127.0.0.1:{gateway.server_address[1]}/healthz",
                      "--console", f"http://127.0.0.1:{console.server_address[1]}/login",
                      "--json")
        assert skipped.returncode == 0, skipped.stdout
        rec = json.loads(skipped.stdout.strip().splitlines()[-1])
        assert rec["results"][2]["status"] == "skip"
    finally:
        gateway.shutdown()
        gateway.server_close()
        console.shutdown()
        console.server_close()
        gt.join(timeout=5)
        ct.join(timeout=5)
