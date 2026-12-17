"""Bridge container heartbeat probe test."""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(SDK, "tools", "bridge_health.py")


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="agentlink-bridge-health-") as d:
        yield Path(d)


def run(path: Path, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, TOOL, "--heartbeat", str(path), *extra],
                          capture_output=True, text=True, timeout=20)


def test_bridge_health_exit_codes(tmp_path: Path):
    heartbeat = tmp_path / "heartbeat.json"
    heartbeat.write_text(json.dumps({
        "ts": time.time(), "pid": os.getpid(),
        "agent_id": "agentlink://local/agentlink-bridge",
        "gateway_stream": True,
    }), encoding="utf-8")
    healthy = run(heartbeat)
    assert healthy.returncode == 0, healthy.stderr
    assert healthy.stdout.startswith("OK:")

    old = time.time() - 1000
    heartbeat.write_text(json.dumps({"ts": old, "pid": os.getpid()}), encoding="utf-8")
    stale = run(heartbeat, "--max-age", "30")
    assert stale.returncode == 2
    assert "stale" in stale.stderr

    missing = run(tmp_path / "missing.json")
    assert missing.returncode == 2
