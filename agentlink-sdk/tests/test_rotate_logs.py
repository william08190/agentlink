"""copytruncate log rotation test (temporary files only)."""
import gzip
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(SDK, "tools", "rotate_logs.py")


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="agentlink-rotate-") as d:
        yield Path(d)


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, TOOL, *args], capture_output=True,
                          text=True, timeout=30)


def test_copytruncate_rotation_and_retention(tmp_path: Path):
    log = tmp_path / "gateway.log"
    log.write_bytes(b"x" * 2000)
    audit = tmp_path / "rotate.jsonl"

    dry = run("--file", str(log), "--max-bytes", "500", "--keep", "2",
              "--dry-run", "--log", str(audit))
    assert dry.returncode == 0, dry.stderr
    assert json.loads(dry.stdout)["results"][0]["dry_run"] is True
    assert log.stat().st_size == 2000
    assert list(tmp_path.glob("gateway.log.*.gz")) == []

    for _ in range(3):
        log.write_bytes(b"y" * 1200)
        result = run("--file", str(log), "--max-bytes", "500", "--keep", "2")
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout)["results"][0]["rotated"] is True

    rotations = sorted(tmp_path.glob("gateway.log.*.gz"))
    assert len(rotations) == 2
    assert log.stat().st_size == 0
    with gzip.open(rotations[-1], "rb") as handle:
        assert handle.read() == b"y" * 1200
    lines = audit.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1  # dry-run audit only
