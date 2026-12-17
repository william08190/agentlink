"""1.0 定版一致性：版本号、Docker digest 锁定、变更日志存在。"""
import json
import os
import sys
from pathlib import Path

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(SDK)
sys.path.insert(0, SDK)

EXPECTED = "1.0.0"


def test_python_sdk_version():
    import agentlink
    assert agentlink.__version__ == EXPECTED
    pyproject = (Path(SDK) / "pyproject.toml").read_text()
    assert f'version = "{EXPECTED}"' in pyproject


def test_ts_sdk_version():
    pkg = json.loads((Path(ROOT) / "agentlink-ts-sdk" / "package.json").read_text())
    lock = json.loads((Path(ROOT) / "agentlink-ts-sdk" / "package-lock.json").read_text())
    assert pkg["version"] == EXPECTED
    assert lock["version"] == EXPECTED
    assert lock["packages"][""]["version"] == EXPECTED


def test_readme_versions():
    assert (Path(SDK) / "README.md").read_text().startswith(f"# AgentLink SDK (v{EXPECTED})")
    assert (Path(ROOT) / "agentlink-ts-sdk" / "README.md").read_text().startswith(
        f"# AgentLink TypeScript Runtime SDK (v{EXPECTED})")


def test_docker_base_pinned_by_digest():
    dockerfile = (Path(SDK) / "deploy" / "Dockerfile").read_text()
    assert "FROM python:3.13-slim@sha256:" in dockerfile


def test_changelog_present():
    assert (Path(ROOT) / "CHANGELOG.md").exists()
