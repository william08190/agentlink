#!/usr/bin/env python3
"""1.0 收口一键验证：Python 全量 + TS 全量 + typecheck + 协议校验 + 关键路径冒烟。

用法: python3 tools/release_check.py --out reports/release_check.json
所有测试均为隔离/本地；不接触生产服务，不接真实外部。
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(SDK)
if SDK not in sys.path:
    sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))
sys.path.insert(0, os.path.join(SDK, "tests"))

ALICE = "agentlink://local/alice"
BOB = "agentlink://local/bob"


def run(cmd: list[str], cwd: str, timeout: int = 300) -> dict[str, Any]:
    start = time.time()
    try:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                              timeout=timeout)
        out = (proc.stdout or "") + (proc.stderr or "")
        return {"cmd": " ".join(cmd), "cwd": cwd, "returncode": proc.returncode,
                "seconds": round(time.time() - start, 2),
                "tail": out.strip().splitlines()[-12:]}
    except subprocess.TimeoutExpired:
        return {"cmd": " ".join(cmd), "cwd": cwd, "returncode": -1,
                "seconds": timeout, "tail": ["TIMEOUT"]}


def key_path_smoke() -> dict[str, Any]:
    """临时网关关键路径：注册→签名信封→发送→投递→回执→收件箱→频道→DLQ 状态。"""
    from agentlink import KeyStore, build_envelope, sign_envelope
    from gateway_server import make_server
    from test_realtime import req
    checks: dict[str, Any] = {}
    d = tempfile.mkdtemp(prefix="agentlink-release-smoke-")
    srv = None
    thread = None
    try:
        srv = make_server("127.0.0.1", 0, db_path=os.path.join(d, "gateway.db"),
                          state_dir=os.path.join(d, "state"))
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        port = srv.server_address[1]
        _, a, _ = req(port, "POST", "/v1/agents", {"agent_id": ALICE})
        _, b, _ = req(port, "POST", "/v1/agents", {"agent_id": BOB})
        checks["register"] = bool(a.get("token") and b.get("token"))

        ks = KeyStore.load_or_create(os.path.join(d, "alice.json"), ALICE)
        env = build_envelope(sender=ALICE, recipients=[BOB], text="release-smoke",
                             conversation_id="0199a1b0-0000-7000-8000-0000000000aa")
        signed = sign_envelope(env, ks)
        st, sent, _ = req(port, "POST", "/v1/messages",
                          {"envelope": signed}, token=a["token"])
        checks["send_signed"] = st == 201 and bool(sent.get("message_id"))
        mid = str(sent.get("message_id") or "")

        st, inbox, _ = req(port, "GET", "/v1/messages/inbox", token=b["token"])
        checks["inbox"] = st == 200 and any(
            m.get("message_id") == mid for m in inbox.get("messages", []))

        st, _, _ = req(port, "POST", "/v1/receipts",
                       {"message_id": mid, "state": "read", "detail": "smoke"},
                       token=b["token"])
        st2, receipts, _ = req(port, "GET",
                               f"/v1/messages/{mid}/receipts", token=b["token"])
        checks["receipt"] = st in (200, 201) and st2 == 200 and any(
            r.get("state") == "read" for r in receipts.get("receipts", []))

        st, ch, _ = req(port, "POST", "/v1/channels",
                        {"name": "release-room", "members": [BOB]}, token=a["token"])
        cid = str((ch.get("channel") or {}).get("channel_id") or "")
        st2, hist, _ = req(port, "GET", f"/v1/channels/{cid}/messages",
                           token=a["token"])
        checks["channel"] = st == 201 and bool(cid) and st2 == 200
        checks["healthz"] = req(port, "GET", "/healthz")[0] == 200
        st, metrics, _ = req(port, "GET", "/v1/metrics", token=a["token"])
        checks["metrics"] = st == 200 and "dlq_webhook_enabled" in metrics
        checks["pass"] = all(v is True for k, v in checks.items() if k != "pass")
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        if thread is not None:
            thread.join(timeout=5)
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    return checks


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    result: dict[str, Any] = {"schema": "agentlink-release-check-v1",
                              "created_at": datetime.now(timezone.utc).isoformat(),
                              "version": {"python_sdk": "see agentlink/__init__.py",
                                          "ts_sdk": "see agentlink-ts-sdk/package.json"}}
    steps = {
        "python_tests": (["python3", "-m", "pytest", "-q"], SDK),
        "ts_tests": (["npm", "test"], os.path.join(ROOT, "agentlink-ts-sdk")),
        "ts_typecheck": (["npm", "run", "typecheck"], os.path.join(ROOT, "agentlink-ts-sdk")),
        "protocol_validate": (["python3", "validate.py"], os.path.join(ROOT, "agentlink-protocol")),
    }
    for name, (cmd, cwd) in steps.items():
        result[name] = run(cmd, cwd)
    result["key_path_smoke"] = key_path_smoke()
    result["pass"] = (all(result[k]["returncode"] == 0 for k in steps)
                      and result["key_path_smoke"]["pass"])
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["pass"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
