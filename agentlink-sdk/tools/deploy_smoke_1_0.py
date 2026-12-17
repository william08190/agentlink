#!/usr/bin/env python3
"""1.0 收口（6）：隔离环境完整部署冒烟。

使用 1.0.0 定版镜像在随机宿主端口启动 gateway + console（不碰生产
8800/8791），验证 healthz / beta / 注册 / 签名发送 / 收件箱 / 回执 /
频道 / metrics / healthcheck.py / 备份验证，然后清理容器与卷。
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK not in sys.path:
    sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))

IMAGE = os.environ.get("AGENTLINK_SMOKE_IMAGE", "agentlink:1.0.0-verify")
ALICE = "agentlink://local/alice"
BOB = "agentlink://local/bob"


def docker(*args: str, capture: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=capture, text=True,
                          timeout=180)


def free_port() -> int:
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def http(port: int, path: str, *, method: str = "GET", body: dict | None = None,
         token: str | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data, method=method,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    def parse(raw: str):
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except (ValueError, TypeError):
            return {"_text": raw}   # HTML pages (/beta, /login) are not JSON

    try:
        with urllib.request.urlopen(req, timeout=8) as res:
            return res.status, parse(res.read().decode()), dict(res.headers)
    except urllib.error.HTTPError as ex:
        return ex.code, parse(ex.read().decode()), dict(ex.headers)


def wait_http(port: int, path: str, timeout: float = 40) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            st, _, _ = http(port, path)
            if st == 200:
                return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    suffix = f"a1s{os.getpid()}{int(time.time()) % 10000}"
    containers: list[str] = []
    volumes: list[str] = []
    work = tempfile.mkdtemp(prefix="agentlink-deploy-smoke-")
    result: dict[str, Any] = {"schema": "agentlink-deploy-smoke-v1",
                              "created_at": datetime.now(timezone.utc).isoformat(),
                              "image": IMAGE}
    gport, cport = free_port(), free_port()
    gname, cname = f"{suffix}-gw", f"{suffix}-console"
    vname = f"{suffix}-data"
    try:
        if docker("image", "inspect", IMAGE).returncode != 0:
            raise RuntimeError(f"image not found: {IMAGE}")
        docker("volume", "create", "--name", vname)
        volumes.append(vname)
        # gateway with env-driven DLQ config (proof of configurability)
        proc = docker("run", "-d", "--name", gname, "-p", f"127.0.0.1:{gport}:8800",
                      "-v", f"{vname}:/data",
                      "-e", "AGENTLINK_DLQ_WARN_THRESHOLD=3",
                      IMAGE, "python3", "tools/gateway_server.py", "serve",
                      "--host", "0.0.0.0", "--port", "8800",
                      "--db", "/data/gateway.db",
                      "--state-dir", "/data/gateway-state")
        if proc.returncode != 0:
            raise RuntimeError(f"gateway run failed: {proc.stderr[:300]}")
        containers.append(gname)
        if not wait_http(gport, "/healthz"):
            raise RuntimeError("gateway healthz timeout")
        st, beta, _ = http(gport, "/beta")
        st_h, health, _ = http(gport, "/healthz")
        result["gateway"] = {"healthz": st_h == 200 and health.get("service") ==
                             "agentlink-gateway",
                             "beta": st == 200 and "Web Beta" in beta.get("_text", ""),
                             "port": gport}

        _, a, _ = http(gport, "/v1/agents", method="POST",
                       body={"agent_id": ALICE})
        _, b, _ = http(gport, "/v1/agents", method="POST",
                       body={"agent_id": BOB})
        token = str(a.get("token") or "")
        bob_token = str(b.get("token") or "")
        st, sent, _ = http(gport, "/v1/messages", method="POST", token=token,
                           body={"text": "deploy smoke", "recipients": [BOB]})
        mid = str(sent.get("message_id") or "")
        st_in, inbox, _ = http(gport, "/v1/messages/inbox", token=bob_token)
        st_r, _, _ = http(gport, "/v1/receipts", method="POST", token=bob_token,
                          body={"message_id": mid, "state": "read"})
        st_ch, ch, _ = http(gport, "/v1/channels", method="POST", token=token,
                            body={"name": "deploy-room", "members": [BOB]})
        cid = str((ch.get("channel") or {}).get("channel_id") or "")
        st_m, metrics, _ = http(gport, "/v1/metrics", token=token)
        result["api"] = {
            "register": bool(token and bob_token),
            "send": st == 201 and bool(mid),
            "inbox": st_in == 200 and any(m.get("message_id") == mid
                                          for m in inbox.get("messages", [])),
            "receipt": st_r in (200, 201),
            "channel": st_ch == 201 and bool(cid),
            # SQLite default backend: metrics returns the fallback shape with
            # dlq_webhook_enabled=false (Redis/warn-threshold only with bus).
            "metrics": st_m == 200 and metrics.get("dlq_webhook_enabled") is False,
        }

        # console (random port, throwaway users file)
        users = os.path.join(work, "users.json")
        p = subprocess.run(["python3", "tools/console.py", "add-user",
                            "--users", users, "--username", "admin",
                            "--role", "admin", "--password-stdin"],
                           cwd=SDK, input="smoke-pass\n", capture_output=True,
                           text=True, timeout=30)
        proc = docker("run", "-d", "--name", cname,
                      "-p", f"127.0.0.1:{cport}:8791",
                      "-v", f"{os.path.dirname(users)}:/data/console",
                      IMAGE, "python3", "tools/console.py", "serve",
                      "--host", "0.0.0.0", "--port", "8791",
                      "--users", "/data/console/users.json",
                      "--approvals", "/data/approvals.json")
        if proc.returncode == 0:
            containers.append(cname)
            if wait_http(cport, "/login"):
                st_login, _, _ = http(cport, "/login")
                result["console"] = {"add_user": p.returncode == 0,
                                     "login_page": st_login == 200, "port": cport}
            else:
                result["console"] = {"add_user": p.returncode == 0,
                                     "login_page": False, "port": cport}
        else:
            result["console"] = {"add_user": p.returncode == 0,
                                 "login_page": False, "error": proc.stderr[:200]}

        # healthcheck.py against isolated ports
        hc = subprocess.run(
            ["python3", "tools/healthcheck.py",
             "--gateway", f"http://127.0.0.1:{gport}/healthz",
             "--console", f"http://127.0.0.1:{cport}/login",
             "--timeout", "5", "--json"],
            cwd=SDK, capture_output=True, text=True, timeout=30)
        result["healthcheck"] = {"returncode": hc.returncode,
                                 "tail": (hc.stdout + hc.stderr).strip().splitlines()[-3:]}

        # backup + verify using a copy of the container DB
        db_host = os.path.join(work, "gateway.db")
        cp = docker("cp", f"{gname}:/data/gateway.db", db_host)
        archive = os.path.join(work, "backup.tar.gz")
        bk = subprocess.run(["python3", "tools/backup_restore.py", "backup",
                             "--db", db_host, "--out", archive],
                            cwd=SDK, capture_output=True, text=True, timeout=30)
        vf = subprocess.run(["python3", "tools/backup_restore.py", "verify",
                             "--archive", archive],
                            cwd=SDK, capture_output=True, text=True, timeout=30)
        result["backup"] = {"copy": cp.returncode == 0,
                            "backup": bk.returncode == 0,
                            "verify": vf.returncode == 0}

        result["pass"] = (result["gateway"]["healthz"] and result["gateway"]["beta"]
                          and all(result["api"].values())
                          and result["console"]["login_page"]
                          and hc.returncode == 0
                          and all(result["backup"].values()))
        return 0 if result["pass"] else 2
    except Exception as ex:
        import traceback
        result["error"] = traceback.format_exc()[-2500:]
        result["pass"] = False
        return 2
    finally:
        for name in containers:
            docker("rm", "-f", name)
        for name in volumes:
            docker("volume", "rm", name)
        import shutil
        shutil.rmtree(work, ignore_errors=True)
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
