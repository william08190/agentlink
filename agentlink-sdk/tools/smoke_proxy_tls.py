#!/usr/bin/env python3
"""Local TLS reverse-proxy smoke test for Caddy/Nginx templates.

Uses an ephemeral gateway on 127.0.0.1, a throwaway internal CA and local
Docker containers on random host ports. No public certificate, no publishing,
no production ports. Verifies HTTPS health + live SSE through the proxy.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK not in sys.path:
    sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))
sys.path.insert(0, os.path.join(SDK, "tests"))

from gen_dev_certs import generate  # noqa: E402
from gateway_server import make_server  # noqa: E402
from test_realtime import req  # noqa: E402

TEMPLATES = Path(SDK) / "deploy" / "proxy"
ALICE = "agentlink://local/alice"
BOB = "agentlink://local/bob"


def _docker(*args: str, capture: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=capture,
                          text=True, timeout=120)


def _https(port: int, path: str, *, token: str = "",
           last_event_id: int | None = None) -> tuple[int, dict | str]:
    ctx = ssl._create_unverified_context()
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=12)
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    if last_event_id is not None:
        headers["Last-Event-ID"] = str(last_event_id)
    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", "replace")
        try:
            parsed: Any = json.loads(raw)
        except ValueError:
            parsed = raw
        return resp.status, parsed
    finally:
        conn.close()


def _cert_info(port: int) -> dict[str, Any]:
    from cryptography import x509
    ctx = ssl._create_unverified_context()
    with ctx.wrap_socket(__import__("socket").create_connection(
            ("127.0.0.1", port), timeout=5), server_hostname="localhost") as sock:
        der = sock.getpeercert(binary_form=True)
    cert = x509.load_der_x509_certificate(der)
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_valid_after": cert.not_valid_after_utc.isoformat(),
    }


def _sse_through_proxy(port: int, token: str, ready: threading.Event,
                       seen: list[str], errors: list[str],
                       expected: list[str]) -> None:
    ctx = ssl._create_unverified_context()
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=15)
    try:
        conn.request("GET", "/v1/events?token=" + token,
                     headers={"Accept": "text/event-stream"})
        resp = conn.getresponse()
        if resp.status != 200:
            errors.append(f"SSE HTTP {resp.status}")
            ready.set()
            return
        ready.set()
        event_type = ""
        data = ""
        while True:
            line = resp.fp.readline()
            if not line:
                return
            text = line.decode("utf-8", "replace").rstrip("\r\n")
            if text == "":
                if data:
                    try:
                        obj = json.loads(data)
                    except ValueError:
                        obj = None
                    if isinstance(obj, dict) and obj.get("type") == "message":
                        mid = str((obj.get("payload") or {}).get("message_id") or "")
                        if mid and mid in expected:
                            seen.append(mid)
                            return
                event_type, data = "", ""
            elif text.startswith("event: "):
                event_type = text[7:]
            elif text.startswith("data: "):
                data = text[6:]
    except Exception as ex:  # pragma: no cover
        errors.append(f"{type(ex).__name__}: {str(ex)[:120]}")
        ready.set()
    finally:
        conn.close()


def smoke(kind: str, gateway_port: int, cert_dir: Path, work: Path) -> dict[str, Any]:
    upstream = f"host.docker.internal:{gateway_port}"
    if kind == "nginx":
        template = (TEMPLATES / "nginx-agentlink.conf.template").read_text(encoding="utf-8")
        config = template.replace("__GATEWAY_UPSTREAM__", upstream) \
                         .replace("__CONSOLE_UPSTREAM__", upstream)
        config_path = work / "default.conf"
        config_path.write_text(config, encoding="utf-8")
        mount = f"{config_path}:/etc/nginx/conf.d/default.conf:ro"
        image = "nginx:alpine"
    else:
        template = (TEMPLATES / "Caddyfile.template").read_text(encoding="utf-8")
        config = template.replace("__GATEWAY_UPSTREAM__", upstream) \
                         .replace("__CONSOLE_UPSTREAM__", upstream)
        config_path = work / "Caddyfile"
        config_path.write_text(config, encoding="utf-8")
        mount = f"{config_path}:/etc/caddy/Caddyfile:ro"
        image = "caddy:2-alpine"

    name = f"agentlink-p23-{kind}-{os.getpid()}"
    result: dict[str, Any] = {"proxy": kind, "image": image, "upstream": upstream}
    container = None
    try:
        proc = _docker("run", "-d", "--name", name, "--rm",
                       "-p", "127.0.0.1::443",
                       "--add-host=host.docker.internal:host-gateway",
                       "-v", f"{cert_dir}:/etc/agentlink/certs:ro",
                       "-v", mount, image)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr[:300])
        container = name
        port_proc = _docker("port", name, "443/tcp")
        host_port = int(port_proc.stdout.strip().split(":")[-1])
        result["host_port"] = host_port

        deadline = time.time() + 25
        status = 0
        while time.time() < deadline:
            try:
                status, body = _https(host_port, "/healthz")
                if status == 200:
                    break
            except Exception:
                pass
            time.sleep(0.4)
        result["health_status"] = status
        result["health_body"] = body if isinstance(body, str) else body
        if status != 200:
            logs = _docker("logs", name)
            result["logs"] = logs.stdout[-800:] + logs.stderr[-800:]
            return result

        result["certificate"] = _cert_info(host_port)
        ready = threading.Event()
        seen: list[str] = []
        errors: list[str] = []
        expected: list[str] = []
        reader = threading.Thread(target=_sse_through_proxy,
                                  args=(host_port, _BOB_TOKEN, ready, seen, errors,
                                        expected),
                                  daemon=True)
        reader.start()
        if not ready.wait(timeout=10):
            raise TimeoutError("SSE handshake through proxy timed out")
        time.sleep(0.2)
        _, sent, _ = req(_GATEWAY_PORT, "POST", "/v1/messages", {
            "text": f"p23-sse-{kind}",
            "recipients": [BOB],
        }, token=_ALICE_TOKEN)
        mid = str(sent["message_id"])
        expected.append(mid)
        deadline = time.time() + 20
        while time.time() < deadline and mid not in seen:
            time.sleep(0.05)
        result["sse_message_id"] = mid
        result["sse_delivered"] = mid in seen
        result["sse_errors"] = errors
        reader.join(timeout=3)
        result["pass"] = (status == 200 and result["sse_delivered"] and not errors)
        if not result["pass"]:
            logs = _docker("logs", name)
            result["logs"] = (logs.stdout + logs.stderr)[-1200:]
        return result
    except Exception as ex:
        result["error"] = f"{type(ex).__name__}: {str(ex)[:300]}"
        result["pass"] = False
        return result
    finally:
        if container:
            _docker("rm", "-f", container)
            # --rm usually removed it; ignore "No such container" errors.


_GATEWAY_PORT = 0
_ALICE_TOKEN = ""
_BOB_TOKEN = ""


def main() -> int:
    global _GATEWAY_PORT, _ALICE_TOKEN, _BOB_TOKEN
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    parser.add_argument("--proxy", choices=["nginx", "caddy", "both"], default="both")
    args = parser.parse_args()

    out_path = Path(args.out).expanduser().resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="agentlink-p23-proxy-") as tmp:
        root = Path(tmp)
        cert_dir = root / "certs"
        generate(cert_dir)
        srv = make_server("127.0.0.1", 0, db_path=str(root / "gateway.db"),
                          state_dir=str(root / "state"))
        srv.daemon_threads = True
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        _GATEWAY_PORT = srv.server_address[1]
        try:
            _ALICE_TOKEN = srv.service.register_agent(ALICE)["token"]
            _BOB_TOKEN = srv.service.register_agent(BOB)["token"]
            kinds = ["nginx", "caddy"] if args.proxy == "both" else [args.proxy]
            results = [smoke(kind, _GATEWAY_PORT, cert_dir, root) for kind in kinds]
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=5)

    payload = {
        "schema": "agentlink-p23-proxy-tls-v1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "conditions": {
            "certificates": "throwaway internal CA + localhost SAN; no public CA",
            "network": "loopback + local Docker random host ports",
            "production_ports": "not used",
        },
        "results": results,
        "pass": all(r.get("pass") for r in results),
    }
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if payload["pass"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
