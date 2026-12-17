#!/usr/bin/env python3
"""P25 isolated smoke for the Hermes bridge container image.

Uses a temporary gateway, a mock `aw` CLI (no real aWeb/Hermes contact), and a
random host port. Verifies container start, bridge heartbeat health and one
AgentLink message round-trip through the container.
"""
from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK not in sys.path:
    sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))
sys.path.insert(0, os.path.join(SDK, "tests"))

from agentlink import KeyStore, build_envelope, sign_envelope, verify_envelope_signature  # noqa: E402
from gateway_server import make_server  # noqa: E402
from test_realtime import req  # noqa: E402

ALICE = "agentlink://local/alice"
BRIDGE = "agentlink://local/agentlink-bridge"
IMAGE = "agentlink-bridge:local"

MOCK_AW = '''#!/usr/bin/env python3
"""Tiny mock aw CLI for isolated container smoke (no real aWeb)."""
import json, os, sys, time, uuid
from pathlib import Path
state = Path(os.environ.get("MOCK_AW_STATE", "/state/mock"))
state.mkdir(parents=True, exist_ok=True)
replies = state / "hermes-replies.jsonl"
bridge_inbox = state / "bridge-inbox.jsonl"
argv = sys.argv[1:]
def load(path):
    if not path.exists(): return []
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
def save(path, rows):
    path.write_text("\\n".join(json.dumps(x, ensure_ascii=False) for x in rows), encoding="utf-8")
if len(argv) >= 2 and argv[0] == "mail" and argv[1] == "send":
    subject = argv[argv.index("--subject") + 1] if "--subject" in argv else ""
    body_file = argv[argv.index("--body-file") + 1] if "--body-file" in argv else ""
    body = Path(body_file).read_text(encoding="utf-8") if body_file else ""
    to = argv[argv.index("--to") + 1] if "--to" in argv else ""
    if to == os.environ.get("AGENTLINK_BRIDGE_HERMES", "hermes-3"):
        rows = load(replies)
        rows.append({
            "message_id": str(uuid.uuid4()),
            "subject": "Re: " + subject,
            "from_alias": os.environ.get("AGENTLINK_BRIDGE_HERMES", "hermes-3"),
            "body": "MOCK-HERMES-ACK: " + body[:80].replace("\\n", " "),
            "verification_status": "verified",
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        })
        save(replies, rows)
    print(json.dumps({"ok": True, "message_id": str(uuid.uuid4())}))
elif len(argv) >= 2 and argv[0] == "mail" and argv[1] == "inbox":
    limit = argv[argv.index("--limit") + 1] if "--limit" in argv else "50"
    path = replies if limit == "20" else bridge_inbox
    print(json.dumps({"messages": load(path)}))
elif len(argv) >= 2 and argv[0] == "mail" and argv[1] == "ack":
    print(json.dumps({"ok": True}))
else:
    print(json.dumps({"ok": False, "error": "unsupported mock aw command", "argv": argv}))
    raise SystemExit(2)
'''


def docker(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=180)


def _reply(alice_token: str, port: int, expected_mid: str):
    _, box, _ = req(port, "GET", "/v1/messages/inbox?unread=false", token=alice_token)
    for item in box.get("messages", []):
        env = item.get("envelope") or {}
        meta = (env.get("payload") or {}).get("metadata") or {}
        reply_to = env.get("reply_to") or meta.get("reply_to")
        if env.get("sender") == BRIDGE and meta.get("hermes_replied") is True \
                and reply_to == expected_mid:
            return item
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    result: dict[str, Any] = {"schema": "agentlink-p25-bridge-image-v1",
                              "image": IMAGE, "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    container = ""
    with tempfile.TemporaryDirectory(prefix="agentlink-p25-bridge-") as td:
        root = Path(td)
        bridge_state = root / "bridge-state"
        workspace = root / "workspace"
        mock_dir = root / "mock"
        for path in (bridge_state, workspace, mock_dir):
            path.mkdir(parents=True, exist_ok=True)
        aw = mock_dir / "aw"
        aw.write_text(MOCK_AW, encoding="utf-8")
        os.chmod(aw, 0o755)

        srv = make_server("127.0.0.1", 0, db_path=str(root / "gateway.db"),
                          state_dir=str(root / "gateway-state"))
        srv.daemon_threads = True
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            alice_token = srv.service.register_agent(ALICE)["token"]
            bridge_token = srv.service.register_agent(BRIDGE)["token"]
            gateway_port = srv.server_address[1]
            base = f"http://host.docker.internal:{gateway_port}"
            container = f"agentlink-p25-{os.getpid()}"
            env = {
                "AGENTLINK_GATEWAY_URL": base,
                "AGENTLINK_GATEWAY_TOKEN": bridge_token,
                "AGENTLINK_BRIDGE_STATE": "/state/bridge",
                "AGENTLINK_BRIDGE_WORKSPACE": "/state/workspace",
                "AGENTLINK_BRIDGE_HERMES": "hermes-3",
                "AGENTLINK_BRIDGE_POLL_MS": "500",
                "AWEB_BIN": "/state/mock/aw",
                "MOCK_AW_STATE": "/state/mock",
                "AWID_REGISTRY_URL": "http://host.docker.internal:8010",
            }
            flags = []
            for key, value in env.items():
                flags += ["-e", f"{key}={value}"]
            proc = docker("run", "-d", "--name", container,
                          "--add-host=host.docker.internal:host-gateway",
                          "-v", f"{bridge_state}:/state/bridge",
                          "-v", f"{workspace}:/state/workspace",
                          "-v", f"{mock_dir}:/state/mock",
                          *flags, IMAGE)
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr[:500])
            result["container_started"] = True
            deadline = time.time() + 40
            health = ""
            while time.time() < deadline:
                check = docker("exec", container, "python3",
                               "/app/tools/bridge_health.py")
                health = (check.stdout or check.stderr).strip()
                if check.returncode == 0:
                    break
                time.sleep(0.5)
            result["health"] = health
            result["health_ok"] = health.startswith("OK:")
            if not result["health_ok"]:
                logs = docker("logs", container)
                result["logs"] = (logs.stdout + logs.stderr)[-2000:]
                return 2

            keystore = KeyStore.load_or_create(str(root / "alice-keystore.json"), ALICE)
            env_msg = build_envelope(sender=ALICE, recipients=[BRIDGE],
                                     text="P25 container round-trip")
            signed = sign_envelope(env_msg, keystore)
            t0 = time.monotonic()
            st, sent, _ = req(gateway_port, "POST", "/v1/messages",
                              {"envelope": signed}, token=alice_token)
            if st != 201:
                raise RuntimeError(f"gateway send failed: {st} {sent}")
            mid = sent["message_id"]
            deadline = time.time() + 60
            item = None
            while time.time() < deadline:
                item = _reply(alice_token, gateway_port, mid)
                if item:
                    break
                time.sleep(0.3)
            result["send_status"] = st
            result["message_id"] = mid
            result["roundtrip_s"] = round(time.monotonic() - t0, 2)
            result["reply"] = item
            if item:
                bridge_keys = KeyStore.load_or_create(
                    str(bridge_state / "keystore.json"), BRIDGE)
                reply_env = item["envelope"]
                pub = base64.b64encode(bridge_keys.s_pub).decode("ascii")
                ok, why = verify_envelope_signature(
                    reply_env, pub, key_id=bridge_keys.kid)
                result["reply_signature_ok"] = ok
                result["reply_signature_detail"] = why
                result["reply_text"] = " ".join(
                    str(part.get("text") or "")
                    for part in ((reply_env.get("payload") or {}).get("parts") or []))
            result["pass"] = bool(item and result["reply_signature_ok"])
            if not result["pass"]:
                logs = docker("logs", container)
                result["logs"] = (logs.stdout + logs.stderr)[-2500:]
                result["mock_replies"] = (mock_dir / "hermes-replies.jsonl").read_text(
                    encoding="utf-8")[:1500] if (mock_dir / "hermes-replies.jsonl").exists() else ""
            return 0 if result["pass"] else 2
        except Exception as ex:
            result["error"] = f"{type(ex).__name__}: {str(ex)[:300]}"
            result["pass"] = False
            return 2
        finally:
            if container:
                docker("rm", "-f", container)
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=5)
            out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
            print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
