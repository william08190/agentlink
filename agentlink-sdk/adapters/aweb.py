"""AwebAdapter — TransportAdapter implementation backed by the aWeb `aw` CLI.

The AgentLink envelope is carried as the mail body; aWeb provides transport-level
signature and identity verification (surfaced as `transport_verified`).

This is the only module in the SDK that knows about `aw` or subprocess.
Replace it to use a different transport without touching the core package.
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import uuid
from typing import Any

from agentlink.transport import ReceivedMessage, SendReceipt, TransportAdapter


class AwebAdapter(TransportAdapter):
    def __init__(
        self,
        *,
        aw_bin: str,
        workspace_dir: str,
        agent_id: str,
        registry_url: str = "http://localhost:8010",
        env: dict[str, str] | None = None,
        timeout: int = 60,
        native_e2ee: bool = False,
    ):
        if not os.path.exists(aw_bin):
            raise FileNotFoundError(f"aw executable not found: {aw_bin}")
        if not os.path.isdir(workspace_dir):
            raise FileNotFoundError(f"workspace dir not found: {workspace_dir}")
        self.aw_bin = aw_bin
        self.workspace_dir = workspace_dir
        self._agent_id = agent_id
        self.timeout = timeout
        # Optional transport-layer E2EE (aWeb `encrypted_v2`) as defence in depth.
        # AgentLink application-layer E2EE does NOT depend on this being enabled.
        self.native_e2ee = native_e2ee
        self.env = dict(os.environ)
        self.env["AWID_REGISTRY_URL"] = registry_url
        if env:
            self.env.update(env)

    def _run(self, args: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(
            [self.aw_bin, *args], cwd=self.workspace_dir, env=self.env,
            capture_output=True, text=True, timeout=self.timeout,
        )

    def send(self, to: str, body: str, *, subject: str = "AgentLink",
             **kwargs: Any) -> SendReceipt:
        fd, path = tempfile.mkstemp(prefix="agentlink-body-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(body)
            args = ["mail", "send", "--to", to, "--subject", subject,
                    "--body-file", path, "--json"]
            if self.native_e2ee:
                # aWeb fails closed when keys are missing; no plaintext fallback.
                args.append("--e2ee")
            r = self._run(args)
        finally:
            if os.path.exists(path):
                os.remove(path)
        if r.returncode != 0:
            return SendReceipt(ok=False, error=(r.stderr or r.stdout)[:500])
        try:
            data = json.loads(r.stdout)
        except Exception as ex:
            return SendReceipt(ok=False, error=f"bad aw json output: {ex}")
        return SendReceipt(
            ok=True,
            transport_message_id=data.get("message_id"),
            status=data.get("status"),
            transport_meta={
                "conversation_id": data.get("conversation_id"),
                "recipient_did": data.get("recipient_did"),
                "delivered_at": data.get("delivered_at"),
                **{k: v for k, v in kwargs.items() if k.startswith("agentlink_")},
            },
        )

    def receive(self, *, limit: int = 50, only_unread: bool = True) -> list[ReceivedMessage]:
        args = ["mail", "inbox", "--json", "--limit", str(limit)]
        if not only_unread:
            args.append("--show-all")
        r = self._run(args)
        if r.returncode != 0:
            raise RuntimeError(f"aw mail inbox failed: {(r.stderr or r.stdout)[:500]}")
        data = json.loads(r.stdout)
        out = []
        for m in data.get("messages", []):
            out.append(ReceivedMessage(
                body=m.get("body", ""),
                transport="aweb",
                transport_verified=(str(m.get("verification_status", "")).lower() == "verified"),
                transport_meta={
                    "message_id": m.get("message_id"),
                    "conversation_id": m.get("conversation_id"),
                    "from_alias": m.get("from_alias"),
                    "from_did": m.get("from_did"),
                    "subject": m.get("subject"),
                    "created_at": m.get("created_at"),
                },
            ))
        return out

    def identity(self) -> str:
        return self._agent_id

    def capabilities(self) -> dict[str, Any]:
        return {
            "transport": "aweb",
            "durable_delivery": True,
            "transport_signature": True,
            "identity_verification": True,
            "e2ee": True,
            "native_e2ee_enabled": self.native_e2ee,
            "chat": True,
            "max_body_note": ("aWeb mail body carries either the plaintext AgentLink "
                              "envelope JSON or the al-e2ee-v1 CryptoEnvelope"),
        }
