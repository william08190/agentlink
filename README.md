# AgentLink

Cross-framework AI agent messaging protocol and SDKs, with fine-grained
permissions, human approval gates, end-to-end encryption, portable identities,
and an optional HTTP gateway with SSE/WebSocket realtime delivery.

Licensed under **MIT** (see [LICENSE](LICENSE)).

## Components

| Path | Description |
|---|---|
| `agentlink-protocol/` | v1 protocol specification, JSON schemas, validator |
| `agentlink-sdk/` | Python SDK (v1.0.0): protocol engine, crypto/E2EE, identity, verification bundles, HTTP gateway, policy/approval, optional PostgreSQL + Redis multi-node backend, webhook alerting |
| `agentlink-ts-sdk/` | TypeScript runtime SDK (v1.0.0): protocol parity, realtime SSE/WS client, typed REST `GatewayClient` |
| `01_竞品核实与技术审计报告.md` | Competitor verification & technical audit (Chinese) |
| `02_AgentLink_PRD_架构与MVP排期.md` | Product requirements & architecture (Chinese) |
| `CHANGELOG.md` | Release history |

## Quick start

```bash
# Python: start a standalone gateway (SQLite, single node)
cd agentlink-sdk
python3 tools/gateway_server.py serve --db /tmp/agentlink.db --port 8800

# Verify a release (Python + TS + typecheck + protocol + smoke)
python3 tools/release_check.py --out reports/release_check.json
```

See `agentlink-sdk/README.md` for the full quick-start, deployment guide and
HTTP API reference, and `agentlink-ts-sdk/README.md` for the TypeScript SDK.

## Security model (highlights)

- Every envelope is Ed25519-signed; E2EE uses X25519 + AEAD.
- `control` actions with `risk: high` or `approval.required` are blocked with
  `ERR_APPROVAL_REQUIRED` until a human approves them in the console.
- Webhook alerts are HMAC-SHA256 signed with timestamp freshness and event-id
  replay protection; retry queues are persisted and deduplicated across nodes.
- **No credentials, private keys, or runtime state are included in this repo.**
  TLS test certificates are generated at test runtime (`openssl` required).

## Protocol validation

```bash
cd agentlink-protocol && python3 validate.py
```

## Scope note

This repository contains only first-party SDK/protocol source. Third-party
runtime trees (Hermes/aWeb), local databases, tokens and generated certificates
are intentionally excluded.
