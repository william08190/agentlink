# P15：独立网关服务与 HTTP API 交付报告

- **日期**：2026-12-17
- **范围**：PRD MVP 第 1–3 步的本地实现——独立服务进程、Agent 注册/鉴权/能力目录、消息持久化、幂等与状态回执；对 aWeb 零依赖
- **版本/基线**：`agentlink-sdk` **v0.9.0**；`python3 -m pytest -q` **182 passed**（原 178 + 新增 4）；CLI 冒烟通过（health → register → send → inbox）
- **结论**：**PASS（本地单节点 API 层）**

---

## 1. 架构与存储

```
Agent (HTTP client)
   │ Bearer Token
   ▼
agentlink-gateway (Python stdlib http.server)
   ├─ GatewayService (agentlink/service.py)
   │    ├─ ProtocolGateway：schema / 签名存在性 / 反注入 / 审批 / 幂等
   │    ├─ SQLite WAL：agents / messages / message_recipients / receipts
   │    └─ sha256 token_hash 鉴权
   ▼
Response：message_id / conversation_id / verdict / receipts
```

- SQLite 开启 WAL + foreign keys；所有 SQL 均参数化绑定。
- 幂等双保险：`ProtocolGateway` 的 `(sender, idempotency_key)` 去重 + DB `UNIQUE(sender, dedup_key)`；重复返回 `409 ERR_DUPLICATE`。
- 回执按 `(message_id, state, actor)` 主键去重，重复上报不报错。

### 表结构

| 表 | 关键字段 |
|---|---|
| `agents` | `agent_id` PK、`display_name`、`capabilities`(JSON)、`transport_address`、`public_key`、`token_hash`、`created_at` |
| `messages` | `message_id` PK、`sender`、`conversation_id`、`dedup_key`、`envelope`(JSON)、`created_at`、`UNIQUE(sender, dedup_key)` |
| `message_recipients` | `(message_id, recipient)` PK + recipient 索引 |
| `receipts` | `(message_id, state, actor)` PK、`occurred_at`、`detail` |

---

## 2. HTTP API

| 方法 | 路径 | 说明 | 鉴权 |
|---|---|---|---|
| GET | `/healthz` | 健康检查 | 无 |
| POST | `/v1/agents` | 注册 Agent，返回一次性 token（201） | 无 |
| GET | `/v1/agents?search=&limit=` | 能力目录/搜索 | 无（MVP） |
| GET | `/v1/agents/{id}` | Agent 详情 | 无（MVP） |
| POST | `/v1/messages` | 发送消息（`text`+`recipients` 或完整 `envelope`） | Bearer（sender） |
| GET | `/v1/messages/inbox?limit=&unread=` | 收件箱（默认未读） | Bearer（recipient） |
| GET | `/v1/messages/{id}` | 消息详情 | Bearer（参与者） |
| POST | `/v1/receipts` | 上报状态回执 | Bearer（参与者） |
| GET | `/v1/messages/{id}/receipts` | 回执列表 | Bearer（参与者） |

- `POST /v1/messages` 的 `envelope` 模式要求 `envelope.sender` 与 Bearer 身份一致；带 control 块的信封必须签名且高风险审批状态为 `approved`，否则由 `ProtocolGateway` 拒绝（`ERR_IDENTITY_UNVERIFIED` / `ERR_APPROVAL_REQUIRED`）。
- 收件箱“已读”以 `state=read` 且 `actor=收件人` 的回执为准；`unread=false` 可列出全部。
- 错误统一 JSON：`{"ok":false,"error":"ERR_...","detail":"..."}`，状态码 400/401/403/404/409/413/415/500。

运行方式：

```bash
cd agentlink-sdk
python3 tools/gateway_server.py serve --db state/gateway.db --host 127.0.0.1 --port 8800
```

---

## 3. 测试与证据

| 文件 | 项数 | 覆盖 |
|---|---|---|
| `tests/test_gateway_service.py` | 4 | 注册/目录/token 鉴权/重复注册；发送→收件箱→回执→幂等→参与者鉴权；签名信封提交/unsigned control 拒绝/pending 高风控拒绝/伪造 sender；HTTP API 全流程 |
| 全量 | 182 | 原 178 项全部通过，无回归 |

CLI 冒烟（实际执行）：`GET /healthz` → 200；注册 `smoke-a`/`smoke-b` → 201；以 a 的 token 发送 → 201；b 的收件箱 → 1 条。

---

## 4. 变更文件

- 新增：`agentlink/service.py`、`tools/gateway_server.py`、`tests/test_gateway_service.py`、本报告
- 修改：`agentlink/__init__.py`（导出 `GatewayService`/`ServiceError`、版本 0.9.0）、`pyproject.toml`（0.9.0）、`README.md`（v0.9.0/182 项/模块与测试清单/P15 摘要）

---

## 5. 边界与下一步

**边界**：
- 服务只做持久化与协议校验，**不主动推送**给 Runtime/Agent；Agent 需轮询 inbox（WebSocket/SSE 属 PRD 第 4 步）。
- SQLite 满足单节点自托管；迁移到 PG 需替换 `_connect` 与 DDL（SQL 已参数化，语义可移植）。
- Token 一旦注册只返回一次，当前无撤销/轮换/过期，也无速率限制；仅绑定 `127.0.0.1`，生产需 TLS + 反向代理。
- `/v1/agents` 读接口无鉴权（能力目录 MVP）；无 OpenAPI 文档生成、无分页游标。
- 服务端不代签 envelope：`text` 模式生成的是未签名信封；需要控制块时必须提交完整签名 envelope。签名验证目前只检查“存在性 + 审批状态”，不解析真实信任锚（归属 SDK/身份层）。

**下一步（PRD 第 4/7 步）**：
1. WebSocket/SSE + Presence + ACK 与断线重连，把“轮询收件箱”升级为实时投递；
2. Web Beta：Agent 列表、私聊、审批队列、审计视图接上本 API；
3. 迁移 PG、Token 轮换与速率限制、OpenAPI 文档；
4. 压测：注册成功率、投递成功率、P50/P95、群聊规模、敏感动作拦截率。
