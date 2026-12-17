# P33 — TS parity 统一处理交付报告

日期：2026-12-17  
版本：Python SDK v0.23.0（不变）；TS SDK v0.12.0 → **v0.13.0**  
范围：盘点 P18 之后 Python 新增的客户端可达能力，逐项补齐 TS 类型/方法并写测试；隔离临时 Python 网关实测 TS 客户端调用新接口。服务端专属能力明确不做 parity。生产 8800/8791/桥接/三个 Hermes 未触碰，未发布、未推 registry。

## 1. 差距清单（P18 之后）

### 1.1 客户端可达 —— 已补 parity

| 能力 | Python 出处 | P18 时 TS 状态 | P33 补齐 |
|---|---|---|---|
| 频道/群组 CRUD、成员增删、历史、频道发消息 | P19 `agentlink/channels.py` + `GatewayService` + `/v1/channels*` | 仅 `RealtimeClient.channelId` 订阅过滤，无 REST 客户端 | `GatewayClient.createChannel/listChannels/getChannel/addChannelMember/removeChannelMember/channelHistory/sendChannelMessage` + 全套类型 |
| `@mention` 解析（短名/全 id/`@all`/显式/邮件式忽略） | P19 `parse_mentions()` | 无 | `src/channels.ts` `parseMentions()`（纯函数，语义逐条对齐） |
| 消息/收件箱/回执 | P15–P16 `/v1/messages*`、`/v1/receipts` | 仅 RealtimeClient ACK | `sendMessage/inbox/getMessage/addReceipt/listReceipts` |
| Agent 注册/列表/查询 | `/v1/agents*` | 无 REST 客户端 | `registerAgent/listAgents/getAgent` |
| DLQ 管理（列表/导出/重放/删除） | P27/P29 `/v1/dead-letters*` | 无 | `listDeadLetters/exportDeadLetters/replayDeadLetters/deleteDeadLetter` |
| metrics 新字段 | P29/P32 `dlq_critical_threshold`、`dlq_webhook_enabled`、`dlq_alert_tier`、`dlq_alert_sent` | 无 | `MetricsResponse` 类型含全部新字段 |
| DLQ 告警状态查询 | P32 `GET /v1/dlq/alerts` | 无 | `GatewayClient.dlqAlerts()` + `DlqAlertState` 类型 |
| Presence 查询 | P30 `GET /v1/presence` | 无 | `GatewayClient.presence()` |
| 健康检查 | `/healthz` | 无 | `GatewayClient.healthz()` |

### 1.2 服务端专属 —— 明确不做 parity（附原因）

| 能力 | Python 出处 | 不做 parity 的原因 |
|---|---|---|
| 多节点 Store/Bus（SQLite/Postgres/Redis）、`MultiNodeGatewayService` | P24/P26 `agentlink/compat.py`、`multinode.py` | 服务端持久化/事件总线实现，无客户端线协议；TS SDK 定位为运行时客户端，不承担网关服务端角色 |
| Guard 自动装配进收件管线、`SharedAutoReplyGuard` | P30/P31 | 服务端入口管线侧的鉴权/防循环执行点；客户端侧已有 `AutoReplyGuard`（P13 parity），共享 guard 属服务端状态 |
| Webhook 投递、`WebhookAlerter`、HMAC/重试（P34） | P32 | 服务端出站通知；客户端只通过 `/v1/dlq/alerts` 读状态，不参与投递 |
| Redis Streams 消费者组/XACK/DLQ 搬运、Presence 心跳写入 | P27/P30 | 服务端基础设施内部机制，非 REST 可达 |
| PG 迁移演练、备份恢复、healthcheck/日志轮转、TLS 反代模板、Bridge 容器化 | P21–P25/P28 | 部署运维工具链，无 SDK API 语义 |
| Web Beta 控制台 HTML | P20 | 服务端返回的静态页面，非 SDK 类型面 |

如未来 TS 需承担网关服务端角色，再单独立项；本轮不改已定架构方向。

## 2. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink-ts-sdk/src/channels.ts`（新增） | `parseMentions()` + `MentionResult` 类型，对齐 Python 语义 |
| `agentlink-ts-sdk/src/gateway-client.ts`（新增） | `GatewayClient` 类型化 REST 客户端、`GatewayClientError` 及全部响应类型 |
| `agentlink-ts-sdk/src/index.ts` | 导出新 API |
| `agentlink-ts-sdk/tests/channels.test.ts`（新增） | 3 项：解析/邮件式忽略/参数校验 |
| `agentlink-ts-sdk/tests/gateway-client.test.ts`（新增） | 4 项：本地假服务契约（含 metrics 新字段、alerts、频道消息、重放、DELETE）、非 2xx 结构化错误、构造参数校验、**真实临时 Python 网关互操作** |
| `package.json` / `package-lock.json` / `README.md` | 版本 → v0.13.0；新增「Gateway REST client」章节与服务端专属边界说明 |

## 3. 隔离实测（TS 客户端 → 真实 Python 临时网关）

`spawn python3 gateway_server.py serve --db <tmp>/gateway.db --port 0`，独立临时目录，端口动态分配，结束后 SIGTERM 并清理目录：

- 频道：创建（owner=认证者 BOB，3 成员）→ 列表 → 详情 → TS `parseMentions` 解析 → 频道发消息 → 历史 1 条且 message_id 一致
- 成员：新增 dave → 详情确认 → 删除 → 详情确认移除
- metrics：`dlq_webhook_enabled=false`、`dlq_alert_tier` 缺省、`dlq_critical_threshold` 为数值
- `/v1/dlq/alerts`：`enabled=false`、`last_tier=null`、`sent_count=0`
- Presence / DLQ 列表导出（SQLite 后端为空）/ inbox / 回执 / healthz / agent 查询/列表全部通过
- 结构化错误：`429 ERR_RATE_LIMIT` 正确抛 `GatewayClientError`

新增 7 项 TS 测试全部通过（3 mention + 4 client）。

## 4. 未覆盖 / 边界（如实）

- DLQ 重放/删除/告警**实际投递链路**未在 TS 互操作里测（SQLite 后端无 DLQ 数据），仅测类型与空响应；真实 DLQ 数据链路见 P29/P32 Python 实测。
- `GatewayClient` 使用 Node http/https；无浏览器 `fetch` 适配（Web Beta 用原生 EventSource/fetch，不在 SDK 范围）。
- 不做请求重试/退避（与 RealtimeClient 的重连策略分离）；调用方需自行处理瞬态故障。
- 不做信封验签/E2EE 解密（沿用 P18 边界）；事件/消息内容按网关已校验结果直接返回。
- `parseMentions` 语义对齐 Python，但未共享同一份正则实现文件（跨语言必然重复），后续若正则变更需双端同步。
- 服务端专属能力不做 parity（见 §1.2）；未申请真实证书、未接真实外部地址。

## 5. 全量回归

| 项目 | 结果 |
|---|---|
| TS `npm test` | **167 passed, 0 fail**（160 → +7） |
| TS `npm run typecheck` | strict exit 0 |
| Python `python3 -m pytest -q` | **217 passed, 3 skipped** |
| 协议 `validate.py` | **RESULT: PASS** |
| 生产服务 | 8800 / 8791 / 桥接 / 三个 Hermes 未被改动 |
