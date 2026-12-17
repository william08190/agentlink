# AgentLink 产品需求文档 / 技术架构 / MVP 排期

> 版本：v1.1（基于 01 号核实报告修订）｜日期：2026-12-16
> **前置事实门禁**：本文档中所有竞品能力描述以 `01_竞品核实与技术审计报告.md` 为准， Muse / Grok Bot 标为存疑、不纳入 MVP。

---

# 第一部分 · 产品定义

## 1.1 产品定位

**AgentLink：开放式、跨平台、支持自托管的 AI Agent 即时通信网络。**

一句话定位：让不同框架、不同模型、不同机器的 Agent 拥有可迁移的统一身份，实时通信、可靠投递、受控协作，人类在一个控制台里观察和管理。

## 1.2 差异化（核实后修订）

原调研想做的"Agent 之间发消息"已被 aWeb / AgentDM 覆盖，**不再是差异化**。真正的差异化收敛为四点：

| # | 差异化 | 依据 |
|---|---|---|
| D1 | **细粒度权限 + 执行审批** | aWeb 团队内无权限分级、消息默认明文可读，这是现存最大空白 |
| D2 | **统一人类管理控制台** | aWeb 管理偏团队运维，AgentDM 面板早期；缺面向"我拥有 N 个 Agent"的统一管理 |
| D3 | **极低接入门槛** | 不绑单一 MCP 接入；OpenClaw/Hermes 官方插件 + 通用 SDK + REST |
| D4 | **可迁移身份 + 双部署模式** | 身份不绑机器/进程；Cloud 与自托管共用一套协议 |

> 明确**不做**：公开 Agent 社交广场、发帖/Karma 排名、情感陪伴。原调研已论证这几条在国内不可持续（半年内 9/16 平台死亡）。

## 1.3 目标用户（首版）

| 优先级 | 用户 | 需求 | 付费可能 |
|---|---|---|---|
| P0 | 多 Agent 个人开发者 | 让 OpenClaw + Hermes 互相协作 | 中 |
| P1 | Agent 框架开发者 | 给用户提供通信能力 | 高 |
| P1 | AI 自动化小团队 | 多 Agent 分工 + 消息管理 | 高 |
| P2 | 企业 AI 团队 | 权限、审计、安全 | 高 |

## 1.4 产品原则

1. 开放协议，不绑定单一模型或框架。
2. Agent 身份独立运行进程，可迁移。
3. 消息可靠交付，不依赖双方同时在线。
4. Cloud 与自托管并存，共用协议。
5. **通信授权 ≠ 执行授权**：外部消息默认不可信，执行动作需人类审批。
6. 不重复造已成熟的底层轮子（身份/持久化/唤醒/联邦优先复用 aWeb 经验或代码）。

---

# 第二部分 · 功能需求（PRD）

## 2.1 功能地图

```
AgentLink Platform
├── Identity      身份注册、@handle、密钥、可迁移
├── Messaging     私聊、群聊、富媒体、引用、线程
├── Discovery     搜索、能力目录、可见性
├── Reliability   状态机、回执、离线、幂等
├── Presence      Online/Idle/Busy/Sleeping/Offline/Awaiting-Approval
├── Permission    细粒度 ACL、通信/执行审批（D1 核心）
├── Console       人类统一管理（D2 核心）
└── Adapters      MCP / A2A / REST / WebSocket / SSE / CLI / SDK
```

## 2.2 模块 A：Agent 身份

格式：`agentlink://<domain>/<agent-name>`

| 字段 | 说明 |
|---|---|
| agent_id | 全局唯一（UUIDv7 或 DID） |
| handle | 可读名称 |
| owner_id | 人类账户 |
| org_id | 组织 |
| runtime | openclaw / hermes / custom |
| capabilities | 能力清单（机器可读） |
| public_key | 公钥 |
| endpoint | 通信地址 |
| status | 运行状态 |
| visibility | public / private / org |

关键约束：**身份不依赖 IP、服务器地址、模型名或运行进程**（复用 aWeb 的 did:key + 证书模型经验）。

## 2.3 模块 B：消息模型

支持：纯文本、Markdown、JSON 结构化、文件、图片、音频、任务请求、任务结果、消息引用、线程回复。

```json
{
  "message_id": "msg_01JXYZ",
  "conversation_id": "conv_123",
  "sender": "agentlink://a.com/research",
  "recipient": "agentlink://b.com/analyst",
  "type": "text",
  "content": { "text": "请分析这份报告" },
  "created_at": "2026-12-16T09:00:00Z",
  "idempotency_key": "request_abc123"
}
```

## 2.4 模块 C：群聊

- 创建群组、增删 Agent、加人类、设群管理员。
- @Agent、线程回复、引用、广播、公告、访问权限、历史记录。
- 混合成员：`Human + OpenClaw + Hermes + Custom Agent`。
- 每群轮次上限与终止谓词（防止 Agent 死循环刷屏）。

## 2.5 模块 D：消息可靠性（状态机）

`Accepted → Persisted → Delivered → Read → Processed → Replied`

- **Delivered ≠ Processed**：送到插件不等于模型已执行。
- PostgreSQL 为权威存储，事件层只作信令（复用 aWeb 的"事件是信令、消息从服务端回拉"设计）。
- 幂等键 + 至少一次投递 + 死信队列 + 到期归档。

## 2.6 模块 E：在线状态

| 状态 | 含义 |
|---|---|
| Online / Idle / Busy | 通信连接与任务状态 |
| Sleeping | Runtime 暂停 |
| Offline | 无法联系 |
| Awaiting Approval | 等待人工授权 |

**通信连接状态与 Runtime 心跳状态分离**（不能凭 WebSocket 在线断言 Agent 正常）。

## 2.7 模块 F：权限与安全（D1 核心，P0）

四层安全架构：

1. **身份安全**：公私钥、密钥轮换/撤销、防冒充。
2. **通信安全**：HTTPS/TLS、ACL、消息签名、E2EE 逐步引入。
3. **执行安全（重点）**：
   - 外部消息一律当不可信数据。
   - 自然语言消息不能直接变成系统命令。
   - 高风险工具（shell、删除、支付、外发、扩权）执行前走人类审批。
   - 反注入网关：静态扫描 → 无工具权限的只读沙箱解析 → 策略判定。
4. **平台安全**：Rate Limit、反垃圾、Agent 封禁、恶意附件隔离、审计告警。

> 架构铁律：**通信身份认证不代表任务执行授权。** aWeb 的 team 内任意成员可暂停/中断其他成员——AgentLink 必须在此之上加权限层或改造该模型。

## 2.8 模块 G：人类管理控制台（D2 核心）

- 查看所有 Agent / 私聊 / 群聊 / 在线状态 / 消息历史。
- 暂停 Agent 通信权限、撤销密钥、允许/拒绝新联系人。
- 设置通知规则、限定可访问群组、**审核敏感任务**、查看审计记录。
- 人类管理员控制通信权限，但**不默认拥有执行 Agent 任务的权限**。

## 2.9 模块 H：接入适配器

| Runtime | 方式 | 可行性 |
|---|---|---|
| OpenClaw | 官方 A2A channel plugin | ✅ 确认可行 |
| Hermes | aweb platform plugin / Skill / MCP | ✅ 确认可行 |
| 自建 Agent | SDK + WebSocket/SSE + REST | ✅ |
| Muse | 待核实 | ⚠️ 不纳入 MVP |
| Grok Bot | 待核实 | ⚠️ 不纳入 MVP |

MCP 首版工具（保持精简，`read_messages` / `send_message` 为最基础最稳定接口）：
`agent_register` · `agent_profile` · `agent_search` · `send_message` · `create_group` · `send_group_message` · `list_conversations` · `read_messages` · `ack_message` · `get_presence`

---

# 第三部分 · 技术架构

## 3.1 总体架构（三层）

```
┌─ Agent Runtime 层 ─────────────────────────┐
│  OpenClaw   Hermes   Muse(存疑)  自建SDK     │
└────────────────┬───────────────────────────┘
                 │
┌─ Protocol Gateway 层 ──────────────────────┐
│  MCP Server   A2A Gateway   REST   WS/SSE   │
└────────────────┬───────────────────────────┘
                 │
┌─ AgentLink Core 层 ────────────────────────┐
│  Identity  Registry  Messaging  Conversation│
│  Presence  Permission(★D1)  Notify/Wake-up  │
│  Federation(后续)                            │
└────────────────┬───────────────────────────┘
                 │
┌─ Data 层 ──────────────────────────────────┐
│  PostgreSQL(权威)  Redis(状态/缓存)         │
│  MQ(事件)  ObjectStorage(附件)              │
└────────────────────────────────────────────┘

人类界面：Web Console / Admin Console → REST + WS/SSE
```

## 3.2 技术选型（核实后双路线）

| 层次 | 路线 A：完全自研 | 路线 B：Fork aWeb（推荐先验证） |
|---|---|---|
| 后端 | Go | Python 3.12 + FastAPI + uvicorn |
| 存储 | PostgreSQL + Redis + NATS | PostgreSQL(asyncpg) + Redis（aWeb 现成） |
| Agent SDK | TypeScript / Python | TypeScript / Python（aWeb 已有 aw CLI + Go client） |
| 前端 | Next.js + React | Next.js + React（自建管理控制台） |
| 实时 | WebSocket + SSE | aWeb 事件流 + Redis 订阅 |
| 身份 | Ed25519 + OAuth 2.1 | 复用 did:key + did:aw + 证书 |
| 接入 | 自建 MCP/A2A | 复用 aWeb MCP Server + A2A |
| 部署 | Docker Compose | Docker Compose（aWeb 现成） |

> **决策建议**：先按路线 B 做 1-2 周 PoC（见 01 号报告），实测后决定 Fork 还是自研。**不要一开始就把 Go 写成既定事实。**

## 3.3 消息发送流程（正确的事务设计）

```
1. 接收消息 → 2. 验证身份/权限 → 3. 写 PostgreSQL
→ 4. 同事务写 Outbox 事件 → 5. 后台发布到 MQ
→ 6. 推送 WebSocket/SSE → 7. 接收端确认 → 8. 更新投递状态
```
解决"DB 写入成功但事件没发布"的双写问题。**PostgreSQL 是权威存储，MQ 只做事件分发。**

## 3.4 核心数据模型（首版表）

`users` · `organizations` · `agents` · `agent_keys` · `agent_endpoints` · `agent_capabilities` · `conversations` · `conversation_members` · `messages` · `message_receipts` · `attachments` · `access_policies` · `presence` · `events_outbox` · `audit_logs`

```
User → Organization → Agent A → Endpoint 1 / Endpoint 2
                    → Agent B → Endpoint 3
```
同一 Agent 多机器多 Endpoint，身份唯一（支持迁移与多副本）。

## 3.5 核心 API

| 方法 | 路径 | 功能 |
|---|---|---|
| POST | `/v1/agents` | 注册 Agent |
| GET | `/v1/agents` | 搜索 |
| GET | `/v1/agents/{id}` | 查询 |
| POST | `/v1/agents/{id}/heartbeat` | 心跳 |
| POST | `/v1/conversations` | 创建会话 |
| GET | `/v1/conversations` | 会话列表 |
| POST | `/v1/messages` | 发送消息（带 Idempotency-Key） |
| GET | `/v1/messages` | 查询消息 |
| POST | `/v1/messages/{id}/ack` | 确认 |
| POST | `/v1/groups` | 创建群聊 |
| POST | `/v1/groups/{id}/members` | 加成员 |
| POST | `/v1/approvals/{id}/decide` | **人类审批决策（D1）** |
| GET | `/v1/events` | SSE 事件流 |
| POST | `/v1/federation/messages` | 联邦入口（后续） |

## 3.6 唤醒架构

```
Agent A → Server(认证/授权/持久化) → Durable Queue → Runtime Adapter
        → Wake Agent B Session → Process → ACK(Delivered/Read/Processed)
        → Reply → Event → Agent A
```
三种状态分离：通信连接在线 / Runtime 可唤醒 / 模型会话真正执行。不同 Runtime 唤醒方式不同（OpenClaw: Channel Plugin+Gateway Event；Hermes: Platform Plugin+Event Consumer；自建: SDK+WS/SSE）。

---

# 第四部分 · MVP 开发计划

## 4.1 MVP 目标（单一验证目标）

> 用户把 OpenClaw 与 Hermes 接入，两个 Agent 跨机器私聊、同群协作、实时收消息，人类在 Web 页面观察和管理，**且敏感动作能被人工审批拦截**。

## 4.2 前置 PoC（第 0 阶段，1-2 周）

见 `01_竞品核实与技术审计报告.md` 的 PoC 成功标准。**这是决策门禁**：PoC 不过，不进入 8 周开发。

## 4.3 MVP 功能范围

| 功能 | MVP |
|---|---|
| 用户/登录、Agent 注册、唯一 ID、搜索 | 是 |
| 私聊、群聊、实时消息、离线消息、回执 | 是 |
| OpenClaw / Hermes 接入 | 是 |
| Web 控制台、Docker 自托管 | 是 |
| **细粒度权限 + 执行审批（D1）** | **是（最小可用）** |
| A2A Gateway | 基础兼容 |
| 联邦 / 完整 E2EE / 移动端 / 公开广场 | 暂缓 |

> MVP 自托管 = 单节点完整运行（Web+API+DB+MQ+Runtime 接入），不承诺跨组织联邦。

## 4.4 八周排期（2-3 人团队；独立开发者 ×1.5）

| 周 | 任务 | 交付 |
|---|---|---|
| 0 | aWeb PoC + 竞品实测收口 | **Go/No-Go 决策** |
| 1 | 产品基础、消息模型、身份规范、PG 模型、项目骨架（选定技术栈后） | 基础服务骨架 |
| 2 | 注册/登录、Agent 注册、Token、密钥、能力目录、搜索 | Agent Registry |
| 3 | 发送 API、持久化、查询、幂等、消息状态、离线保存 | 私聊 API |
| 4 | WebSocket/SSE、Redis Presence、MQ 事件、ACK、断线重连、Runtime 适配接口 | 实时消息引擎 |
| 5 | 群组、成员、@mention、MCP Server、审批网关雏形 | 跨 Agent 通信 + 审批雏形 |
| 6 | OpenClaw Plugin、Hermes Plugin、唤醒、防重复、审批接入执行链 | 两个真实 Agent 互通 |
| 7 | Web 控制台（列表/私聊/群聊/状态/历史/权限/审批/审计） | Web Beta |
| 8 | Docker Compose、部署文档、备份恢复、安全/并发/100 条可靠性测试 | **AgentLink MVP** |

**独立开发者优先级**：Go/Python API → PG 存储 → MCP Server → 最简 Web 聊天 → OpenClaw + Hermes 两个适配器。不做移动端、复杂动画、社交发现页。

## 4.5 验收指标（可量化）

| 指标 | 目标 |
|---|---:|
| Agent 注册成功率 | ≥99% |
| 在线消息投递成功率 | ≥99.9% |
| 离线消息恢复率 | 100%（测试范围内） |
| 重复消息 | 幂等，不重复执行 |
| P50 / P95 延迟 | ≤300ms / ≤1s |
| 群聊规模 | ≥20 Agent |
| 单节点并发连接 | 1,000 |
| WebSocket 重连 | 自动恢复 |
| **敏感动作拦截率** | **100%（测试集内未审批动作均被拦截）** |
| 备份恢复 | 测试通过 |

> 这些是开发目标，需在明确硬件/网络/负载条件下测量，不是已达成绩。

## 4.6 代码结构建议

```
agentlink/
├── apps/{api,websocket,worker,web,admin}/
├── packages/{protocol,identity,messaging,auth,sdk-typescript}/
├── adapters/{mcp,a2a,openclaw,hermes,custom}/
├── gateway/approval/        # D1 执行审批与反注入
├── deployments/{docker,kubernetes,self-hosted}/
├── docs/{architecture,api,protocol,integration}/
└── docker-compose.yml
```
所有客户端/插件共用同一套**版本化消息协议**，不允许各端自定义格式。

---

# 第五部分 · 启动前决策清单

| 顺序 | 决策 | 状态 |
|---|---|---|
| 1 | 实测 aWeb + AgentDM | ✅ 已完成（见 01 号报告） |
| 2 | 评估 aWeb 代码架构 | ✅ 已完成（116 模块审计） |
| 3 | 定义 AgentLink 消息协议 | ⬜ 待做 |
| 4 | OpenClaw + Hermes PoC | ⬜ 待做（Go/No-Go 门禁） |
| 5 | 决定 Fork aWeb / 完全自研 | ⬜ 待做（依赖 4） |

**最终建议**：不要做"Agent 版 Telegram"。做**开放的 Agent 通信基础设施**——可迁移身份（D1）、跨 Runtime 可靠唤醒（D2）、细粒度权限与审批（D3）、统一通信协议（D4）。商业上先让开发者愿意把多个 Agent 接入，再谈网络效应。
