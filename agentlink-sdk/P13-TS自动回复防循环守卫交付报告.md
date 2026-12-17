# P13：TS SDK 自动回复防循环守卫（AutoReplyGuard）交付报告

- **日期**：2026-12-16
- **范围**：在 TypeScript SDK 节点层补齐多 Agent 自动回复的防循环能力（PRD §2.4「每群轮次上限与终止谓词，防止 Agent 死循环刷屏」的协议/SDK 基础件）；源于阶段 3 双 Hermes 实测中发现的自动确认循环（93s 内 8 条消息、6 条互相"收到，待命"）
- **版本/基线**：`@agentlink/sdk` **v0.11.0**；TS `npm test` **155 passed**（146 + 新增 9）、`npm run typecheck` exit 0；Python SDK 未改，**166 passed**；`agentlink-protocol/validate.py` **PASS**
- **结论**：**PASS（TS 范围）**。节点可配置 `autoReplyGuard`：入站附带自动回复判定，出站 `sendText({autoReply:true})` 受 hop/预算/no_reply/pending 四重门控并自动写入 `payload.metadata {auto_reply, hop}`；两个都启用的节点互聊在 hop 或滑动窗口预算处确定性终止。

---

## 1. 背景与问题

阶段 3 双 Hermes 互通时，`hermes-2 → hermes` 的"请回复确认"触发了 6 条互相确认消息的循环；Hermes aweb-platform 把每条入站都当用户消息回复，没有 hop 上限、无"无需回复/终止"语义、无预算。运维层已用白名单隔离（阶段 3 报告 §6）。这次在 AgentLink 协议/SDK 层补产品能力：

| 需求 | 实现 |
|---|---|
| 自动回复链不能无限加深 | `payload.metadata.hop` 计数 + `maxHop`（默认 4） |
| 发送方声明"无需回复" | `payload.metadata.reply_policy = "no_reply" \| "none"`（兼容 `no_reply: true`） |
| 单会话不能刷屏 | 每会话每 `windowMs`（默认 10 分钟）最多 `maxRepliesPerWindow`（默认 4）条自动回复，滑动窗口 |
| 每条入站最多回一次 | per-conversation pending 槽：`observeInbound()` 打开、`reserveReply()` 消耗；无新入站的第二次自动回复被拒 |
| 节点层强门控，防应用忘加判断 | 节点 `autoReplyGuard` 选项；`sendText(..., {autoReply:true})` 在节点内校验并在拒绝时返回失败回执、不触达 transport、不消耗预算 |
| 可审计/可验证 | 被拒返回 `ERR_RATE_LIMIT` + `transportMeta.{detail, loop_guard}`；入站 `ProcessedMessage.autoReply` 带完整 decision |

---

## 2. 新增/修改内容

### 2.1 `src/loopguard.ts`（新增，约 250 行）

- 常量：`DEFAULT_LOOP_MAX_HOP = 4`、`DEFAULT_LOOP_MAX_REPLIES = 4`、`DEFAULT_LOOP_WINDOW_MS = 600_000`。
- `AutoReplyGuardOptions { maxRepliesPerWindow?, windowMs?, maxHop?, now? }`；构造期严格校验（正整数/正有限数/函数，非法抛错；`now` 可注入用于确定性测试）。
- `AutoReplyDecision { allow, reason, conversationId, inboundHop, nextHop, remaining }`。
- `AutoReplyGuard`：
  - `observeInbound(envelope)`：解析 `conversation_id` 与 `payload.metadata`；`hop` 取非负整数，缺失/非法时 `auto_reply:true` 按 1、否则 0；判定顺序：缺 `conversation_id` 拒绝 → `reply_policy`/`no_reply` 拒绝 → `inboundHop >= maxHop` 拒绝 → 剩余预算为 0 拒绝 → 否则允许（`nextHop = inboundHop + 1`，`remaining` 为当前窗口剩余）；把 pending 决策记入该会话。
  - `reserveReply(conversationId)`：无 pending → 拒绝 `no observed inbound message to auto-reply to`；pending 为拒绝态 → 透传原因（不消耗预算）；`nextHop > maxHop` / 剩余为 0 拒绝；成功则记录时间戳、返回 `remaining - 1`。无论允许/拒绝都会清空 pending，防止重复刷。
  - `reset(conversationId?)`：清空单会话或全部（测试/运维用）。
  - 预算按会话隔离；窗口按 `now() - windowMs` 严格 `>` 剪枝（滑动窗口）。

### 2.2 元数据约定（`payload.metadata`，向后兼容，无需改 schema）

- `auto_reply: true`：自动回复标记（由节点在 `sendText({autoReply:true})` 时强制覆盖写入）。
- `hop: number`：自动回复深度；发起/人工消息为 0，自动回复为 `inboundHop + 1`（节点强制覆盖写入）。
- `reply_policy: "no_reply" | "none"`（或 `no_reply: true`）：声明无需自动回复。
- 已写入 `agentlink-protocol/SPEC-v1.md` 新增 §4.1（应用元数据与自动回复防循环约定），`validate.py` 仍 PASS；`payload.metadata` 在 v1 schema 中本即为可选任意对象。

### 2.3 `src/envelope.ts`

- `BuildEnvelopeOptions.metadata?: Record<string, unknown>`；`buildEnvelope` 浅拷贝写入 `payload.metadata`（不保留调用方对象引用）。

### 2.4 `src/node.ts`

- `AgentLinkNodeOptions.autoReplyGuard?: AutoReplyGuard`（两个节点类共用；构造期校验 shape，非法抛 `autoReplyGuard must be an AutoReplyGuard`）。
- `SendTextOptions.autoReply?: boolean`、`metadata?: Record<string, unknown>`。
- `ProcessedMessage.autoReply?: AutoReplyDecision`：仅当节点配置了 guard 且 `verdict.ok` 时自动 `observeInbound(envelope)` 后挂上（未配置 guard 时对象形状不变，既有测试无影响）。
- `prepareOutbound`：
  - `metadata` 非对象/数组 → 失败回执 `ERR_INVALID_ENVELOPE` detail `metadata must be an object`。
  - `autoReply:true` 但节点无 guard → 失败回执 `ERR_FORBIDDEN` detail `autoReply requires autoReplyGuard on the node`。
  - `autoReply:true` 但无 `conversationId` → 失败回执 `ERR_INVALID_ENVELOPE` detail `autoReply requires conversationId`。
  - guard 拒绝 → 失败回执 `ERR_RATE_LIMIT`，`transportMeta = { detail: reason, loop_guard: decision }`，不调用 transport。
  - guard 允许 → 写入 `payload.metadata = { ...callerMetadata, auto_reply: true, hop: decision.nextHop }`（覆盖调用方伪造的 `auto_reply`/`hop`）。
- 同步 `AgentLinkNode` 与 `AsyncAgentLinkNode` 共享同一 `prepareOutbound` / `processIncomingMessage`，行为一致。

### 2.5 `src/index.ts`

- 导出 `AutoReplyGuard`、`DEFAULT_LOOP_MAX_HOP`、`DEFAULT_LOOP_MAX_REPLIES`、`DEFAULT_LOOP_WINDOW_MS`、类型 `AutoReplyDecision`、`AutoReplyGuardOptions`。

### 2.6 版本与文档

- `package.json` / `package-lock.json`：`0.10.1 → 0.11.0`。
- `agentlink-ts-sdk/README.md`：标题/测试数（155）；Modules 表新增 `loopguard.ts` 并更新 `envelope.ts`/`node.ts`；新增「Auto-reply loop guard (v0.11.0)」章节（用法、语义、测试、边界）；边界标题更新为 v0.11.0 并追加 loop guard 边界。
- `agentlink-sdk/README.md`：Python 侧进展段落更新为 P3–P13 / v0.11.0 / 155 项，追加 P13 摘要与报告链接。
- `agentlink-protocol/SPEC-v1.md`：新增 §4.1。

### 2.7 `tests/loopguard.test.ts`（新增 9 项，全部通过）

| # | 测试 | 覆盖 |
|---|---|---|
| 1 | `AutoReplyGuard validates options and enforces the default budget` | 非法参数抛错；默认值 maxHop=4 / 预算 4；4 次允许后第 5 次观察即 `budget exhausted` |
| 2 | `AutoReplyGuard hop depth + explicit no_reply stop automated replies` | hop 0→1→2→3 允许、hop=3(maxHop=3) 拒绝且不耗预算；`auto_reply` 缺/非法 hop 按 1；`reply_policy` 大小写 / `no_reply:true`；`optional` 允许；缺 conversation / null 入站拒绝 |
| 3 | `AutoReplyGuard pending slot, conversation isolation, sliding window and reset` | 无 pending 拒绝/二次回复拒绝；会话隔离；窗口 1000ms 前进 1001ms 后恢复；`reset(conv)` 与 `reset()` |
| 4 | `sendText autoReply: sync node stamps metadata and gates on the guard` | 普通消息 metadata 透传；autoReply 缺 conversationId→INVALID_ENVELOPE；无 guard→FORBIDDEN；metadata 非对象→INVALID_ENVELOPE；自动回复 hop=1 且覆盖调用方 `auto_reply/hop`；重复回复→RATE_LIMIT + `loop_guard` decision + 不投递；非法 guard 抛错 |
| 5 | `two guarded nodes auto-replying stop at maxHop without an infinite loop` | 两节点各 maxHop=3：hop1/2/3 共 3 条自动回复后停止；第 4 条入站 decision 拒绝 `hop limit reached`，发送回执 RATE_LIMIT；无残留消息 |
| 6 | `sliding-window budget bounds a loop even when maxHop is high` | maxHop=50 但每侧预算 2：共 4 条自动回复后 `budget exhausted` 并拒绝 |
| 7 | `reply_policy=no_reply blocks the node auto-reply without consuming budget` | 入站 decision 拒绝、autoReply 发送 RATE_LIMIT 且不投递；随后普通消息仍可自动回复一次（预算未被消耗） |
| 8 | `AsyncAgentLinkNode enforces the same guard and stamps the same metadata` | 异步节点决策/回执/hop 标记与同步一致；预算耗尽拒绝且不投递；非法 guard 抛错 |
| 9 | `autoReply metadata stays sealed and signature-verified under E2EE` | E2EE 往返：外层为密文、`agentlink_crypto` 存在、自动回复 hop=1→2 decision 正确；`buildEnvelope` metadata 浅拷贝不泄露调用方后续修改 |

---

## 3. 验证证据

```text
cd agentlink-ts-sdk
npm test          # build + node --test --test-concurrency=1 dist/tests/*.test.js
# tests 155  pass 155  fail 0  duration_ms 13349
npm run typecheck # tsc --noEmit exit 0

cd ../agentlink-sdk && python3 -m pytest -q
# 166 passed in 8.31s
python3 ../agentlink-protocol/validate.py
# RESULT: PASS
```

新增 9 项之外，既有 146 项未改动且全部通过（无 guard 时 `ProcessedMessage` 形状、`sendText` 行为、签名/E2EE/验证包/CLI/集成路径均未变）。

---

## 4. 边界与已知限制

- **仅 TS SDK**：Python SDK 未实现 `AutoReplyGuard`（协议 §4.1 已先把元数据约定写清，后续可做 Python parity）。
- **状态为单进程内存**：`AutoReplyGuard` 预算与 pending 不持久化，进程重启清零；不跨进程/跨主机；每会话仅一个 pending 入站槽（同会话并发多条入站时最近一条生效）。
- **元数据是协作约定**：恶意/有 bug 的对端可省略 `auto_reply`/`hop` 绕过 hop 深度判定，但**本地每会话预算**仍兜底（无 pending 则不可发、窗口内最多 4 条）；它不是鉴权/审批机制的替代品。
- **仅约束走 SDK 的发送**：节点门控只覆盖 `sendText({autoReply:true})`；绕过 SDK 直接调 transport 的发送不受限。
- **未接入 Hermes**：Hermes aweb-platform 仍走 aWeb 原生纯文本，不使用 AgentLink 信封/此守卫；当前双 Hermes 部署依赖阶段 3 的白名单隔离 + 插件重试修复（见阶段 3 报告 §6/§7）。真实 Agent 接入 AgentLink 审批/控制链路时再复用本守卫。
- **错误码复用**：所有 guard 拒绝（hop/no_reply/预算/无 pending）统一映射 `ERR_RATE_LIMIT`，原因在 `transportMeta.detail` 与 `transportMeta.loop_guard.reason`；未新增协议错误码。

---

## 5. 后续建议

1. **Python SDK parity**：把 `AutoReplyGuard` 与节点集成镜像到 `agentlink-sdk`（保持 metadata 键/默认值/拒绝原因一致），并加 TS↔Python 互操作的 hop 元数据向量。
2. **真实 Agent 审批链路**：把 AgentLink 信封 + 签名 control/approval 接进 Hermes（插件或旁路网关），让真实 Agent 也能享受 E2EE/审批/防循环。
3. **验证包原子写 + `collect --since/message-id` 窗口**、`build` 签前链验证。
4. **PRD 压测**：本机 mock/多节点 1000 并发、20 Agent 群聊、P50/P95 与 100% 拦截率。
