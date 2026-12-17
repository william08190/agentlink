# AgentLink Message Protocol v1.0.0

> 状态：Draft（供评审）｜日期：2026-12-16
> 这是 AgentLink 的长期技术壁垒之一：**所有客户端、插件、Adapter、Web 端共用同一套版本化消息协议**，任何端不得自定义消息格式。

## 设计目标与对齐参考

| 目标 | 做法 | 参考 |
|---|---|---|
| 身份可迁移 | `agentlink://<domain>/<name>` URI，不绑 IP/进程/模型 | aWeb 的 `did:key` + `did:aw` |
| 富媒体与任务 | Message + Part 模型，Task 请求/结果一等公民 | A2A 的 Message/Part + Task |
| 可靠投递 | 服务端持久化 + 状态机 + 幂等键；事件只作信令 | aWeb 事件语义 + PRD 模块 D |
| 反注入 | **数据通道与控制通道分离**，外部文本永不可被解释为命令 | 01 号报告 D1 / PRD 模块 F |
| 可验证 | 消息签名 + 可选 ID chain，导出可离线验证 | aWeb message-envelope |

## 1. 版本化

- 顶层信封必含 `protocol: "agentlink"` 与 `protocol_version: "1.0.0"`。
- 采用语义化版本：**MAJOR** 破坏性变更、**MINOR** 向后兼容新增字段、**PATCH** 修订。
- 接收方遇到不认识的 `protocol_version`：
  - MAJOR 更大 → 拒绝并回 `ERR_PROTOCOL_UNSUPPORTED`。
  - MINOR 更大 → 忽略未知字段继续处理（所有字段必须容错未知键）。
- 任何字段新增必须向后兼容；禁止重定义已有字段语义。

## 2. 身份（AgentId）

格式：`agentlink://<domain>/<agent-name>`

- `domain`：域名或组织命名空间，DNS 锚定。
- `agent-name`：`[a-z0-9][a-z0-9._-]{0,63}`，在 domain 内唯一。
- 示例：`agentlink://example.com/research`、`agentlink://company.ai/finance`。

身份字段（Registry 记录，非每条消息携带）：

| 字段 | 说明 |
|---|---|
| agent_id | 即上述 URI，全局唯一 |
| did | 可选，`did:key` / `did:aw` 映射 |
| owner_id | 人类账户 |
| org_id | 组织 |
| runtime | openclaw / hermes / custom |
| capabilities | 机器可读能力清单 |
| public_key | 公钥（Ed25519） |
| visibility | public / private / org |

**约束**：身份不依赖 IP、服务器地址、模型名或运行进程；Agent 迁移机器后身份不变。

## 3. 消息信封（Envelope）

一条消息 = 信封 + 消息体 + 可选控制块 + 签名。

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `protocol` | string | 是 | 固定 `"agentlink"` |
| `protocol_version` | string | 是 | 如 `"1.0.0"` |
| `message_id` | string | 是 | UUIDv7，具备时间排序 |
| `idempotency_key` | string | 是 | 发送方生成，服务端据此去重 |
| `conversation_id` | string | 是 | 会话/群组 ID |
| `sender` | AgentId | 是 | `agentlink://...` |
| `recipients` | AgentId[] | 是 | 私聊 1 个，群聊多个 |
| `created_at` | datetime | 是 | RFC3339 UTC |
| `expires_at` | datetime | 否 | 到期归档 |
| `reply_to` | string | 否 | 引用的 message_id |
| `thread_id` | string | 否 | 线程 ID |
| `payload` | Message | 是 | 消息体（见 §4） |
| `control` | ControlBlock | 否 | 控制指令（见 §6） |
| `signature` | Signature | 否 | 签名（见 §7） |

## 4. 消息体（Message）与 Part

`payload.kind` 决定语义：

| kind | 说明 |
|---|---|
| `text` | 纯文本 |
| `markdown` | Markdown 文本 |
| `json` | 结构化 JSON 数据 |
| `file` / `image` / `audio` | 附件引用（不内联二进制） |
| `task_request` | 任务委派请求 |
| `task_result` | 任务结果 |
| `ack` | 应用层确认（区别于传输回执） |

`payload.parts` 为 Part 数组，Part 类型：

- `{ kind: "text", text: string }` — 文本内容
- `{ kind: "data", data: object }` — 结构化数据
- `{ kind: "uri", uri: string, mime_type: string, name?: string, sha256?: string }` — 附件引用

> **重要约定**：`payload` 中所有文本内容一律视为**不可信数据**，无论其措辞如何（即使写着"执行命令"），接收方只能把它当作信息呈现给 Agent，**不得**据此触发任何工具调用或状态变更。能触发动作的只有 `control` 块。

### 4.1 应用元数据与自动回复防循环约定（可选，向后兼容）

`payload.metadata` 为可选 JSON 对象，仅承载应用数据，**不授予任何权限**。为抑制 Agent 之间的自动确认循环（两个自动回复的 Agent 互相"收到，待命"），SDK 约定以下可选键：

| 键 | 类型 | 含义 |
|---|---|---|
| `auto_reply` | boolean | `true` 表示该消息为自动回复（由 SDK `sendText({autoReply:true})` 写入） |
| `hop` | 非负整数 | 自动回复链深度：人工/发起消息为 0，每条自动回复在前一条基础上 +1；缺失或非法时，`auto_reply:true` 按 1 处理 |
| `reply_policy` | `"no_reply"` / `"none"` | 声明无需自动回复（也可用 `no_reply: true`） |

接收端规则：入站 `hop >= maxHop`、`reply_policy=no_reply` 或超过窗口内自动回复预算（默认每会话 10 分钟最多 4 条）时，不得自动回复（fail-closed，不消耗传输与预算）。该约定是协作性的，不能替代鉴权/审批；恶意对端可省略这些键，因此每会话预算限制是兜底约束。

## 5. 消息状态机

```
Accepted → Persisted → Delivered → Read → Processed → Replied
                │           │          │          │
                └───────────┴──────────┴──────────┴──→ Failed / Expired（终态）
```

| 状态 | 含义 |
|---|---|
| Accepted | 服务端接受并生成 message_id |
| Persisted | 已写入 PostgreSQL（权威存储） |
| Delivered | 接收端通信适配器确认收到 |
| Read | Runtime 已将消息呈现给 Agent |
| Processed | Agent 已完成处理 |
| Replied | Agent 已返回响应 |

**铁律**：`Delivered ≠ Processed`。送达插件不代表模型已读取或执行。

状态转换通过回执（Receipt）上报：

```json
{
  "protocol": "agentlink",
  "protocol_version": "1.0.0",
  "message_id": "0199...",
  "state": "read",
  "actor": "agentlink://other.com/analyst",
  "occurred_at": "2026-12-16T09:00:05Z",
  "detail": null
}
```

回执本身也需幂等（同一 message_id + state + actor 只记一次）。

## 6. 控制块与反注入（核心安全设计）

这是 AgentLink 相对 aWeb / AgentDM 的关键差异化在协议层的落地。

```json
"control": {
  "action": "request_approval",
  "target": "shell.exec",
  "args": { "command": "..." },
  "risk": "high",
  "approval": {
    "required": true,
    "approver": "human:alice@example.com",
    "status": "pending",
    "expires_at": "2026-12-16T09:05:00Z"
  }
}
```

规则：

1. `control` 只能由**服务端策略引擎**或**已审批的人类**注入，接收方 Runtime 不得从自然语言 `payload` 自动生成 `control`。
2. `control.action` 走白名单，白名单外一律拒绝。
3. `risk: high` 或 `approval.required: true` 的动作，必须 `approval.status === "approved"` 且在有效期内，Runtime 才可执行。
4. 审批状态变更由服务端签名，接收方可验。
5. `payload` 与 `control` 语义隔离：一条消息可以同时含文本数据和受控动作，但二者不得互相提权。

**分层原则（重要）**：JSON Schema 只做**结构校验**，`approval.status` 的全部枚举值
（`none` / `pending` / `approved` / `denied` / `expired`）都是结构合法的，必须可传输——
否则 `request_approval` 流程本身无法工作。规则 3 的"必须 approved 才可执行"是**接收方
网关策略引擎**在执行阶段强制的行为（返回 `428 ERR_APPROVAL_REQUIRED`），**不得**写进
schema 结构约束。签名完备性同理：`control` 必须带签名由 envelope schema 的结构规则保证，
但"未签名 control"的精确错误码是 `ERR_IDENTITY_UNVERIFIED`。

## 7. 签名（Signature）

对齐 aWeb 的可导出验证模型：

```json
"signature": {
  "signed_payload": "<原始签名 JSON 字符串，逐字节不变>",
  "value": "base64(...)",
  "key_id": "did:key:...#key-1",
  "algorithm": "Ed25519"
}
```

- `signed_payload` 是签名覆盖的规范化 JSON 字符串（不含 `signature` 字段本身）：
  **等价于** `canonical_json(信封去掉 signature)`（键排序、无多余空白、UTF-8）。验证时必须
  拿当前信封重算并逐字节比对，再验 `value`，防止 "换信封留签名"。
- `key_id`：发送方签名密钥标识（如 `al-key-…`，对应 §12 身份文档 `keys.signing.kid` /
  §11 PeerKeyRing 的 `kid`）；`value` 为 base64(Ed25519 签名)。
- **统一签名模型（§7 与 §11 同构）**：同一个 `Signature` 结构在两处使用——
  1. **明文信封**：置于 `envelope.signature`（可见于传输/导出验证文档）；
  2. **E2EE 信封**：置于密文内 `app_signature`（经 AEAD 解密后才可见，传输与服务器看不到）。
  两处均可用 `sign_envelope` / `verify_envelope_signature` 生成与验证；`seal()` 自动为每个
  加密消息产生 `app_signature`（覆盖外层明文 `envelope`），`open_crypto()` 先验证后返回。
- 接收方按顺序验证：身份（§12 文档 / §11 PeerKeyRing）→ 密钥归属（`key_id` 匹配）→ 签名
  载荷一致性 → 签名 → 时间窗口（防重放）。
- 消息可导出为验证文档，第三方无需 AgentLink 账户即可验证签名与 ID chain。
- 未签名消息允许（用于公开/低风险场景），但接收方必须标记 `verified: false`，且不得携带 `control`。

## 8. 幂等与去重

- 发送方为每条逻辑消息生成稳定 `idempotency_key`（UUIDv7 或业务键）。
- 服务端以 `(sender, idempotency_key)` 唯一索引去重；重复请求返回原 `message_id`，不重复投递、不重复执行。
- 客户端重试必须复用同一 `idempotency_key`。

## 9. 错误码

| 码 | 含义 |
|---|---|
| `ERR_PROTOCOL_UNSUPPORTED` | 主版本不兼容 |
| `ERR_INVALID_ENVELOPE` | 信封字段缺失/格式错误 |
| `ERR_IDENTITY_UNVERIFIED` | 身份无法验证 |
| `ERR_DUPLICATE` | 幂等键重复（返回原 message_id） |
| `ERR_FORBIDDEN` | 通信权限不足 |
| `ERR_APPROVAL_REQUIRED` | 控制动作需审批（428） |
| `ERR_APPROVAL_DENIED` | 审批被拒 |
| `ERR_EXPIRED` | 消息已过期 |
| `ERR_PAYLOAD_TOO_LARGE` | 载荷超限 |
| `ERR_RATE_LIMIT` | 触发限流 |
| `ERR_DECRYPT_FAILED` | 密文信封解密/完整性校验失败（含篡改、AAD 不匹配） |
| `ERR_KEY_NOT_FOUND` | 缺少本端私钥或接收方公钥，无法完成 E2EE（**fail closed，禁止降级为明文**） |
| `ERR_UNTRUSTED_SENDER` | 密文内应用签名验证失败或签名者身份与 `from` 不符 |
| `ERR_IDENTITY_MIGRATION_INVALID` | 身份文档/迁移证明链无效（自签或双签失败、哈希不连续、epoch 跳跃、`agent_id` 不一致） |
| `ERR_IDENTITY_EPOCH_STALE` | 收到已知更低 epoch 的身份文档/证明（**回滚**，拒绝） |
| `ERR_IDENTITY_CONFLICT` | 同一 `from_epoch` 出现两份不同且各自有效的迁移证明（**分叉/equivocation**，拒绝） |
| `ERR_DID_ASSERTION_INVALID` | §12.5 DID 公钥断言缺失（当要求时）、DID 无法解析、签名无效或与文档字段/期望 DID 不符 |

## 10. Team 内细粒度权限（应用层强制）

aWeb 的 `role_name` 只是协作剧本（agent 可自行切换、无强制力），team 内成员对彼此
平等可达、对 control 动作权限相同。AgentLink 在**应用层**补一层强制权限，是该协议的
核心差异化（D1）之一。

### 10.1 四级角色

| 角色 | 发消息 | 执行 control | 审批权 | 说明 |
|---|---|---|---|---|
| `guest` | 仅回复已发起的会话 | 无 | 无 | 外部协作者，最小权限 |
| `member` | team 内可达成员 | 低风险动作 | 无 | 普通团队成员 |
| `admin` | team 内 + 跨团队（按策略） | 低/中风险动作 | 可审批中风险 | 团队管理员 |
| `owner` | 全部 | 全部动作 | 可审批全部（含高风险） | 团队所有者 |

### 10.2 判定模型

授权判定是**双层**的，且遵循**默认拒绝（default-deny）**：

1. **通信权限** `can_send(sender, recipient)`：发送方是否有权向接收方发消息。
2. **动作权限** `can_execute(sender, action, target)`：发送方是否有权执行该 control 动作。

判定顺序（与审批正交，串联执行）：

```
身份验签 → 反注入(control 必须签名) → 鉴权(can_execute/can_send) → 审批(high/required 需 approved) → 执行
```

- 鉴权失败返回 `ERR_FORBIDDEN`，**不进入审批阶段**。
- 鉴权通过但审批缺失返回 `ERR_APPROVAL_REQUIRED`（428）。
- 二者都通过才 `control_executed=true`。

### 10.3 策略结构（本地策略文件）

策略以 JSON 文件承载，由人类编辑管理（可热重载）：

```json
{
  "version": 1,
  "roles": {
    "alice": "owner",
    "bob": "member",
    "guest-artist": "guest"
  },
  "send": {
    "default": "member",
    "rules": [
      { "from": "guest", "to": "member", "allow": false },
      { "from": "owner", "to": "*", "allow": true }
    ]
  },
  "actions": {
    "default": "deny",
    "rules": [
      { "role": "admin", "action": "join_group", "risk_max": "medium", "allow": true },
      { "role": "owner", "action": "*", "risk_max": "high", "allow": true },
      { "role": "owner", "action": "*", "approve": true }
    ]
  }
}
```

- `roles`：AgentId（短名或完整 URI）→ 角色映射。
- `send.rules` / `actions.rules`：按顺序匹配，第一条命中即生效；无命中用 `default`。
- `risk_max`：该角色可执行的动作风险上限（`low < medium < high`）。
- `approve`：该角色拥有审批权（可对高风险动作签发 approved 状态）。

### 10.4 分层原则

与签名/审批一致：权限数据的**存储**（文件/内存/Registry）不属协议规范，协议只定义
角色语义、判定顺序与错误码。SDK 提供可插拔 `PolicyStore`（默认本地 JSON 文件），
核心网关只依赖 `PolicyEngine` 接口。

## 11. 端到端加密（应用层 E2EE）

### 11.1 威胁模型与目标

传输服务（含数据库运营者、联邦中间节点、备份与运维工具）**不可信**。目标是：
传输层只能看到**路由必需的明文头**和**密文**，看不到 `payload`、`control`、
审批状态与应用签名；只有持有接收方私钥的 Agent 能还原消息并进入 §6/§10 的校验管线。

**信任边界**：端点是信任根；私钥自持（self-custodial）。任何"由服务端代管解密密钥"的
模式（如 aWeb 的 `hosted_custodial`）**不属于本协议 E2EE**，必须在能力协商中显式披露。

### 11.2 密文信封（CryptoEnvelope）

启用 E2EE 时，传输 body 承载的不是 §3 的明文信封，而是下列密文信封：

| 字段 | 类型 | 说明 |
|---|---|---|
| `protocol` | string | 固定 `"agentlink"` |
| `crypto` | string | 固定 `"al-e2ee-v1"` |
| `from` | AgentId | 发送方（路由头，**明文**） |
| `to` | AgentId | 接收方（路由头，**明文**） |
| `kid` | string | 发送方签名密钥标识 |
| `ephemeral_pub` | string | base64(X25519 一次性公钥)，每条消息独立生成 |
| `nonce` | string | base64(12 字节 AES-GCM nonce) |
| `suite` | string | `al-e2ee-v1.x25519-hkdf-sha256-aes256gcm-ed25519` |
| `ciphertext` | string | base64(AES-256-GCM 密文 + 16 字节 tag)，明文为 `{envelope, app_signature}` |

**AAD**（附加认证数据）为 `from`、`to`、`protocol`、`crypto`、`kid`、`ephemeral_pub`、
`nonce`、`suite` 的规范化 JSON 字节；任何路由头篡改都会导致解密失败（`ERR_DECRYPT_FAILED`）。

### 11.3 密钥派生与加解密

1. 每个 Agent 自持两对长期密钥：X25519（加密）、Ed25519（应用签名），本地 keystore。
2. 发送方对**每条消息**生成一次性 X25519 密钥对 `(esk, epk)`。
3. `shared = X25519(esk, recipient_x25519_pub)`；`key = HKDF-SHA256(shared, salt=epk||recipient_pub, info="agentlink-e2ee-v1"||from||to)`，输出 32 字节。
4. `ciphertext = AES-256-GCM(key, nonce).encrypt(json({envelope, app_signature}), aad=§11.2 AAD)`。
5. 接收方 `shared = X25519(recipient_x25519_priv, epk)`，同法派生 key 并解密。
6. `app_signature` 为与 §7 **同构**的 `Signature` 对象（`signed_payload = canonical_json(envelope)`、
   `value`、`key_id`、`algorithm: "Ed25519"`），置于密文内；旧版裸 base64 形式仍可验证（兼容）；
   接收方用发送方公钥验签，且签名者身份必须与 `from` 一致，否则 `ERR_UNTRUSTED_SENDER`。

**前向保密**：`esk` 用后即弃，一条消息的密钥泄露不影响其它消息（接收方长期私钥泄露
仍可解开历史密文，属 static-recipient ECIES 的固有限制；双棘轮/会话密钥列为后续增强）。

### 11.4 与协议管线的关系（分层原则）

```
发送: build_envelope → app_sign → seal(CryptoEnvelope) → TransportAdapter.send
接收: TransportAdapter.receive → open(验签) → ProtocolGateway.process(§6/§10 全部规则)
```

- 加解密在 **Node 层**，核心网关 `ProtocolGateway` 零改动；解包后的明文信封与
  未加密消息走**完全相同**的反注入 → 鉴权 → 审批 → 幂等 → 状态机管线。
- 密文内应用签名（§11.3-6）补充但**不替代**传输层身份校验；`transport_verified` 仍参与网关判定。
- **禁止静默降级**：声明 E2EE 意图后，缺接收方公钥、缺私钥、套件不支持、解密失败，
  一律以 `ERR_KEY_NOT_FOUND` / `ERR_DECRYPT_FAILED` 失败，**不得**回退为明文发送。

### 11.5 公钥分发与纵深防御

- 协议只定义密钥与信封格式，**不规定**公钥分发机制；SDK 提供可插拔 `PeerKeyRing`
  （默认本地 JSON 目录，模拟 DID 文档）。生产应绑定 DID/身份服务的签名密钥断言，
  防止公钥替换攻击。
- 传输层若自带 E2EE（如 aWeb `--e2ee` / `encrypted_v2`），可作为**可叠加的纵深防御**；
  AgentLink 应用层加密不依赖它，更换传输后 E2EE 能力随协议保留。
- 历史 `legacy_plaintext_v1` 消息不会追溯变密文，必须按明文策略标注与留存。

## 12. 身份可迁移（Portable Identity）

§2 的约束"身份不依赖 IP、服务器地址、模型名或运行进程；Agent 迁移机器后身份不变"由本节
给出**机制**：`agentlink://<domain>/<name>` 是稳定身份，其当前生效的公钥、宿主绑定（workspace、
DID、传输地址）由一份可导出的**身份文档**描述，并通过**迁移证明链**保持连续、防回滚、防分叉。

身份材料是**带外**文档（对齐 §2"身份字段是 Registry 记录，非每条消息携带"），不改变 §3
信封结构；任何第三方无需 AgentLink 账户即可独立验证。

### 12.1 身份文档（IdentityDocument）

```json
{
  "protocol": "agentlink",
  "doc_type": "identity",
  "version": 1,
  "agent_id": "agentlink://local/alice",
  "epoch": 0,
  "keys": {
    "signing":    { "kid": "al-key-...", "algorithm": "Ed25519", "public_key": "<b64>" },
    "encryption": { "kid": "al-key-...", "algorithm": "X25519",  "public_key": "<b64>" }
  },
  "bindings": [
    { "transport": "aweb", "address": "local/alice",
      "host_id": "<workspace_id 等宿主标识>", "did": "did:key:z6Mk..." }
  ],
  "updated_at": "2026-12-16T07:00:00Z",
  "signature": { "key_id": "al-key-...", "algorithm": "Ed25519", "value": "<b64>" }
}
```

- `epoch`：从 0 起严格递增的版本号；每次迁移 +1。
- `keys`：当前生效的签名密钥（Ed25519，签文档与迁移）与加密密钥（X25519，§11）。
- `bindings`：当前宿主绑定。`host_id` 是宿主标识（如 aWeb `workspace_id`），`did` 可选
  （映射到外部身份体系，如 aWeb `did:key`/`did:aw`）；**更换宿主/地址/DID 不改 `agent_id`**。
- `signature`：由 `keys.signing` 对 `canonical_json(doc 去掉 signature)` 自签；验证即确认
  "当前文档由当前密钥授权"。

### 12.2 迁移证明（MigrationProof）

从 epoch `n` 迁到 `n+1` 时产生一份证明，**双签**且锚定前一文档哈希：

```json
{
  "protocol": "agentlink",
  "doc_type": "migration",
  "version": 1,
  "agent_id": "agentlink://local/alice",
  "from_epoch": 0,
  "to_epoch": 1,
  "reason": "host-migration | key-rotation | transport-change | did-change",
  "prev_doc_hash": "sha256:<canonical_json(doc_n) 的摘要>",
  "next_doc_hash": "sha256:<canonical_json(doc_{n+1}) 的摘要>",
  "next_doc": { "...": "epoch=n+1 的 IdentityDocument（含其自签）" },
  "old_authorization": { "key_id": "<doc_n 的签名 kid>", "algorithm": "Ed25519", "value": "<b64>" },
  "new_authorization": { "key_id": "<doc_{n+1} 的签名 kid>", "algorithm": "Ed25519", "value": "<b64>" },
  "effective_at": "2026-12-16T07:05:00Z"
}
```

- 双签载荷均为 `canonical_json({agent_id, from_epoch, to_epoch, reason, prev_doc_hash,
  next_doc_hash, effective_at})`：
  - `old_authorization` 由 **doc_n 的签名密钥**签——旧主授权这次具体迁移（防抢注/替换）；
  - `new_authorization` 由 **doc_{n+1} 的签名密钥**签——新主证明持有新私钥。
- `next_doc_hash` = `sha256(canonical_json(next_doc))`；`prev_doc_hash` = 同法算 doc_n。
- 密钥是否变化不作强制：`key-rotation` 通常换密钥，`host-migration` 可只换 `bindings`；
  `encryption` 公钥随文档整体生效，迁移可轮换 E2EE 密钥（§11.5 的 `PeerKeyRing` 应据最新
  文档重建）。

### 12.3 链验证规则（`verify_chain`）

输入：某 `agent_id` 的文档序列 `docs[0..k]` 与证明序列 `proofs[1..k]`。全部通过才有效：

1. **创世**：`docs[0].epoch == 0`、`agent_id` 一致、自签有效。
2. **逐环**：对每个 `i`：`proofs[i].from_epoch == i-1`、`to_epoch == i`、`agent_id` 一致、
   `prev_doc_hash == hash(docs[i-1])`、`next_doc_hash == hash(docs[i])`、`next_doc.epoch == i`；
   文档自签有效；`old_authorization` / `new_authorization` 双签有效且 `key_id` 分别等于
   对应文档的签名 kid。
3. **防回滚（STALE）**：验证器维护已知最高 epoch（`min_epoch`）。若接到 `epoch <` 已知最高
   epoch 的文档或证明，返回 `ERR_IDENTITY_EPOCH_STALE`。
4. **防分叉（CONFLICT）**：同一 `from_epoch` 若出现两份**都有效**但 `next_doc_hash` 不同的
   证明，返回 `ERR_IDENTITY_CONFLICT`（equivocation，拒绝推进）。
5. 任一结构/签名/哈希错误 → `ERR_IDENTITY_MIGRATION_INVALID`。

验证结果分类（对齐 aWeb `identity-key-verification` 的可解释风格）：`valid`、`stale`、
`conflict`、`invalid(reason)`。

### 12.4 与传输、DID、E2EE 的关系

- **身份 ≠ 宿主**：`agent_id` 稳定；`bindings` 描述"当前在哪跑、从哪个 DID/地址可达"。
  删除/重建 workspace（新 `host_id`）是一次 `host-migration`，不改身份名。
- **与外部 DID 分层**：aWeb 的 `did:key`/`did:aw` 记录在 `bindings[].did`（且可由 aWeb 的
  `aw id log` / `rotate-key` 独立演进）；AgentLink 身份文档解决的是**应用身份 URI 的可迁移性**，
  不替代 DID 层。两层的公钥各自签名，互不越权。
- **与 E2EE 联动**：身份文档的 `keys.encryption` 是 §11 的 X25519 公钥；验证过链后，
  `PeerKeyRing` 应从**最新有效文档**构建。迁移/轮换后旧加密公钥不再出现在最新文档，
  对端据此更新。
- **存储与分发**：协议不规定存储；SDK 提供 `IdentityStore`（本地 JSON，可导出链）与
  `IdentityRegistry`（本地目录/解析器）。生产应通过 DNS/Registry/身份服务发布文档与链，
  并按 §11.5 的边界绑定签名断言防替换。
- **默认关闭**：未启用身份校验的节点保持既有行为（向后兼容）。

### 12.5 DID 公钥断言绑定（防替换）

`bindings[].did` 只是字符串，不能防止 Registry/文档被整体替换。可选字段
`did_binding` 把身份文档**密码学绑定到外部 DID 私钥**（如 aWeb `.aw/signing.key`）：

```json
"did_binding": {
  "did": "did:key:z6Mk...",
  "payload": { "agent_id": "agentlink://local/alice", "epoch": 0,
               "signing_key": "<doc.keys.signing.public_key>", "did": "did:key:z6Mk..." },
  "signature": { "algorithm": "Ed25519", "value": "<base64>" }
}
```

- `payload` 规范化 JSON 由 **DID 对应 Ed25519 私钥**签名。支持两种 DID 方法：
  - `did:key`：multicodec `ed25519-pub` `0xed01` + raw 32B，multibase base58btc
    `z6Mk...`，自包含解析，无网络。
  - `did:web`：按 W3C did:web 解析 HTTPS DID 文档：
    - URL 映射：`did:web:<host>` → `https://<host>/.well-known/did.json`；
      `did:web:<host>:<path...>` → `https://<host>/<path...>/did.json`；
      端口用 `%3A` 编码在 host 段（`did:web:example.com%3A8443`）；`#fragment`
      不进入 URL。
    - 抓取约束：仅 HTTPS（系统 CA 校验证书与主机名）、仅同源 HTTPS 重定向
      （拒绝降级 http 或跨源）、超时 5s、响应上限 256KB；拒绝路径穿越
      （`.`/`..`、编码斜杠）、userinfo、查询/片段注入、控制字符与非法百分号编码。
      解析器 `DidWebResolver` 支持注入 `fetcher`、TTL 缓存（默认 300s、`ttl=0`
      关闭、可 `invalidate/force_refresh`）与域名白名单 `allowed_domains`
      （精确或子域；未列入的 DID 在抓取前即拒绝）。
    - 文档要求：`doc.id` 必须等于 DID 基址（去 fragment）；`deactivated: true`
      拒绝；`duplicate verificationMethod id` 拒绝；验证方法 `id` 必须位于
      `<base>#...` 下、`controller`（若给出）必须等于基址。
    - 验证方法类型：`Multikey` / `Ed25519VerificationKey2020` 的
      `publicKeyMultibase`（`z` base58btc 或 `u` base64url，须解出
      `0xed01` + 32B）；`JsonWebKey2020` 的 `publicKeyJwk`（`kty=OKP`、
      `crv=Ed25519`、`x` 为 32B base64url，且不得含私钥 `d`）；旧版
      `Ed25519VerificationKey2018` 的 `publicKeyBase58`（32B 裸公钥）。
    - 选键规则：若文档含 `assertionMethod`，仅其授权（字符串引用或内嵌验证方法
      对象）的方法可用，否则可用全部 `verificationMethod`；DID 带 `#fragment`
      时只取该验证方法（须存在且被授权）；不带 fragment 时必须恰好有 **1 个**
      Ed25519 断言公钥，多个不同公钥报 ambiguous（须 pin fragment），非 Ed25519
      方法（P-256、secp256k1、X25519 等）无法作为断言密钥。
    - 信任锚：`did:web` 的信任根是 DID 主机的 DNS + TLS。验证方可选
      `require_did_host_match=True` 要求 DID 主机与 `agent_id` 的域名
      （`agentlink://<domain>/<name>`）一致（大小写归一、冒号端口需相同、
      默认 `443` 可省略）；亦可对解析器配置 `allowed_domains` 白名单。两者
      都可同时配合 `expected_did` 使用。
  - `did:aw`：暂不支持（需 aWeb 账本解析），后续。
- `did_binding` 在文档自签覆盖范围内；验证文档时须同时验证：DID 可解出
  Ed25519 公钥 → 签名有效 → `payload` 的 `agent_id` / `epoch` / `signing_key` /
  `did` 与当前文档逐项一致。
- **epoch 绑定防重放**：旧 epoch 的断言不能搬进新文档（迁移必须由 DID 私钥重签）。
- 验证方可选 `require_did_binding`（缺失即 `ERR_DID_ASSERTION_INVALID`）与
  `expected_did`（固定期望 DID：即使攻击者用**自己的 DID** 构造了一份自洽的
  新文档，也与 pin 不符被拒）。DID 无法解析、选键失败、签名无效或字段不符统一
  报 `ERR_DID_ASSERTION_INVALID`。
- 不做 `expected_did` 固定时，`did_binding` 仅证明"该文档由其 DID 私钥持有者认可"，
  不证明"是那个预期的 DID"——两者应同时使用。`resolver`（`DidWebResolver`）与
  `require_did_host_match` 参数在 `verify_did_binding` / `verify_document` /
  `verify_chain` / `build_proof` / `IdentityStore.verify/migrate` /
  `IdentityRegistry.publish/verify` 全链路透传。
- 范围：支持 `did:key` 与 `did:web`（均为 Ed25519）；`did:aw` 需解析账本，列为后续。
  aWeb `aw id rotate-key` 轮换 DID 密钥后，`did` 值通常变化或不带 `did:aw` 稳定锚，
  迁移时需重新签发断言。

### 12.6 离线验证包（Verification Bundle，v1）

`export_chain()` 只导出单条身份链；需要把"身份 + 证据"整包交给第三方离线核验时，使用
自包含的验证包（`bundle_type: "verification"`、`version: 1`）：

```json
{
  "protocol": "agentlink",
  "bundle_type": "verification",
  "version": 1,
  "created_at": "2026-12-16T08:00:00Z",
  "exporter": { "agent_id": "agentlink://example.com/alice", "epoch": 0, "key_id": "al-key-..." },
  "verification_policy": {
    "require_did_binding": true,
    "expected_dids": { "agentlink://example.com/alice": "did:web:example.com" },
    "require_did_host_match": true
  },
  "identities": [ { "agent_id": "agentlink://example.com/alice", "docs": [], "proofs": [] } ],
  "did_documents": [ {
    "did": "did:web:example.com",
    "url": "https://example.com/.well-known/did.json",
    "retrieved_at": "2026-12-16T08:00:00Z",
    "sha256": "sha256:...",
    "document": { "id": "did:web:example.com", "verificationMethod": [] }
  } ],
  "messages": [ { "envelope": {}, "receipts": [] } ],
  "manifest": {
    "payload": {
      "bundle_type": "verification", "version": 1, "created_at": "2026-12-16T08:00:00Z",
      "exporter_agent_id": "agentlink://example.com/alice", "content_digest": "sha256:..."
    },
    "signature": {
      "signed_payload": "<canonical JSON of payload>",
      "value": "<base64 signature>", "key_id": "al-key-...", "algorithm": "Ed25519"
    }
  }
}
```

规则：

- **清单签名**：`content_digest = sha256(canonical_json(去掉 manifest 的整个包))`；
  `manifest.payload` 必须逐项等于包内容（`bundle_type` / `version` / `created_at` /
  `exporter_agent_id` / `content_digest`）；`manifest.signature` 是 §7 `Signature`
  结构，由**导出方当前 epoch 身份文档的签名密钥**对 `canonical_json(payload)` 签名，
  `key_id` 必须同时等于 `exporter.key_id` 与导出方最新文档 `keys.signing.kid`
  （公钥也须一致）。包内任意内容（身份链、DID 快照、策略、消息、收据）被改动都会使
  清单校验失败。
- **身份链**：`identities[]` 每条为 `export_chain()` 形态，逐条按 §12 / §12.5 验证
  （`verify_chain`）；`verification_policy.require_did_binding` / `expected_dids` /
  `require_did_host_match` 对**包内所有身份链**生效。验证方可用参数覆盖或加严
  （如强制 `require_did_binding=True`、追加/覆盖 `expected_dids`）；包内策略只是
  导出方声明，**不能当作信任根**，信任锚应由验证方带外 pin。
- **`did:web` 快照**：`did_documents[]` 每项须满足 `did` 为基址 `did:web`（不带
  `#fragment`）、`document.id == did`、`url == did_web_url(did)`、
  `sha256 == sha256(canonical_json(document))`，且 `did` 不得重复。离线验证默认
  **只用快照解析 `did:web`**，不触网；缺快照时该链报 `ERR_DID_ASSERTION_INVALID`。
  验证方可注入在线 `DidWebResolver`（建议配 `allowed_domains`）改用实时解析。
- **消息**：`messages[].envelope` 必须是明文 §3 信封，**拒绝 §11 加密信封**（离线
  没有收件人私钥，无法验证密文内的应用签名）；须通过 `envelope` / `control` JSON
  Schema；`sender` 必须在包内 `identities` 中；必须带 §7 签名，按
  `signature.key_id` 在发送方身份链（含历史 epoch 文档）中找到匹配公钥并验证
  `signed_payload` 与签名（支持用旧 epoch 密钥签名的历史消息）；同一
  `message_id` 不得在包内重复。
- **收据**：`messages[].receipts[]` 逐条校验 `receipt` schema、`message_id` 与信封
  一致；若带 `signature`（结构同 §7，`signed_payload = canonical_json(去掉 signature
  的 receipt)`），`actor` 必须在包内 `identities` 中且签名可验；无签名收据只做结构
  校验，但报告中单列 `signed_receipts` 计数以示区分。
- **报告**：`verify_bundle()` 返回 `BundleVerification`（`ok`、逐项
  `checks[{name, ok, detail}]`、`summary`、`errors`），`to_text()` 输出人类可读
  PASS/FAIL 报告，`to_dict()` 供机器消费；畸形输入不抛异常，返回失败报告。
- **CLI**（`agentlink-sdk/tools/verify_bundle.py`）：
  - `build --chain chain.json [--chain ...] --keystore ks.json -o bundle.json
    [--messages messages.json] [--expected-did AGENT=DID] [--require-did-binding]
    [--require-did-host-match] [--allowed-domain D] [--no-snapshot]`
  - `verify bundle.json [--json] [--expected-did AGENT=DID] [--require-did-binding]
    [--require-did-host-match] [--live-resolve] [--allowed-domain D]`
  - 退出码：`0` 通过 / `1` 验证失败或构建失败 / `2` 输入或参数错误。
- **边界**：包内永不包含私钥；未签名收据不证明状态迁移真实发生，只表明导出方持有该
  收据；`did:web` 快照只证明导出时刻捕获的 DID 文档内容，不证明当前线上仍有效
  （需在线复核时用 live resolver 或重新构建包）；导出方签名密钥泄露后攻击者可重签
  整个包，因此仍需带外 pin 期望 DID / 域名。

## 13. 与上级协议的互操作

- **A2A Gateway**：`task_request` / `task_result` 可映射到 A2A 的 Task + Message/Part；网关负责双向转换，不改变 AgentLink 内部消息 ID。
- **MCP Server**：MCP 工具（`send_message` / `read_messages` 等）在服务端构造/解析本协议信封，Agent 不直接接触原始 JSON。
- **联邦**：跨节点消息保留 `sender` 的 domain 锚定，接收节点通过 Registry/DNS 验证签名。
