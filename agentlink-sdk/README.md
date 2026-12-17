# AgentLink SDK (v1.0.0)

AgentLink 协议 SDK —— 核心协议引擎 + 可插拔传输适配器。

**设计原则**：核心包 `agentlink/` **零传输依赖**（不 import aw、不碰 subprocess），只认 `TransportAdapter` 接口。换传输只需实现一个新的适配器，护城河（协议/策略）不动。这正是 P0 决策报告里"混合路线"的落地。

## 结构

```
agentlink-sdk/
├── agentlink/            # 核心（传输无关）
│   ├── envelope.py       # 信封构造/解析、UUIDv7、版本协商
│   ├── gateway.py        # 校验管线：schema/反注入/鉴权/审批/幂等/状态机
│   ├── policy.py         # Team 权限：PolicyStore + PolicyEngine
│   ├── crypto.py         # 应用层 E2EE：KeyStore/seal/open/CryptoContext
│   ├── identity.py       # 身份可迁移：IdentityDocument / MigrationProof / Registry
│   ├── did.py            # DID 公钥断言：base58 / did:key / did:web 解析与缓存 / aWeb signing.key / did_binding
│   ├── bundle.py         # 离线验证包：清单签名 / did:web 快照 / 身份链+消息+收据核验报告
│   ├── errors.py         # 结构化错误码
│   ├── loopguard.py      # AutoReplyGuard：hop / no_reply / 每会话滑动窗口预算（SPEC §4.1）
│   ├── approval.py       # ApprovalStore：文件原子写入的审批队列（pending/approved/denied）
│   ├── service.py        # 独立网关服务核心：SQLite(WAL) 注册/消息/回执/事件 + 协议校验 + Bearer Token
│   ├── realtime.py       # RealtimeHub：按 Agent 订阅队列 + Presence + 广播
│   ├── realtime_client.py # Runtime 客户端：SSE/WebSocket 统一 API + 自动重连 + seq 去重 + ACK
│   ├── transport.py      # TransportAdapter ABC + 数据类型
│   └── node.py           # AgentLinkNode 高层 API（封包/解包在此，支持 auto_reply 门控）
├── policies/default.json # 本地策略文件示例（四级角色）
├── adapters/
│   └── aweb.py           # 第一个适配器：aWeb aw CLI（可选原生 --e2ee）
├── tests/
│   ├── test_core.py        # 核心单元测试（内存适配器）
│   ├── test_policy.py      # 权限测试
│   ├── test_e2ee.py        # E2EE 单元 + Node 层测试
│   ├── test_identity.py    # 身份文档/迁移链/回滚/分叉/E2EE 密钥轮换测试
│   ├── test_did.py         # DID 断言绑定测试（含真实 aWeb signing.key）
│   ├── test_did_web.py     # did:web 多类型断言测试（51 项，含真实 veramo.io 样本）
│   ├── test_bundle.py      # 离线验证包测试（16 项，含 CLI 与篡改检测）
│   ├── test_signature.py   # §7 统一签名模型测试（明文 + E2EE）
│   ├── test_console.py     # 人类控制台测试（数据/HTML/HTTP/策略保存）
│   ├── test_console_auth.py # 控制台多用户鉴权/会话/CSRF/审计测试（10 项）
│   ├── test_loopguard.py   # 防循环守卫 + 节点 auto_reply 门控测试（5 项）
│   ├── test_approval.py    # 审批队列文件原子写入/状态迁移测试（4 项）
│   ├── test_console_approvals.py # 控制台审批 API（admin+CSRF+审计）测试（2 项）
│   ├── test_gateway_service.py # 独立网关服务核心 + HTTP API 端到端测试（4 项）
│   ├── test_realtime.py    # SSE / WebSocket / Presence / ACK / 重连补投测试（4 项）
│   ├── test_realtime_client.py # Runtime 客户端重连/去重/ACK/跨进程续投测试（3 项）
│   └── test_integration.py # 真实 aWeb 集成测试（含直查数据库）
├── tools/console.py      # 人类控制台：status / export HTML 报告 / serve 本地交互台（多用户鉴权 + 审计）
├── tools/gateway_server.py # 独立 HTTP 网关：agentlink-gateway serve --db ... --port 8800
├── tools/verify_bundle.py # 验证包 CLI：build / verify（退出码 0/1/2）
└── examples/quickstart.py
```

## 分层

```
AgentLinkNode (高层 send/receive)
   ├── ProtocolGateway (协议核心 + 策略)   ← 护城河，自研
   └── TransportAdapter                    ← 可替换
         └── AwebAdapter (aw CLI)          ← 借力 aWeb 传输/身份
```

## 快速开始

```python
from agentlink import AgentLinkNode
from adapters import AwebAdapter

adapter = AwebAdapter(
    aw_bin="/path/to/aw",
    workspace_dir="/path/to/workspace",
    agent_id="agentlink://local/alice",
)
node = AgentLinkNode("agentlink://local/alice", adapter,
                     state_dir="/tmp/alice-state",
                     address_book={"agentlink://local/bob": "bob"})

receipt = node.send_text("agentlink://local/bob", "你好")
for msg, verdict in node.receive_and_process():
    print(verdict.ok, verdict.state, verdict.error)
```

运行现成示例（需本地 aWeb 栈）：
```bash
python3 examples/quickstart.py
```

## 1.0 快速上手 / 部署 / API 参考

### 快速上手（独立 HTTP 网关，零 aWeb 依赖）

```bash
cd agentlink-sdk
python3 tools/gateway_server.py serve --db /tmp/agentlink.db --port 8800
# 另一终端：注册 Agent（token 仅返回一次，妥善保存）
curl -s -X POST http://127.0.0.1:8800/v1/agents \
  -H 'Content-Type: application/json' -d '{"agent_id":"agentlink://local/alice"}'
# 用拿到的 TOKEN 发消息（收件人需先注册）
curl -s -X POST http://127.0.0.1:8800/v1/messages \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"text":"hello","recipients":["agentlink://local/bob"]}'
# 浏览器打开 http://127.0.0.1:8800/beta 填 token 即可看实时流/收发/ACK
```

一键定版验证（Python + TS + typecheck + 协议 + 关键路径冒烟）：
```bash
python3 tools/release_check.py --out reports/release_check.json   # pass:true 为放行线
```

### 部署

- 自托管 Docker Compose（网关 + 控制台，默认仅绑定 127.0.0.1，Web Beta、TLS 反代模板）：
  见 `deploy/README.md`；命令：`cd deploy && docker compose build && docker compose up -d gateway`。
- 生产接入 TLS/反代：参考 `deploy/proxy/Caddyfile.template` / `nginx-agentlink.conf.template`；
  SSE 需关闭缓冲。健康检查/日志轮转/加密备份工具见 `tools/healthcheck.py`、`tools/rotate_logs.py`、`tools/backup_restore.py`。
- 多节点（Redis + PostgreSQL）为可选后端：`--backend postgres --pg-dsn ... --redis-url ...`；
  默认 SQLite 单节点路径不变。

### API 参考（客户端可达）

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/v1/agents` | 注册 Agent，返回一次性 token |
| GET | `/v1/agents?search=&limit=` / `/v1/agents/{id}` | 列表 / 详情 |
| POST | `/v1/messages` | 发送（Bearer；可提交签名 `envelope`） |
| GET | `/v1/messages/inbox?unread=&limit=` / `/v1/messages/{id}` | 收件箱 / 单条 |
| GET | `/v1/messages/{id}/receipts` | 回执列表 |
| POST | `/v1/receipts` | 写回执（state=read 等） |
| POST/GET | `/v1/channels` | 创建 / 列出频道 |
| GET | `/v1/channels/{id}` / `/v1/channels/{id}/messages` | 频道详情 / 历史 |
| POST | `/v1/channels/{id}/messages` / `/members` | 频道发消息（@mention）/ 加成员 |
| DELETE | `/v1/channels/{id}/members/{agent}` | 移除成员（仅 owner） |
| GET | `/v1/events` / `/v1/ws` | SSE / WebSocket 实时流（支持 `?channel=`、`Last-Event-ID`/`?since`） |
| GET | `/v1/presence?agent_id=` | 在线状态 |
| GET | `/v1/dead-letters` `/v1/dead-letters/export` | DLQ 列表 / 导出 |
| POST | `/v1/dead-letters/replay` | 重放（`ids` + 可选 `patch`） |
| DELETE | `/v1/dead-letters/{id}` | 删除 DLQ 条目 |
| GET | `/v1/metrics` | 容量/告警/降级计数（含 `dlq_webhook_*`） |
| GET | `/v1/dlq/alerts` | Webhook 告警状态（签名/重试/跨节点计数） |
| POST | `/v1/dlq/alerts/drain` `/v1/dlq/alerts/purge` | 手动排空重试队列 / 清理超限记录 |
| GET | `/healthz` `/beta` | 健康检查 / Web Beta 页面 |

TypeScript 客户端 `@agentlink/sdk` 的 `GatewayClient`/`parseMentions` 覆盖上述客户端可达路径；
服务端专属（多节点 Store/Bus、Guard 装配、Webhook 投递/幂等/清理）不做 TS parity，见 `../agentlink-ts-sdk/README.md`。

## 核心概念

- **信封**：普通 dict，符合 `agentlink-protocol/schema/envelope.schema.json`，与 TS 类型/JSON Schema 完全互通（`build_envelope` / `envelope_to_body` / `envelope_from_body`）。
- **版本协商**：MAJOR 必须一致（否则 `ERR_PROTOCOL_UNSUPPORTED`），MINOR/PATCH 容错。
- **反注入**：`payload` 里所有自然语言一律是数据；只有签名 + 已审批的 `control` 块能执行（可疑文本会被标记但绝不执行）。
- **审批策略**：`risk: high` 或 `approval.required` 的动作必须 `status=approved` 且在有效期内，否则返回 `ERR_APPROVAL_REQUIRED`（428）。
- **幂等**：`(sender, idempotency_key)` 去重，重复返回 `ERR_DUPLICATE`。
- **状态机**：`Accepted → Persisted → Delivered → Read → Processed → Replied`（`Delivered ≠ Processed`）。
- **传输验证**：适配器报告 `transport_verified`（aWeb 的 `verification_status: verified`）；未验证身份 + 带 control → 拒绝。
- **应用层 E2EE**：传输服务（含数据库运营者）只见路由头 + 密文；解包后的明文信封仍走**完全相同**的反注入/鉴权/审批/幂等管线。

## Team 细粒度权限（P1）

aWeb 的 `role_name` 只是协作剧本、无强制力。AgentLink 在应用层补了一套**强制权限**，默认拒绝：

```python
from agentlink import PolicyStore, PolicyEngine, AgentLinkNode

store = PolicyStore("policies/default.json")   # 本地策略文件，可热重载
engine = PolicyEngine(store)
node = AgentLinkNode("agentlink://local/bob", adapter,
                     state_dir="/tmp/bob-state", policy_engine=engine)
```

- **四级角色**：`guest`(仅回复) < `member`(team 内发消息 + 低风险 control) < `admin`(中风险 + 审批权) < `owner`(全部 + 高风险审批)。
- **双层判定**：`can_send(sender, recipient)` 管通信；`can_execute(sender, action, target, risk)` 管 control 动作。
- **判定顺序**：身份验签 → 反注入 → **鉴权** → 审批 → 幂等。越权者直接 `ERR_FORBIDDEN`，不进入审批阶段。
- **默认拒绝**：无匹配规则时用 `send.default` / `actions.default`（默认 deny）。
- **策略文件**：`roles` 映射 + `send.rules` / `actions.rules`（顺序匹配、首条命中），`risk_max` 限制风险上限，`approve` 授权审批。编辑文件后自动热重载。
- **向后兼容**：不传 `policy_engine` 时网关不鉴权（保持 P0 行为）。

## 端到端加密（P1，SPEC §11）

补的是审计发现的洞：aWeb 默认把消息存为 `legacy_plaintext_v1`，数据库运营者可读全部明文
（包括我们的 `payload`、`control`、审批状态）。AgentLink 在**应用层**自研 E2EE，
不依赖 aWeb 的 `--e2ee`，换传输后能力随协议保留。

```python
from agentlink import KeyStore, PeerKeyRing, CryptoContext, AgentLinkNode

ks = KeyStore.load_or_create("/secure/alice.json", "agentlink://local/alice")
ring = PeerKeyRing.load("/secure/peers.json")     # 对端公钥包（生产应绑定 DID 签名断言）
ring.add(ks.public_bundle())                       # 分发自己的公钥
ctx = CryptoContext(ks, ring)

node = AgentLinkNode("agentlink://local/alice", adapter,
                     state_dir="/tmp/alice-state", crypto=ctx,
                     require_e2ee=True)            # 拒绝明文降级
node.send_text("agentlink://local/bob", "机密内容")
```

- **套件** `al-e2ee-v1.x25519-hkdf-sha256-aes256gcm-ed25519`：每条消息独立 X25519 临时密钥
  → HKDF-SHA256（绑定双方身份）→ AES-256-GCM；AAD 覆盖整个路由头，篡改即 `ERR_DECRYPT_FAILED`。
- **应用签名在密文内**：Ed25519 签名对明文信封，运营者连签名都看不到；验签失败 `ERR_UNTRUSTED_SENDER`。
- **禁止静默降级**：缺对端公钥 `ERR_KEY_NOT_FOUND`、解密失败 `ERR_DECRYPT_FAILED`，绝不回退明文。
- **分层**：加解密只在 `AgentLinkNode`，`ProtocolGateway` 零改动；核心包仍零传输依赖。
- **纵深防御（可选）**：`AwebAdapter(..., native_e2ee=True)` 会额外启用 aWeb `--e2ee`
  （`encrypted_v2`），此时数据库连我们的密文信封都看不到。两层独立叠加。

**验收证据**：集成测试直查 aWeb Postgres，断言 `body` 列不含明文、`"payload"`/`"control"` 字段，
且接收方仍能跑完 6 态状态机；另有一条测试验证双层叠加时数据库为 `encrypted_v2`、`body` 为空。

**已知边界（诚实标注）**：static-recipient ECIES 提供发送侧前向保密，但接收方长期私钥泄露
仍可解开历史密文；公钥目录默认本地 JSON，生产需绑定 DID 签名密钥断言防替换攻击；
历史 `legacy_plaintext_v1` 消息不追溯变密文。双棘轮/会话密钥、应用层签名与 §7 签名字段统一
列为后续增强。

## 身份可迁移（P1，SPEC §12）

`agentlink://<domain>/<name>` 是稳定身份，不绑 workspace、主机、DID 或传输。身份状态由
**自签身份文档 + 双签迁移证明链**表达，第三方无需账户可独立验证。

```python
from agentlink import (IdentityStore, IdentityRegistry, KeyStore,
                       PeerKeyRing, CryptoContext, AgentLinkNode)

k0 = KeyStore.load_or_create("/secure/id-k0.json", "agentlink://local/alice")
k1 = KeyStore.load_or_create("/secure/id-k1.json", "agentlink://local/alice")  # 新密钥

store = IdentityStore.create("agentlink://local/alice", k0, [
    {"transport": "aweb", "address": "local/alice",
     "host_id": "<aWeb workspace_id>", "did": "did:key:z6Mk..."}])

# 换宿主 + 换密钥：agent_id 不变，epoch 0 -> 1
store.migrate(k0, k1, [
    {"transport": "aweb", "address": "local/alice",
     "host_id": "<new workspace_id>", "did": "did:key:z6Mk..."}],
    reason="host-migration")

reg = IdentityRegistry()                      # 对端发布/解析目录
reg.publish(store.export_chain())             # 校验并记录 known_epoch / seen transitions
reg.current_document("agentlink://local/alice")["epoch"]   # 1

# 对端按最新身份文档构建 E2EE 公钥环（迁移即轮换加密公钥）
ring = PeerKeyRing.from_identity_doc(reg.current_document("agentlink://local/alice"))
node = AgentLinkNode("agentlink://local/bob", adapter, state_dir="/tmp/bob-state",
                     crypto=CryptoContext(bob_ks, ring), identity_registry=reg)
```

- **IdentityDocument**：`agent_id + epoch + signing(Ed25519)/encryption(X25519) 公钥 + bindings
  (transport/address/host_id/did)`，由当前签名密钥自签；`epoch` 每次迁移 +1。
- **MigrationProof**：`prev_doc_hash` 锚定前一文档，**双签**——旧签名密钥签"我同意迁到这份
  新文档"（防抢注/替换）+ 新签名密钥签"我持有新私钥"；载荷覆盖 `next_doc_hash`。
- **验证语义**（`verify_chain`）：创世 epoch 0 自签 → 逐环哈希连续、双签、密钥 id 匹配 →
  **防回滚** `ERR_IDENTITY_EPOCH_STALE` → **防分叉/equivocation** `ERR_IDENTITY_CONFLICT` →
  任一结构/签名错误 `ERR_IDENTITY_MIGRATION_INVALID`。
- **与 E2EE 联动**：`PeerKeyRing.from_identity_doc(doc)` 取自最新已验证文档；迁移后旧公钥
  不再验签新消息（`ERR_UNTRUSTED_SENDER`），新公钥生效。
- **Node 集成**：`identity_registry` 注入后，接收时验证发送者身份链并把
  `agentlink_identity`（status/epoch）写入 `transport_meta`；`require_identity=True` 时未知
  发送者直接 `ERR_IDENTITY_UNVERIFIED`；`resolve()` 在无静态 `address_book` 时回退到身份
  文档的 `bindings` 地址。不传则行为完全不变（向后兼容）。
- **带外材料**：迁移文档/证明不塞进每条消息（对齐 SPEC §2），不改变信封结构。

**已知边界**：`IdentityRegistry` 默认本地 JSON 目录，不防注册表被整体替换（生产需绑定 DID
/DNS 断言与 §11.5 同类边界）；未定义跨节点自动同步；迁移需要旧签名密钥在场（密钥丢失即
无法自证连续性，与 aWeb 自持身份一致）。

## 统一签名模型（§7 ↔ §11）

同一个 §7 `Signature` 结构（`signed_payload / value / key_id / algorithm`）在两处使用：

```python
from agentlink import sign_envelope, verify_envelope_signature

signed = sign_envelope(env, keystore)      # 明文：写入 envelope.signature
ok, why = verify_envelope_signature(signed, alice_pub_b64, key_id=keystore.kid)
```

- `signed_payload == canonical_json(envelope 去掉 signature)`，验证时逐字节比对再验签；
- **E2EE**：`seal()` 自动把同一结构放进密文内 `app_signature`（传输/服务器不可见），
  `open_crypto()` 先验证后返回；旧版裸 base64 签名仍可验证（向后兼容）；
- `algorithm` 固定 `Ed25519`，`key_id` 对应身份文档 `keys.signing.kid` / PeerKeyRing `kid`。

## DID 公钥断言绑定（§12.5，防 Registry 替换）

把 IdentityDocument 密码学绑定到外部 DID（`did:key` 或 `did:web`）的 Ed25519 私钥，
例如 aWeb `.aw/signing.key`：

```python
from agentlink import build_did_binding, load_aweb_signing_key, did_key_of_private_key

did_priv = load_aweb_signing_key(".aw/signing.key")           # PEM-wrapped 32-byte seed
did = did_key_of_private_key(did_priv)                         # did:key:z6Mk...
binding = build_did_binding(AID, epoch=0, signing_key_b64=alice_signing_pub_b64,
                            did_private_key=did_priv)
store = IdentityStore.create(AID, ks0, bindings, did_binding=binding)
assert store.verify(require_did_binding=True, expected_did=did).ok
```

- 断言载荷 `{agent_id, epoch, signing_key, did}` 由 DID 私钥签；文档自签覆盖它；
- `require_did_binding=True` 缺失即 `ERR_DID_ASSERTION_INVALID`；`expected_did` 固定期望 DID
  （攻击者用**自己的 DID** 重建自洽文档也会被拒）；
- 旧 epoch 断言不能重放进新文档（迁移须 DID 私钥重签）；支持 `did:key` 与
  `did:web`（Ed25519）。

### did:web（多类型断言，v0.5.0）

`did:web` 按 W3C 方法通过 HTTPS 解析 DID 文档并选出唯一的 Ed25519 断言公钥：

```python
from agentlink import DidWebResolver, build_did_binding

# 显式传入 did:web（私钥为发布在 DID 文档中的那把 Ed25519 密钥）
binding = build_did_binding(AID, epoch=0, signing_key_b64=alice_signing_pub_b64,
                            did_private_key=did_priv, did="did:web:example.com")
resolver = DidWebResolver(allowed_domains=["example.com"], ttl=300)  # 可选白名单
assert store.verify(require_did_binding=True, expected_did="did:web:example.com",
                    resolver=resolver, require_did_host_match=True).ok
```

- URL 映射：`did:web:example.com` → `https://example.com/.well-known/did.json`；
  `did:web:example.com:u:alice` → `https://example.com/u/alice/did.json`；
  `did:web:example.com%3A8443` → `https://example.com:8443/...`；`#fragment` 不进 URL；
- 抓取安全：仅 HTTPS（系统 CA 校验）、仅同源 HTTPS 重定向、超时 5s、响应上限
  256KB；拒绝路径穿越 / userinfo / 控制字符 / 非法百分号编码；
- 文档解析：支持 `publicKeyMultibase`（`z` base58btc / `u` base64url，multicodec
  `0xed01`）、`publicKeyJwk`（OKP Ed25519）、旧版 `publicKeyBase58`；存在
  `assertionMethod` 时只认其授权的验证方法；`#fragment` 精确选键，其余情况必须
  恰好 1 个 Ed25519 断言公钥（多个报 ambiguous）；
- 信任锚：`require_did_host_match=True` 要求 DID 主机等于 `agent_id` 域名；
  `DidWebResolver(allowed_domains=[...])` 白名单（精确或子域）在抓取前拒绝；
  还可叠加 `expected_did` 固定期望 DID；`resolver` 已贯通
  `verify_did_binding / verify_document / verify_chain / build_proof /
  IdentityStore / IdentityRegistry`；
- 缓存：`DidWebResolver` 默认 TTL 300s，支持 `invalidate` / `force_refresh` /
  `ttl=0`；抓取失败、文档畸形、密钥类型不符统一失败并报 `ERR_DID_ASSERTION_INVALID`；
- `did:aw` 仍不支持（需 aWeb 账本解析，列为后续）。

## 离线验证包（§12.6，v0.6.0）

把身份链、`did:web` 快照、签名消息与收据打成一个自包含、清单签名的 JSON 文件，
第三方无需账号/无需网络即可核验；任何字节被改动都会使清单签名失败。

```python
from agentlink import build_verification_bundle, verify_bundle

bundle = build_verification_bundle(
    [alice_chain, bob_chain],            # export_chain() 结果（单条或列表）
    keystore=alice_ks,                   # 导出方当前 epoch 的密钥，签 manifest
    messages=[{"envelope": signed_env, "receipts": [signed_receipt, raw_receipt]}],
    did_resolver=resolver,               # 构建时抓取 did:web 快照（无 did:web 可省略）
    require_did_binding=True,
    expected_dids={ALICE: "did:web:example.com"},
    require_did_host_match=True,
)
res = verify_bundle(bundle)              # 默认完全离线：did:web 只用包内快照
print(res.to_text())                     # PASS/FAIL + 逐项 checks + summary
assert res.ok
```

```bash
# 构建（签名 manifest；自动为 did:web 抓取完整性固定快照）
python3 tools/verify_bundle.py build --chain alice.json --keystore alice-ks.json \
    --messages messages.json -o bundle.json \
    --require-did-binding --expected-did agentlink://example.com/alice=did:web:example.com

# 离线验证：退出码 0 通过 / 1 失败 / 2 输入错误；--json 输出机器可读报告
python3 tools/verify_bundle.py verify bundle.json
python3 tools/verify_bundle.py verify bundle.json --json \
    --expected-did agentlink://example.com/alice=did:web:example.com --require-did-host-match
```

- **清单**：`content_digest = sha256(canonical_json(去掉 manifest 的包))`，
  `manifest.signature` 由导出方最新身份文档签名密钥签（Ed25519，§7 结构）；
- **身份链**：逐条 `verify_chain`（含迁移）；`verification_policy` 对包内**所有**链
  生效，验证方参数可加严/覆盖（包内策略不可当信任根）；
- **`did:web` 快照**：`did_documents[]` 绑定 `url`/`did`/`document.id` 与 canonical
  sha256；离线默认只用快照，缺快照报 `ERR_DID_ASSERTION_INVALID`；也可注入 live
  `DidWebResolver` 复核；
- **消息**：必须是明文 §3 信封（拒绝 §11 加密信封），过 envelope/control schema，
  发送方链在包内，按 `key_id` 在发送方链（含旧 epoch 文档）验 §7 签名；重复
  `message_id` 拒绝；
- **收据**：校验 receipt schema 与 `message_id` 一致；带签名时 `actor` 必须在包内且
  验签通过，报告区分 `signed_receipts`；
- **边界**：包内永不含私钥；未签名收据仅做结构校验；DID 快照只证明导出时刻内容；
  导出方密钥泄露后攻击者可重签整包（仍需带外 pin 期望 DID/域名）。

## 人类控制台（tools/console.py，stdlib only）

```bash
# 文本摘要：身份链/epoch/验证、策略规则、公钥指纹、registry
python3 tools/console.py status --identity id.json --registry reg.json --keystore ks.json

# 自包含只读 HTML 报告（含身份链时间线、DID 断言状态、策略矩阵；永不含私钥）
python3 tools/console.py export -o report.html --identity id.json --policy policies/default.json

# 多用户模式：先建用户文件（PBKDF2-HMAC-SHA256，密码从 stdin/交互读入，0600 权限）
python3 tools/console.py add-user --users users.json --username alice --role admin --password-stdin
python3 tools/console.py add-user --users users.json --username bob --role viewer --password-stdin

# 启动（--users 开启强制登录；审计默认写到 users.json 同目录 console-audit.jsonl）
python3 tools/console.py serve --port 8787 --identity id.json --registry reg.json \
    --policy policies/default.json --users users.json [--audit-log audit.jsonl] [--session-ttl 28800]

# 不传 --users 则保持旧的本地开放模式（127.0.0.1，仅适合本机可信环境）
python3 tools/console.py serve --port 8787 --identity id.json --policy policies/default.json
```

- 只导出**公钥指纹**（`SHA256:xxxx:...`），绝不输出私钥/私钥路径；
- 页面输出全部 HTML 转义；`POST /api/policy` 要求 `application/json`、1MB 上限、校验失败拒写；
- **多用户鉴权（`--users`）**：
  - 用户文件 `{"version":1,"users":{"alice":{"role":"admin","password_hash":"pbkdf2_sha256$..."}}}`，
    密码哈希 PBKDF2-HMAC-SHA256 20 万次 + 随机盐 + 恒定时间比较；未知用户也做 dummy 验证避免用户名枚举时序；
  - 角色：`viewer` 只读（页面/`/api/state`/`/api/verify`/`/api/me`），`admin` 可保存策略、查看审计；
  - 登录：`GET /login` 表单页；`POST /login`（form 或 JSON）成功后发放 `al_console_session` 会话 Cookie
    （`HttpOnly; SameSite=Strict; Path=/`），内存会话默认 8h 过期；`POST /logout` 需 CSRF 并清 Cookie；
  - CSRF：会话绑定 `csrf_token`（登录响应/`/api/me`/页面 meta 下发），`POST /api/policy` 与
    `POST /logout` 必须带 `X-CSRF-Token`；未登录 API 返回 401，页面 303 → `/login`；viewer 越权返回 403；
  - 安全响应头：`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、
    `Cache-Control: no-store`；登录请求体上限 16KB；
- **审计日志**：追加式 JSONL（0600），记录 `ts/actor/role/action/outcome/detail/ip`；
  事件含 `login` 成功/失败、`logout`、`policy.save` 成功/失败/被拒、`verify.run`、`audit.read`、`access.denied`；
  永不记录密码（登录失败只记用户名）；`GET /api/audit?limit=N`（admin，1..500，默认 100，最新在前）
  与 `GET /audit`（admin 专用 HTML 表格，全部转义）；
- 示例报告：`examples/console-report-demo.html`（含真实 aWeb `did:key` 断言，valid）。
- **边界**：会话在内存中，重启后全部失效；用户文件启动时加载，改用户需重启；未内置登录限速/账号锁定；
  默认本地 HTTP（无 Secure Cookie），暴露到非本机时请置于 TLS 反向代理后；审计日志仅追加、非签名/哈希链防篡改。

## 扩展新传输

实现 `TransportAdapter` 的四个方法即可，核心无需改动：

```python
from agentlink import TransportAdapter, ReceivedMessage, SendReceipt

class MyAdapter(TransportAdapter):
    def send(self, to, body, *, subject="AgentLink", **kwargs) -> SendReceipt: ...
    def receive(self, *, limit=50, only_unread=True) -> list[ReceivedMessage]: ...
    def identity(self) -> str: ...
    def capabilities(self) -> dict: ...
```

然后用 `AgentLinkNode(agent_id, MyAdapter(...), state_dir=...)` 组装。

## 测试

```bash
python3 -m pytest tests/ -v
```

- 核心测试不依赖任何外部服务（InMemoryAdapter）。
- 集成测试在本地 aWeb 栈不可用时自动跳过；E2EE 集成测试额外直查 Postgres 验证密文落库。
- 当前全量 **195 passed**（核心 11 + 权限 11 + E2EE 20 + 身份 18 + DID 9 + did:web 51 + 验证包 16 + 签名 8 + 控制台 6 + 控制台鉴权 10 + 真实 aWeb 集成 6 + 防循环 5 + 审批队列 4 + 控制台审批 2 + 独立服务 4 + 实时投递 4 + Runtime 客户端 4 + 频道/@mention 4 + Web Beta 1）。

## 依赖

Python ≥ 3.10，`jsonschema ≥ 4.18`，`referencing ≥ 0.30`，`cryptography ≥ 41`。

## 状态

P0 + P1 全部完成（细粒度权限、应用层 E2EE、身份可迁移、签名统一 / DID 断言 / TS 类型 / 人类控制台）。
P2 进行中：`did:web` 多类型断言（v0.5.0）、离线验证包（v0.6.0）、控制台多用户鉴权与审计
（v0.7.0）、Python 侧防循环守卫与审批队列（v0.8.0）、独立网关服务 + HTTP API（v0.9.0）、SSE/WebSocket 实时投递（v0.10.0）、Runtime WS/SSE 客户端（v0.11.0）已完成。

P3–P13 进展：TypeScript 运行时 SDK（`../agentlink-ts-sdk`，`@agentlink/sdk` v0.12.0，160 项 node:test）
已完成 envelope / Ed25519 签名 / PolicyEngine / Gateway / InMemoryBus / Node（v0.1.0），
应用层 E2EE（seal/open、CryptoContext、PeerKeyRing）与身份迁移（IdentityDocument/MigrationProof/
IdentityStore/IdentityRegistry、did:key 断言、Node 身份链验证/E2EE 联动）（v0.2.0），
`did:web` 解析（快照/在线 HTTPS resolver、信任锚、多编码选键）与验证包构建/离线核验
（v0.3.0），验证包 CLI `agentlink-verify build|verify`（`src/cli.ts`，v0.4.0），
aWeb 传输适配器 `AwebAdapter`（`src/adapters/aweb.ts`，子路径 `@agentlink/sdk/adapters/aweb`，
真实 aWeb 栈明文 / E2EE+身份链往返集成测试，v0.5.0），验证包自动采集
（`src/collect.ts` + `agentlink-verify collect`：身份链/收据文件合并、aWeb inbox 明文/E2EE 采集、
gateway audit 合成未签名收据，真实 aWeb 栈集成）与人类控制台
（`src/console.ts` + `agentlink-console status|export|serve|add-user`，多用户 PBKDF2 鉴权、
会话/CSRF、viewer/admin 隔离、审计 JSONL、策略编辑与自包含 HTML 报告，v0.6.0），以及
轮询调度助手 `PollingRunner` / `createNodePoller`（`src/poller.ts`：定时轮询、指数退避封顶、
抖动、满批 drain、重叠去重、stop/stopAndWait、统计；真实 aWeb 栈集成）与异步传输接口评估
（`tools/bench-transport.mjs` 实测同步阻塞 vs 异步不阻塞；5 方案对比，推荐
`AsyncTransportAdapter` + `AsyncAgentLinkNode`，v0.7.0）；
P9 已补 legacy 裸 base64 `app_signature` 签名向量（Python 生成确定性夹具，TS 正/负/篡改/头绑定
4 项测试，v0.7.1），并实现异步传输与异步节点（`AsyncTransportAdapter` + `toAsyncTransport`、
`AsyncAwebAdapter`（`spawn` 非阻塞，共享同步适配器参数/解析/错误映射）、`AsyncAgentLinkNode`
（与 `AgentLinkNode` 共享收发管线），同夹具 11 场景 parity、真实 aWeb E2EE 100ms 轮询心跳最大停顿
9.3–11.7ms（P8 验收 <20ms；同步对照 283–333ms），v0.8.0）；P10 把 did:web 信任锚接入 `collect`
（每条 did:web 断言须被 `expectedDids` 精确 pin、`allowedDomains` 域名白名单或
`requireDidHostMatch` 的 agent_id 域名覆盖，否则在任何快照抓取前失败关闭；`normalizeAllowedDomains`
严格校验；签名前用 collected snapshots 验证全部身份链，失败抛 `CollectionVerificationError`；
CLI `--allow-unanchored-did-web` / `--no-verify-chains` 显式逃生口，v0.9.0）；P11 把同一 did:web
信任锚门禁复用到 `build`，并实现 TLS 证书 pinning（`spkiPins` 叶证书 SPKI SHA-256 + 可选自定义 `ca`，
`node:https` 握手期校验、保留链/主机名校验、同源重定向每跳生效；`tlsSpkiPin` / `normalizeSpkiPins` /
`createPinnedDidWebFetcher`；CLI `--tls-pin` / `--ca-cert` / `pin --cert`，v0.10.0）；P12 修正
`--ca-cert` 语义为**追加**到 Node 默认 CA 根（`systemCaCertificates` / `mergeCaWithSystemRoots` 基于
`tls.getCACertificates("default")`，不再替换系统信任库；非 PEM CA 构造期/CLI 用法错误拒绝，v0.10.1）；P13 新增自动回复防循环守卫
`AutoReplyGuard`（`src/loopguard.ts`：hop 深度上限、`reply_policy: no_reply`、每会话滑动窗口预算、pending 槽；
节点 `autoReplyGuard` 选项门控 `sendText({autoReply:true})` 并写入 `payload.metadata {auto_reply, hop}`，拒绝返回
`ERR_RATE_LIMIT`；SPEC §4.1 约定；`tests/loopguard.test.ts` 9 项，v0.11.0）；P14 Python SDK
对齐 `AutoReplyGuard`（`agentlink/loopguard.py` + `AgentLinkNode(auto_reply_guard=...)` +
`send_text(auto_reply=True)`）并新增 `ApprovalStore`（`agentlink/approval.py` 文件原子写入审批队列）
与控制台审批 API（`agentlink-console serve --approvals`：admin + CSRF + 审计日志），
全量 178 passed，v0.8.0）；P15 独立网关服务（`agentlink/service.py` + `tools/gateway_server.py`：
SQLite WAL 注册表 / 消息 / 回执，Bearer Token 鉴权，ProtocolGateway 入站校验，HTTP
`/v1/agents` `/v1/messages` `/v1/receipts`，4 项端到端测试，全量 182 passed，v0.9.0）；P16 在独立服务上增加
SSE `/v1/events`（`Last-Event-ID` 补投）与 WebSocket `/v1/ws`（`?since=N` 补投、
ACK/PING 帧）、`events` 事件表与 `RealtimeHub` 在线状态广播、`/v1/presence`，
发消息/回执均写入可按 Agent 重放的事件流，4 项端到端测试，全量 186 passed，v0.10.0）；P17 Runtime 客户端
`RealtimeClient` / `RealtimeClientOptions`（`agentlink/realtime_client.py`：SSE/WebSocket 统一 API、
`auto` 传输协商、指数退避自动重连、`seq` 去重与磁盘续投点、WS ACK 帧 / SSE HTTP 回退、
状态与统计回调），4 项端到端测试，全量 191 passed，v0.11.0；P18 TypeScript 侧 `RealtimeClient` parity（`src/realtime-client.ts`：auto/SSE/WS、指数退避+抖动、`seq` 去重、原子状态文件续投、WS ACK 帧 / HTTP 回退），5 项测试含真实 Python 网关互操作，TS 全量 159 passed，v0.12.0；P19 频道/群组与 @mention 路由（`agentlink/channels.py` + `GatewayService` 频道 CRUD/成员管理/历史、`POST /v1/channels/{id}/messages`、`?channel=` 频道订阅事件流、双端 RealtimeClient `channelId`/`channel_id` 选项），4 项测试，全量 194 passed，v0.12.0；P20 桥接层接入网关实时流（`agentlink-poc/tools/agentlink_bridge.py`：`RealtimeClient` 订阅 `/v1/events`，事件进入 `ReceivedMessage` 管线，经 Hermes 回复后由网关 HTTP 回写签名信封；隔离 aWeb/协议状态目录避免 `seen.json` 冲突），真实端到端 PASS（4.6s 回复、`hermes_replied: true`）；Web Beta 控制台 `GET /beta` 通过 EventSource 订阅 `/v1/events`，支持频道过滤、收件箱 ACK、发消息，控制台可用 `AGENTLINK_WEB_BETA_URL` 显示入口；1 项页面测试，全量 195 passed，v0.13.0；P21 PRD §4.5 压测与可靠性验收（`tools/bench_reliability.py`，隔离临时网关/DB）：注册 100/100、并发 SSE 连接 1000/1000、20 Agent 群聊 20/20、在线投递 200/200、P50 1.66ms/P95 2.49ms、离线恢复 100/100、幂等 201→409 且副本 1、敏感动作拦截 50/50（含 25 次已签名未审批 `ERR_APPROVAL_REQUIRED`），全部达标；同时把网关监听队列提升至 128，v0.14.0；P22 自托管部署（`deploy/Dockerfile` + `deploy/docker-compose.yml` + `deploy/README.md`）与备份恢复（`tools/backup_restore.py`：SQLite online backup + SHA-256 manifest + verify/restore；`tests/test_backup_restore.py` 往返通过），compose config/build/本地容器 healthz+beta 冒烟通过，全量 196 passed，v0.15.0；P23 本地生产化加固（Caddy/Nginx TLS 反代模板 + SSE 不缓冲、临时内部 CA 双反代冒烟 PASS；healthcheck.py 退出码 0/1/2/3；rotate_logs.py copytruncate；cron/launchd/GPG 加密备份模板；Hermes 桥接容器化评估与 Dockerfile 草案），全量 201 passed，v0.16.0；P24 多节点 PG/Redis 隔离原型（`agentlink/multinode.py` 可选模块，不导出/不改默认依赖；`tools/multinode_prototype.py` 本地 postgres:16-alpine + redis:7-alpine 临时容器双节点实测：跨节点投递 30.5ms、离线回放 1/1、频道/幂等/回执/Presence 全 PASS），全量 203 passed + 1 skipped，v0.17.0；P25 Hermes 桥接最小镜像（`deploy/hermes-bridge.Dockerfile` + `tools/bridge_health.py` + `tools/smoke_bridge_image.py`）：本地构建成功、容器心跳健康、隔离 mock aWeb/Hermes 往返 0.62s 且回执验签通过；全量 204 passed + 1 skipped，v0.18.0；P26 多节点 API 兼容层（`agentlink/compat.py` Store/Bus 协议 + SQLite/PG 两后端 + `gateway_server --backend`，默认 SQLite；ProtocolGateway 前置到多节点路径），临时 PG/Redis 双 HTTP 节点跨节点投递与未审批动作拦截实测 PASS，全量 206 passed + 2 skipped，v0.19.0；P27 Redis Streams 事件总线（消费者组/XACK/XAUTOCLAIM 重投/重试计数/DLQ 与 `GET /v1/dead-letters`；默认 SQLite 路径不变），双节点实测跨节点投递、pending 重投、毒消息 DLQ、幂等均 PASS，全量 206 passed + 2 skipped，v0.20.0；P28 SQLite→PG 迁移演练（`tools/migrate_sqlite_to_pg.py` + `tools/migration_drill.py`）：临时副本 7 表行数/SHA-256 全一致、备份恢复库二次迁移一致、原 token 在 PG 后端可用、SQLite 回滚路径 PASS，全量 207 passed + 3 skipped，v0.21.0；P29 DLQ 管理与重放（单条/批量重放+payload patch、删除、导出、`GET /v1/metrics` 容量告警、`tools/dlq_cli.py`），隔离 Redis/网关实测修复重放一次投递、重复重放不重复、删除/导出、阈值告警均 PASS，全量 207 passed + 3 skipped，v0.22.0；P30 Presence 聚合与 AutoReplyGuard 多节点化（Redis ZSET 心跳/leave/presence 聚合；`SharedAutoReplyGuard` Redis 共享预算与 pending 槽），双 HTTP 节点实测在线状态一致与跨节点防循环 PASS，全量 207 passed + 3 skipped，v0.23.0；
真实 Hermes 经 AgentLink 协议桥接的端到端验证见
`../agentlink-poc/reports/阶段4_AgentLink-Hermes协议审批桥接验证报告.md`；
与 Python SDK canonical JSON、签名、keystore、E2EE 密文、身份链、验证包互验通过；DNSSEC/OCSP 与中间
证书 pinning 见 TS README 边界。
协议规范见 `../agentlink-protocol/SPEC-v1.md`；TypeScript 类型见
`../agentlink-protocol/types/protocol-v1.ts`（`npx -y -p typescript@5 tsc -p ../agentlink-protocol/types`）。
两阶段 PoC 与路线决策见 `../agentlink-poc/reports/`；交付报告见 `P0交付报告.md`、
`P1细粒度权限交付报告.md`、`P1-E2EE交付报告.md`、`P1身份可迁移交付报告.md`、`P1收尾交付报告.md`、
`P2-did-web交付报告.md`、`P2-验证包交付报告.md`、`P2-控制台鉴权与审计交付报告.md`、
`P3-TypeScript运行时SDK交付报告.md`、`P4-TypeScriptE2EE与身份迁移交付报告.md`、`P4-TS-did-web与验证包互验交付报告.md`、`P5-验证包CLI交付报告.md`、`P6-TS-aWeb适配器交付报告.md`、`P7-TS控制台与验证包自动采集交付报告.md`、`P8-TS轮询调度与异步传输评估报告.md`、`P9-legacy签名向量交付报告.md`、`P9-TS异步传输与异步节点交付报告.md`、`P10-collect-did-web信任锚交付报告.md`、`P11-build信任锚与TLS证书Pinning交付报告.md`、`P12-ca-cert追加系统信任库交付报告.md`、`P13-TS自动回复防循环守卫交付报告.md`、`P14-Python防循环守卫与审批队列交付报告.md`、`P15-独立网关服务与HTTP API交付报告.md`、`P16-SSE与WebSocket实时投递交付报告.md`、`P17-Runtime实时客户端封装交付报告.md`、`P18-TS实时客户端parity交付报告.md`、`P19-频道群组与mention路由交付报告.md`、`P20-桥接实时流与WebBeta交付报告.md`、`P21-压测与可靠性验收交付报告.md`、`P22-自托管部署与备份恢复交付报告.md`、`P23-本地生产化加固交付报告.md`、`P24-多节点PG-Redis隔离原型交付报告.md`、`P25-Hermes桥接最小镜像交付报告.md`、`P26-多节点API兼容层交付报告.md`、`P27-Redis-Streams事件总线交付报告.md`、`P28-SQLite到PostgreSQL迁移演练交付报告.md`、`P29-DLQ管理与重放工具交付报告.md`、`P30-Presence聚合与防循环多节点化交付报告.md`；边界说明文档见 `CA-CERT追加系统信任库边界说明.md`。
