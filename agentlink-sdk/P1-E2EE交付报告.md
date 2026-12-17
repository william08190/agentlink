# P1 交付报告：应用层 E2EE（补「服务器运营者可读取明文」）

**日期**：2026-12-16  **结论**：PASS，47/47 测试全过  **SDK 版本**：0.2.0

---

## 1. 要补的洞

`01_竞品核实与技术审计报告.md` 指出 aWeb 安全模型的两个硬伤之一：
**server operator 可读取 team 内所有明文消息**。本次直查本地 aWeb Postgres 坐实了这一点——
P0/P1 阶段所有消息在数据库中都是 `legacy_plaintext_v1`，`body` 列存着完整 AgentLink
信封 JSON 明文（`payload`、`control`、审批状态、应用签名一览无余）。

**关键探查发现**：aWeb 原生就有成熟的 E2EE（`--e2ee` → `encrypted_v2`，suite
`aweb-e2ee-v2.x25519-hkdf-sha256-aes256gcm-ed25519`，带 no-silent-downgrade 策略），实测可用。
但直接躺平复用有两个问题：

1. 与已定的**混合路线**冲突——E2EE 属协议核心能力，绑死 aWeb 后换传输就丢失；
2. aWeb 文档明确区分 `self-custodial` 与 `hosted_custodial`，后者"运营者仍可通过 hosted
   recipient wrap 解密"且"不得称为 E2E"。护城河不能建立在这个边界上。

**决策**：应用层自研 E2EE（自主、可迁移）为主；aWeb 原生 `--e2ee` 降级为**可叠加的纵深防御选项**。

## 2. 设计

**密文信封 `al-e2ee-v1`**（SPEC 新增 §11，原 §11 顺延为 §12）：

| 层 | 内容 |
|---|---|
| 明文路由头 | `protocol / crypto / from / to / kid / ephemeral_pub / nonce / suite` |
| 密文 | `ciphertext` = AES-256-GCM(`{envelope, app_signature}`)，AAD = 上述路由头规范化 JSON |

- **每条消息独立 X25519 临时密钥** → ECDH → HKDF-SHA256（salt 绑定临时公钥+接收方公钥，
  info 绑定双方身份）→ AES-256-GCM。发送侧前向保密。
- **Ed25519 应用签名置于密文内**：运营者连签名都看不到；验签失败 `ERR_UNTRUSTED_SENDER`。
- **AAD 覆盖整个路由头**：任何 `from`/`to`/`nonce`/`ephemeral_pub`/`suite` 篡改都会导致
  `ERR_DECRYPT_FAILED`。
- **禁止静默降级**：缺对端公钥 `ERR_KEY_NOT_FOUND`、缺私钥/解密失败一律失败，绝不回退明文。

**分层（延续 P0 原则）**：

```
发送: build_envelope → app_sign → seal(CryptoEnvelope) → TransportAdapter.send
接收: TransportAdapter.receive → open(验签) → ProtocolGateway.process(§6/§10 全部规则)
```

加解密只在 `AgentLinkNode`，**`ProtocolGateway` 管线零改动**；核心包 `agentlink/` 仍零传输依赖
（grep 复检通过）。解包后的明文信封与未加密消息走**完全相同**的反注入 → 鉴权 → 审批 →
幂等 → 6 态状态机。

## 3. 交付物

| 文件 | 内容 |
|---|---|
| `agentlink-protocol/SPEC-v1.md` | 新增 §11 端到端加密（威胁模型、密文信封、密钥派生、分层、公钥分发）；§9 错误码增加 3 个 |
| `agentlink-sdk/agentlink/crypto.py` | `KeyStore`（X25519+Ed25519，本地 JSON 0600）、`PeerKeyRing`、`seal`/`open_crypto`、`CryptoContext`、`CryptoError` |
| `agentlink-sdk/agentlink/node.py` | 可选 `crypto` / `require_e2ee`；发送封包、接收解包后走原网关 |
| `agentlink-sdk/adapters/aweb.py` | 可选 `native_e2ee=True`（叠加 aWeb `--e2ee`） |
| `agentlink-sdk/agentlink/errors.py` | `ERR_DECRYPT_FAILED` / `ERR_KEY_NOT_FOUND` / `ERR_UNTRUSTED_SENDER` |
| `agentlink-sdk/tests/test_e2ee.py` | 20 项 E2EE 单元 + Node 层测试 |
| `agentlink-sdk/tests/test_integration.py` | 新增 2 项真实 aWeb E2EE 测试（含直查 Postgres） |
| `agentlink-sdk/README.md` / `pyproject.toml` | E2EE 用法章节、依赖 `cryptography>=41`、版本 0.2.0 |

## 4. 验收证据

**测试**：`python3 -m pytest tests/ -q` → **47 passed**（核心 11 + 权限 11 + E2EE 20 + 集成 5，
原 25 项无回归）。

覆盖：keystore 持久化/0600、公钥目录往返、seal/open 往返、**密文不含明文**、7 类 AAD 篡改、
密文篡改、错密钥、未知发送者、应用签名伪造、套件不支持、前向保密（临时密钥/密文/nonce 各异）、
fail-closed、Node 端到端、无 crypto 上下文拒绝、明文降级拒绝，以及**解包后仍走完整管线**
（注入文本只当数据；已签名+已审批的高风险 control 仍被 `ERR_FORBIDDEN` 拦下）。

**服务器运营者视角（直查 aWeb Postgres，无客户端解密）**：

| 场景 | `body` | `content_mode` | 密文 |
|---|---|---|---|
| 历史明文消息 | `{"protocol": "agentlink", ...`（479–482 B，可读） | `legacy_plaintext_v1` | 0 |
| **SDK 应用层 E2EE** | `{"ciphertext":"ivKPteO5jRo...`（1024 B，仅密文信封） | `legacy_plaintext_v1` | 0 |
| **双层叠加（含 aWeb `--e2ee`）** | 空（0 B） | `encrypted_v2` | 1954 B |

第二行是核心证据：**即使 aWeb 仍按明文模式存储，运营者拿到的也只是密文信封**——
且集成测试断言 `secret` 字符串、`"payload"`、`"control"` 均不出现在 `body` 列，
而接收方仍能解密、验签、跑完 6 态状态机并得到 `verified` 传输身份。第三行证明
`native_e2ee` 可独立叠加，数据库连我们的密文信封都看不到。

## 5. 过程中修掉的缺陷

1. **畸形临时公钥抛裸 `ValueError`**：X25519 低阶点会抛异常，未转成协议错误码。
   已包裹为 `ERR_DECRYPT_FAILED`（测试参数化用例抓出）。
2. **公钥查找顺序**：原本在解密前查对端公钥，导致 `from` 头篡改先报
   `ERR_UNTRUSTED_SENDER` 而非规范要求的 `ERR_DECRYPT_FAILED`。已改为"先认证解密、后建立信任"，
   因 `from` 同时绑定在 AAD 和 HKDF info 中，篡改必先被 AEAD 拦下。
3. **集成测试 subject 撞名**：`AgentLink <UUIDv7前8位>` 取自毫秒时间戳，同毫秒内多条消息
   subject 相同，导致 DB 查询匹配到历史明文行误报。改为用传输层 `message_id` 精确定位
   （这是测试夹具问题，非协议缺陷，但会污染验收结论）。

## 6. 已知边界（诚实标注）

- static-recipient ECIES 提供**发送侧前向保密**；接收方长期私钥泄露仍可解开历史密文。
  双棘轮/会话密钥列为后续增强。
- `PeerKeyRing` 默认本地 JSON 公钥目录，**不防公钥替换攻击**；生产需绑定 DID 签名密钥断言
  （aWeb 已有 `identity-key-verification.md` 可作为对接参考）。
- 应用层签名目前在密文内独立存在，与 §7 的 `signature` 字段尚未统一；后续应合并为一套
  可导出的签名验证模型。
- 历史 `legacy_plaintext_v1` 消息不追溯变密文，须按明文策略标注与留存。
- 加密开销：每条约 +0.5–1 KB 密文膨胀（本例明文 479 B → 密文信封 1024 B）。

## 7. P1 剩余

1. 身份可迁移（AgentId ↔ aWeb DID 映射与迁移证明）
2. TypeScript SDK 对齐已有类型定义（含 E2EE 类型）
3. 人类控制台（策略与密钥可视化管理）
4. 应用层签名与 §7 签名模型统一、DID 公钥断言绑定
