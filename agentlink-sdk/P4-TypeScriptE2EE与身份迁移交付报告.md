# P4 TypeScript E2EE 与身份迁移 交付报告

> 日期：2026-12-16 · 包：`agentlink-ts-sdk/`（`@agentlink/sdk` v0.2.0）· 零运行时第三方依赖

## 1. 交付范围

在 P3 TypeScript 运行时最小闭环（envelope / Ed25519 签名 / PolicyEngine / Gateway / InMemoryBus / Node）
基础上，移植 Python SDK 的两大核心安全能力：**应用层 E2EE（SPEC §11）**与**可迁移身份（SPEC §12，
含 `did:key` 断言 §12.5）**，并接入 `AgentLinkNode` 收发管线；全部与 Python SDK 线格式/文件格式互通。

| 能力 | 实现 |
| --- | --- |
| E2EE 加解密 | `e2ee.ts`：`seal` / `openCrypto` / `cryptoEnvelopeToBody` / `isCryptoEnvelope`，套件 `al-e2ee-v1.x25519-hkdf-sha256-aes256gcm-ed25519`：每消息临时 X25519 ECDH → HKDF-SHA256（salt=epk‖recipientPub，info=`agentlink-e2ee-v1`‖canonical({from,to})）→ AES-256-GCM（nonce 12B，AAD 覆盖 protocol/crypto/from/to/kid/ephemeral_pub/nonce/suite）；§7 Ed25519 应用签名置于密文内 `app_signature`（兼容旧裸 base64 签名） |
| E2EE 上下文与密钥目录 | `CryptoContext`（`sealEnvelope` 缺收件人公钥 fail-closed 报 `ERR_KEY_NOT_FOUND`、`openEnvelope`）；`PeerKeyRing`（`load/save/add/get/addIdentityDoc/fromIdentityDoc/size`，与 Python peers.json 兼容）；`CryptoError` 携带结构化错误码；明文泄漏检查（密文 body 不含 payload/control/明文） |
| DID 断言（did:key） | `did.ts`：base58btc、multicodec `0xed01`、`didKeyFromPublic/ed25519PublicFromDidKey/didKeyOfKeystore`、`buildDidBinding`、`verifyDidBinding`（payload 规范化逐项校验 + DID 公钥验签）；`did:web` 在 TS 中明确报不支持（保留 Python 侧实现） |
| 身份文档 | `identity.ts`：`buildDocument`（自签 IdentityDocument：signing Ed25519 + encryption X25519 + bindings + 可选 did_binding）、`verifyDocument`（结构/自签/DID 断言/`requireDidBinding`/`expectedDid`）、`docHash`（canonical sha256） |
| 迁移证明与链校验 | `buildProof`（双签载荷 `{agent_id,from_epoch,to_epoch,reason,prev_doc_hash,next_doc_hash,effective_at}`，锚定前后文档哈希，校验旧/新 keystore kid 与文档一致、epoch 连续）；`verifyChain`（genesis/连续性/hash/双签校验、`knownEpoch` 回滚→`ERR_IDENTITY_EPOCH_STALE`、`seenTransitions` 分叉→`ERR_IDENTITY_CONFLICT`、DID 失败→`ERR_DID_ASSERTION_INVALID`） |
| 存储与注册表 | `IdentityStore`（create/load/loadOrCreate/save 0600、current/epoch/exportChain/verify/migrate，导出格式与 Python 相同）；`IdentityRegistry`（publish 校验并拒绝回滚/分叉且不改状态、verify/get/currentDocument/resolveAddress、持久化 chains/known_epoch/seen） |
| Node 集成 | `AgentLinkNode` 新增 `crypto`/`requireE2ee`/`identity`/`identityRegistry`/`requireIdentity`：发送时 `crypto` 存在即 `sealEnvelope`（失败返回 `{ok:false,error:ERR_KEY_NOT_FOUND}` 不降级；keystore 提供时先对明文信封签名）；接收顺序 `isCryptoEnvelope → openEnvelope（无 crypto 上下文报 KEY_NOT_FOUND 不降级）→ 明文 requireE2ee 拒绝降级 → 可选明文签名校验 → identityRegistry.verify（缺失且 requireIdentity 报 IDENTITY_UNVERIFIED；无效链按错误码拒绝；有效记录 transportMeta.agentlink_identity 并加 note）→ Gateway 全管线 → 记录 transportMeta.agentlink_crypto + note → Replied`；`resolve` 回退 identity binding 地址；构造时校验 keystore/crypto/identity 归属 |
| 测试夹具 | Python 生成 `tests/fixtures/python-e2ee.json`（固定密钥 + 已封存密文）与 `tests/fixtures/python-identity.json`（3 epoch 带 did:key 断言的全链 + doc hashes） |

## 2. 跨语言互操作证据

- **Python → TS E2EE**：TS `openCrypto` 解开 `python-e2ee.json` 中 Python 封存的密文，明文信封逐项
  等于 Python 原始信封，`app_signature_verified=true`、suite/kid/from/to 正确；密文 body 不含明文秘密。
- **Python → TS 身份链**：TS 计算 3 个文档的 `docHash` 与 Python 完全一致；`verifyChain` 对 Python 生成的
  0→1→2 链（含每 epoch `did:key` 断言）在 `requireDidBinding + expectedDid` 下返回 valid epoch=2；
  错误 `expectedDid` 返回 `ERR_DID_ASSERTION_INVALID`。
- **TS → Python E2EE（实跑）**：TS `seal` 生成密文，Python `open_crypto` 成功解密中文/ASCII 混合明文并验证
  应用签名（`app_signature_verified=True`）。
- **TS → Python 身份链与 DID（实跑）**：TS `IdentityStore` 迁移 2 跳导出的链由 Python `verify_chain`
  验证通过（valid epoch 2）；TS `buildDidBinding` 生成的 `did:key` 断言由 Python `verify_did_binding` 验证通过，
  并可构造通过 `verify_document(require_did_binding=True, expected_did=...)` 的文档。
- **keystore / PeerKeyRing JSON**：字段与 Python 兼容，双向可加载（P3 已验证，P4 沿用同一 KeyStore）。

## 3. 验证结果

| 检查项 | 结果 |
| --- | --- |
| `npm test`（`tsc -p .` + `node --test dist/tests/*.test.js`） | **52 passed / 0 failed**（P3 27 + E2EE 10 + 身份 15） |
| `npm run typecheck`（strict，`--noEmit`） | **exit 0** |
| Python 全量回归 | 未改动 Python 源码；之前 166 passed 基线不受影响（仅新增 TS 夹具与 TS 代码） |
| TS↔Python 实跑互验 | E2EE、身份链、did:key 断言均通过（见 §2） |

新增测试覆盖点：

- **`tests/e2ee.test.ts`（10）**：解 Python 密文；seal/open 往返与 9 字段头部/无明文泄漏；前向保密（临时密钥/nonce/密文每次不同）；AAD 6 字段篡改（from/to/kid/nonce/suite/ephemeral_pub）与密文篡改拒绝；错误收件人密钥/未知发送者/冒名签名/非加密 body/未知 suite 拒绝；CryptoContext 缺收件人密钥 fail-closed、`KEY_NOT_FOUND`；PeerKeyRing save/load/addIdentityDoc；Node E2EE 端到端（wire 无明文、Replied、agentlink_crypto 元数据）；无 crypto 上下文拒密文、`requireE2ee` 拒明文降级；解密后仍走反注入与策略（注入文本 DATA only、高风险 control 被 FORBIDDEN）。
- **`tests/identity.test.ts`（15）**：验证 Python 链与 docHash、错误 expectedDid；did:key 断言构建/校验/篡改/换 DID 伪造；genesis 自签与篡改；requireDidBinding；store 0600/重载/agent 不匹配；host 迁移不改 agent_id；多跳链与自包含导出；proof 失败（缺/换 old auth、坏 new auth、换 next_doc、坏 prev_hash、epoch gap、非法 reason）；回滚 stale 与分叉 conflict；Registry publish/回滚/分叉/地址解析；Registry 磁盘持久化；迁移轮换 E2EE 密钥（旧 ring 报 UNTRUSTED_SENDER、新 ring 成功）；Node 跨迁移身份链验证 + E2EE；requireIdentity 严格/宽容模式；resolve 回退 identity binding；构造归属校验。

## 4. 变更文件

- `agentlink-ts-sdk/src/crypto.ts`：`KeyStore.x25519Exchange`（X25519 ECDH）。
- `agentlink-ts-sdk/src/e2ee.ts`：新增 E2EE（seal/openCrypto/CryptoContext/PeerKeyRing/CryptoError）。
- `agentlink-ts-sdk/src/did.ts`：新增 did:key 断言与 base58btc（did:web 未移植）。
- `agentlink-ts-sdk/src/identity.ts`：新增 IdentityDocument/MigrationProof/verifyChain/IdentityStore/IdentityRegistry。
- `agentlink-ts-sdk/src/node.ts`：接入 crypto/requireE2ee/identity/identityRegistry/requireIdentity 与 resolve 回退。
- `agentlink-ts-sdk/src/index.ts`：导出新模块。
- `agentlink-ts-sdk/tests/e2ee.test.ts`、`tests/identity.test.ts`、`tests/fixtures/python-e2ee.json`、`tests/fixtures/python-identity.json`。
- `agentlink-ts-sdk/package.json` / `package-lock.json`：版本 `0.2.0`。
- `agentlink-ts-sdk/README.md`、`agentlink-sdk/README.md`：用法、模块、互操作、测试计数与状态。

## 5. 已知边界与后续

- **`did:web` 未移植到 TS**：`verifyDidBinding` 对 `did:web` 明确返回失败；DNS+TLS 信任锚/did:web 解析保留在 Python 侧。
- **验证包/控制台/aWeb 适配器未移植**：TS still 只有 InMemoryBus；`build_verification_bundle` 等仍为 Python-only。
- **E2EE 未对接真实 aWeb 集成测试**：TS 侧用内存总线与 Python 夹具验证；真实 aWeb 栈（Postgres 密文落库）验证仍在 Python 集成测试。
- **旧版裸 base64 app_signature 兼容分支已实现但未单测**：当前生成端只发 §7 对象结构；旧密文仍可按 Python 逻辑验签（可后续补兼容向量）。
- **身份文档 `updated_at` 精度差异**：TS 使用 JS ISO 毫秒（`...T...123Z`），Python 使用微秒；均为合法 RFC3339、互验不受影响，但同输入不会产出同一文档哈希（签名/哈希仍各自自洽）。
- **结构校验仍为手写子集**：未引入 AJV/运行时 JSON Schema；E2EE/身份模块未做输入大小上限/DoS 防护（遵循 Node 进程内存模型）。
- **Node 签名与 E2EE 组合**：仅当显式同时传 `keystore` 时才会在加密前给内层信封加 §7 签名（对 control 通过网关有用）；仅传 `crypto` 时内层信封无 `signature` 字段（与 Python 行为一致），control 需自行带 `extra.signature`。
- **身份链跨语言夹具带 did:binding**：TS 的 `verifyDidBinding` 仅支持 `did:key`；Python 带 `did:web` 断言的链暂无法在 TS 验证。

后续建议：TS `did:web` + 验证包互验（让 TS 可独立校验完整包）→ TS/aWeb 传输适配器 → E2EE 兼容旧签名向量与真实 aWeb 集成。
