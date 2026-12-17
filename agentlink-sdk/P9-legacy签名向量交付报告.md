# P9 legacy 签名向量交付报告

> 日期：2026-12-16 · 包：`agentlink-ts-sdk/`（`@agentlink/sdk` v0.7.1）· 零运行时第三方依赖

## 1. 交付范围

按 P9 计划先补齐 TS 侧遗留缺口：**P1-E2EE legacy 裸 base64 `app_signature` 兼容向量**。
`src/e2ee.ts` 的 legacy 分支自 v0.2.0 起已实现但无独立向量测试；本次用 Python SDK 生成**确定性**夹具
（6 组密文向量），新增 4 项 TS 测试覆盖正例、全部负例、节点端到端与密码学边界。**无需改运行时源码**，
本步为测试/夹具/文档交付（v0.7.1）。

### 1.1 夹具：`agentlink-ts-sdk/tests/fixtures/python-legacy-signature.json`

由 Python SDK 确定性生成（`alice` seeds 61/62、`bob` 63/64、临时 X25519 seed `0x47 ×32`、
nonce `00..0b`、固定 `message_id`/`created_at`/`idempotency_key`），每个向量在生成时均先经
Python `open_crypto()` 校验预期结果。legacy 格式定义：密文内 `{"envelope": <未签名 §3 信封>,
"app_signature": "<base64(Ed25519(canonical_json(envelope)))>"}`（与统一 §7 签名对象并存，非对象字符串走
legacy 分支）。夹具顶层含 `alice_keystore`、`bob_keystore`、`alice_bundle`、`bob_bundle`、`header`、
`ephemeral_seed_b64`、`nonce_b64` 与 `vectors`。

| 向量 | 构造 | Python 预期 | TS 预期 |
| --- | --- | --- | --- |
| `valid` | Alice 对 `canonical_json(envelope)` 的裸 base64 Ed25519 签名（64B），密文用固定临时密钥/nonce 加密 | 打开成功、`app_signature_verified=True` | 同左 |
| `wrong_signer` | 头部 `from=alice`，但 `app_signature` 由 Bob 私钥签 | `ERR_UNTRUSTED_SENDER` | 同左（`application signature invalid or signer mismatch`） |
| `tampered_envelope` | 对原始 envelope 的有效 legacy 签名，但内层 envelope 文本被改 | `ERR_UNTRUSTED_SENDER` | 同左 |
| `malformed_base64` | `app_signature="!!!not-base64!!!"` | `ERR_UNTRUSTED_SENDER` | 同左 |
| `truncated_signature` | `app_signature` 为 10 字节的合法 base64（非 64B 签名） | `ERR_UNTRUSTED_SENDER` | 同左 |
| `missing_signature` | `app_signature=null` | `ERR_UNTRUSTED_SENDER` | 同左（`missing application signature`） |

### 1.2 新增测试：`agentlink-ts-sdk/tests/legacy-signature.test.ts`（4 项）

1. **夹具自检**：向量集合恰为上述 6 项；`valid` 的 `app_signature` 为 64B 裸 base64；
   `cryptoEnvelopeToBody(crypto_envelope) === crypto_body`（TS canonical JSON 与 Python 一致）；
   密文 envelope `suite/from/to` 正确；P1 信封不含 `signature` 字段；全部负例 `expected.code === ERR_UNTRUSTED_SENDER`。
2. **TS 接受合法 legacy 向量**：`openCrypto(valid.crypto_body, bob, ring)` 解出与夹具 `envelope` 深度相等、
   `info.app_signature_verified === true`、`crypto/suite/from/to/kid/plaintext_visible_to_transport` 正确；
   `CryptoContext.openEnvelope` 一致；经 `InMemoryBus` 送入 `AgentLinkNode`，verdict `ok`、notes 含
   `E2EE opened`、`transportMeta.agentlink_crypto.app_signature_verified === true`、状态机到 `Replied`。
3. **全部负例 fail-closed**：5 个非法向量在 `openCrypto` 均抛 `CryptoError`（code `ERR_UNTRUSTED_SENDER`，
   detail 符合预期分支）；经 `AgentLinkNode` 处理 verdict `ok=false`、`error=ERR_UNTRUSTED_SENDER`，
   且**不写入** `agentlink_crypto` 元数据（无“已验证”假象、无明文降级）。
4. **密码学边界仍生效**：
   - 篡改路由头 `from`（AAD + HKDF info 绑定）→ `ERR_DECRYPT_FAILED`；
   - 用非收件人 Alice 的密钥尝试打开（`to` 不匹配）→ `ERR_DECRYPT_FAILED`；
   - 解密成功但公钥环缺少发送方 Alice（仅 Bob bundle）→ `ERR_UNTRUSTED_SENDER`。

## 2. 关键结论

- **无需修改运行时**：现有 `src/e2ee.ts` 的 legacy 字符串分支（`typeof appSig === "string"` →
   用发送方 `bundle.ed25519_public` 验证 `canonicalJsonBytes(envelope)`）与 Python `open_crypto` 行为一致，
   Python 生成的确定性密文被 TS 直接打开；此后 legacy 兼容路径有回归保护。
- **兼容不降级安全**：legacy 只影响“应用签名编码形式”（裸 base64 vs §7 对象），所有其它约束不变：
  收件人寻址、AAD 头绑定、HKDF 身份绑定、发送方公钥环存在性、失败关闭（`ERR_DECRYPT_FAILED` /
  `ERR_UNTRUSTED_SENDER`）均按原语义生效。
- **双向一致**：夹具先在 Python 侧逐向量校验（合法打开 / 非法 `ERR_UNTRUSTED_SENDER`）再落入 TS 夹具，
  通过 `crypto_body` 原文字节参与断言，同时守护 Python↔TS canonical JSON 与 Legacy 解析一致性。
- **版本**：`@agentlink/sdk` `0.7.0 → 0.7.1`（仅测试夹具/文档；无运行时 API 变更）。

## 3. 验证结果

| 检查项 | 结果 |
| --- | --- |
| `npm test`（`tsc -p .` + `node --test dist/tests/*.test.js`） | **122 passed / 0 failed**（原 118 + legacy-signature 4） |
| `npm run typecheck`（strict，`--noEmit`） | **exit 0** |
| legacy 向量测试（`tests/legacy-signature.test.ts`） | 4 项全部通过（夹具自检、正例 API+节点、5 负例 fail-closed、头部/收件人/公钥环边界） |
| 夹具生成校验（Python `open_crypto`） | 6/6 向量符合预期（1 通过 + 5 `ERR_UNTRUSTED_SENDER`） |
| Python 全量回归 | **166 passed**（Python 源码未改，基线不变）；`agentlink-protocol/validate.py` → **PASS** |

## 4. 变更文件

- `agentlink-ts-sdk/tests/fixtures/python-legacy-signature.json`：新增 legacy 裸 base64 签名向量夹具（6 组）。
- `agentlink-ts-sdk/tests/legacy-signature.test.ts`：新增 4 项 legacy 兼容/拒绝/边界测试。
- `agentlink-ts-sdk/package.json` / `package-lock.json`：版本 `0.7.1`。
- `agentlink-ts-sdk/README.md`：v0.7.1、122 tests、`Legacy signature vectors` 章节、边界清单移除 legacy 项。
- `agentlink-sdk/README.md`：TS SDK 进展（P3–P9）与报告列表更新。

## 5. 边界与后续

- **只加测试与夹具**：本步未改运行时源码；`legacy` 仅覆盖 Ed25519 裸 base64 形式（无其它算法/编码历史形态），
  不改变加密套件 `al-e2ee-v1.x25519-hkdf-sha256-aes256gcm-ed25519`。
- **夹具为静态文件**：由 Python 确定性参数一次性生成（参数与构造已记录在夹具 `description` 与本报告），
  后续如升级夹具需保持旧文件不变或显式新增向量；生成脚本未单独入库。
- **仍存 TS 缺口**：`did:web` DNSSEC/证书 pinning、手写 JSON Schema 子集、同步 `TransportAdapter`
  对事件循环的阻塞（见 P8 评估）。
- **P9 下一步（按 P8 评估 §2.4）**：实施 `AsyncTransportAdapter` + `AsyncAwebAdapter`（`spawn`/`execFile`）
  + `AsyncAgentLinkNode`（抽取共享入站管线，复用同步 crypto/gateway/policy）；`PollingRunner` /
  `createNodePoller` 已兼容异步回调无需改动。验收门槛：同夹具 verdict parity、真实 aWeb E2EE 以
  100ms 间隔连续轮询时事件循环最大停顿 `< 20ms`、现有 122 项 TS 测试与 166 项 Python 测试全绿、
  错误映射不变。

后续建议：按 P9 计划继续实现异步传输与异步节点（P8 §2.4 / 本报告 §5）。
