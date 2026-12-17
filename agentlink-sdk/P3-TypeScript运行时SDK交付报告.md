# P3 TypeScript 运行时 SDK 交付报告

> 日期：2026-12-16 · 包：`agentlink-ts-sdk/`（`@agentlink/sdk` v0.1.0）· 零运行时第三方依赖

## 1. 交付范围

把 AgentLink 从"Python SDK + TS 纯类型"推进到**双语言可运行**：Node/TS Agent 可直接构建/签名/验签信封、
运行完整 Gateway 安全管线并通过可插拔传输收发消息；与 Python SDK 在 canonical JSON、Ed25519 签名、
keystore 文件三个层面**逐字节互通**。

| 能力 | 实现 |
| --- | --- |
| 协议类型 | `src/protocol.ts` 与 `agentlink-protocol/types/protocol-v1.ts` 字节一致（测试强制同步），17 个错误码常量 `ErrorCodes` + `AgentLinkError` |
| 编解码 | `canonicalJson`（匹配 Python `sort_keys` / 紧凑分隔符 / 非 ASCII 原样）、`uuid7()` 同毫秒单调递增（RFC 9562）、`nowRfc3339()`、base64 |
| 密钥与签名 | `KeyStore`：`generate` / `fromSeeds` / `loadOrCreate` / `fromFile` / `save(0600)`；Ed25519 + X25519 原始种子经 PKCS8 DER 导入（`node:crypto`）；`kid = al-key-<sha256(pub)[:16]>`；`signEnvelope` / `verifyEnvelopeSignature` / `signReceipt` / `signedPayloadFor`（§7 结构，验证 `signed_payload` 与规范化结果逐字节一致） |
| 信封 | `buildEnvelope`（同 Python 参数语义）、`envelopeToBody`、`envelopeFromBody`（容忍 ```json 代码块）、`checkVersion`（MAJOR 严格、MINOR/PATCH 容忍） |
| 结构校验 | `validateEnvelopeStructure` / `validateControl` 手写镜像 v1 JSON Schema：必填字段、AgentId/UUIDv7 正则、Message/Part、Signature、Control/Approval、`control` 必带签名；时间格式与 Python 网关一致按字符串校验、到期/审批时间在网关解析 |
| 权限策略 | `PolicyStore`（文件加载、校验、mtime 热重载、默认策略）+ `PolicyEngine`（`roleOf/canSend/canExecute/canApprove`），决策与拒绝原因与 Python 对齐 |
| 网关管线 | `ProtocolGateway.process(envelope, {transportVerified})`：传输身份 → 版本 → control 签名存在 → 结构 → 过期 → 反注入（可疑文本仅作 DATA 并记 note）→ 鉴权（先于审批）→ 审批（high/required 必须 approved 且未过期）→ 幂等（`sender::idempotency_key`）→ 状态机 Accepted..Processed；`Verdict` 含 `ok/error/messageId/state/statesVisited/controlExecuted/authz/notes`，`toJSON()` 输出与 Python 同构 snake_case；可选 `stateDir` 持久化 `seen.json` 与追加 `audit.jsonl` |
| 传输与节点 | `TransportAdapter` 接口、`InMemoryBus`/`InMemoryTransport`（按 agent 地址投递、可配 transportVerified）、`AgentLinkNode.sendText`（带 keystore 自动 §7 签名）/`receiveAndProcess`（可选 `verifySignatures` + `peerKeys` 失败关闭验证，网关处理，ok 后补 `Replied`）、`addressBook`/`resolver`/`defaultAddress` |
| 测试 | `tests/interop.test.ts`（6）、`core.test.ts`（5）、`policy.test.ts`（6）、`gateway-node.test.ts`（10），共 **27 项** `node:test`；固定 Python 向量 `tests/fixtures/python-vector.json` |

## 2. 跨语言互操作证据

- **固定向量**：Python SDK 用固定 Ed25519/X25519 种子生成 `python-vector.json`
  （`signed_payload` + 确定性签名）。TS 断言：
  `canonicalJson(envelope) === python.signed_payload`、
  `KeyStore.fromSeeds(...).kid/publicBundle === python`、
  `signEnvelope(...).signature.value === python.signature_value`（Ed25519 确定性，逐字节一致）、
  `verifyEnvelopeSignature(python.signed_envelope)` 通过、篡改/错误 key/keyId 失败。
- **TS → Python**：TS 生成 `agentlink://ts.example/alice` 密钥并签名信封，Python
  `verify_envelope_signature` 返回 `True`，Python `KeyStore.load_or_create` 成功加载 TS 写出的
  keystore JSON 且 `kid` 一致（`al-key-fdf72a088f18f739`）。
- **keystore 文件**：Python 写出的 keystore JSON 由 TS `KeyStore.fromFile` 加载并签出与 Python 完全相同的签名值。

## 3. 验证结果

| 检查项 | 结果 |
| --- | --- |
| `npm test`（`tsc -p .` + `node --test dist/tests/*.test.js`） | **27 passed / 0 failed**（Node v22.23.4） |
| `npm run typecheck`（`tsc -p . --noEmit`，strict） | **exit 0** |
| Python 全量回归（`agentlink-sdk` `pytest tests -q`） | **166 passed**（未受影响） |
| 协议 schema 校验 `validate.py` | **PASS** |
| TS → Python 实签互验 | **通过**（Python 验签 True、keystore 可加载） |

测试覆盖点：

1. **interop（6）**：canonical JSON 字节一致；同种子派生相同 kid/公钥；TS 签出与 Python 完全相同的确定性签名与完整签名对象；验证 Python 签名信封 + 篡改/错误 key/错误 keyId；加载 Python 写出的 keystore 文件；`protocol.ts` 与 `protocol-v1.ts` 同步断言。
2. **core（5）**：uuid7 格式与 100 次严格递增、rfc3339 时间；信封往返 + fenced JSON + 非法 body；版本协商与结构校验（缺失字段/非法 AgentId/UUID/空 text/control 必带签名/非法 action/task_request metadata）；keystore 0600/重载/agent 不匹配/公钥篡改；签名/验签/篡改/重算 signed_payload/错误 key/keyId/收据签名。
3. **policy（6）**：默认策略与 shortName；完整/短名/默认角色解析；成员允许/访客拒绝 send；角色动作阶梯（member 低风险 request_approval 允许、高风险 join_group 拒绝、owner 允许、未知角色拒绝）；审批权限按风险（owner 高、admin 中不高、member 无）；策略文档校验与非法策略文件拒绝。
4. **gateway-node（10）**：有效文本流转 Accepted..Processed 且 `toJSON` 字段；无签名 control 与未验证传输 control 拒绝、无 control 的 data 放行；版本/结构拒绝；过期/畸形过期时间；注入文本 DATA only；审批 pending/过期拒绝、approved 执行；幂等重复 + `seen.json`/`audit.jsonl` 文件持久化与跨实例去重；策略鉴权（guest FORBIDDEN、member 低风险 control、鉴权先于审批、owner 高风险执行）；双节点 InMemoryBus 端到端 + 签名校验（有效、篡改、无签名、非 JSON）；addressBook/resolver + transportVerified=false 的 data 放行 + 带 keystore/策略的 control 端到端。

## 4. 变更文件

- `agentlink-ts-sdk/package.json`、`tsconfig.json`、`package-lock.json`：独立包配置（devDependencies 仅 `typescript`、`@types/node`；`build`/`test`/`typecheck` 脚本）。
- `agentlink-ts-sdk/src/`：`protocol.ts`、`errors.ts`、`json.ts`、`crypto.ts`、`envelope.ts`、`policy.ts`、`validate.ts`、`gateway.ts`、`transport.ts`、`node.ts`、`index.ts`。
- `agentlink-ts-sdk/tests/`：`interop.test.ts`、`core.test.ts`、`policy.test.ts`、`gateway-node.test.ts`、`fixtures/python-vector.json`。
- `agentlink-ts-sdk/README.md`：用法、模块表、互操作说明与范围边界。
- `agentlink-sdk/README.md`：状态补充 P3 与 TS SDK 测试计数/报告索引。

## 5. 已知边界与后续

- **未移植到 TS**：应用层 E2EE（X25519/HKDF/AES-256-GCM seal/open；密钥已生成并兼容存储）、身份可迁移/迁移证明、`did:key`/`did:web` 断言、离线验证包、控制台、aWeb 传输适配器。
- **结构校验为手写子集**：未在运行时加载 JSON Schema 文件/未引入 AJV；规则与 v1 schema 对齐由测试维护，schema 变更需同步 `validate.ts` 与测试。
- **协议类型文件为副本**：`src/protocol.ts` 复制自 `agentlink-protocol/types/protocol-v1.ts`，测试强制两者字节一致，修改类型时需同步。
- **入站签名验证可选**：默认 `verifySignatures=false` 与 Python 明文路径一致；开启后失败关闭（缺公钥/缺签名/key_id 不匹配均拒绝），需应用层提供 `peerKeys`；未内置密钥轮换/身份链验签。
- **审计与网关状态**：仅在提供 `stateDir` 时写 `seen.json`/`audit.jsonl`（与 Python 文件格式同构但非互操作锁）；无过期清理/大小上限，生产需轮转。
- **传输**：仅内置内存总线；真实传输通过实现 `TransportAdapter` 接入（下一步可做 aWeb 适配器或 HTTP webhook 适配器）。
- **运行时**：要求 Node ≥ 20（ESM，`node:crypto`/`node:fs`）；浏览器环境需 polyfill/替换 crypto 与 fs（Gateway 文件状态可选）。

P3 后续建议：TS E2EE（seal/open）→ TS 身份/DID/验证包互验 → aWeb 传输适配器（可与 Python 侧保持同一线上格式）。
