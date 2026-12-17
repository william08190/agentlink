# P10 collect did:web 信任锚交付报告

> 日期：2026-12-16 · 包：`agentlink-ts-sdk/`（`@agentlink/sdk` v0.9.0）· 零运行时第三方依赖

## 1. 交付范围

把 `did:web` 的信任锚从“仅 `verifyDidBinding`/CLI 可选参数”提升为 **`collect` 采集流程的强制门禁**：
未锚定的 `did:web` 证据在任何 DID 文档抓取之前失败关闭；采集到快照后、签发验证包清单之前，
用快照离线验证全部身份链。`build`/`verify` 与验证包线格式保持不变。

| 能力 | 实现 |
| --- | --- |
| 信任锚校验原语 | `src/did.ts`：`normalizeAllowedDomains`（严格校验/小写/去尾点/去重，拒绝空数组、scheme、端口、通配符、下划线、空标签）；`didWebHost` / `didWebHostname` / `allowedDomainMatchesHost`；`matchDidWebTrustAnchor(did, agentId, {allowedDomains, expectedDids, requireDidHostMatch})` 返回 `{anchored, via, detail}`；`DidWebTrustAnchorError extends DidResolutionError`（含 `dids`） |
| 锚定规则 | 三种锚：`expectedDids[agentId]` **精确 DID 匹配**（含 `#fragment`）；`allowedDomains` 域名白名单（精确域或子域，剥离端口，拒绝 `evil-example.com` / `example.com.evil.org` 等仿冒）；`requireDidHostMatch` 时 `agent_id` 域名（`agentlink://<domain>/...`）作为锚，且要求的主机端口与 `verifyDidBinding` 一致（`:443` 归一，其他端口不匹配） |
| 采集前置门禁 | `src/collect.ts`：`autoCollectVerificationBundle` 新增 `allowedDomains`、`requireDidWebTrust`（默认 `true`）、`verifyChains`（默认 `true`）。`listDidWebAssertions(chains)` 扫描**所有 epoch 文档**的 `did_binding.did`（`did:web:` 开头，按 `(agentId,did)` 去重；`did:key` 自证不设门禁）。任一断言无锚覆盖 → 抛 `DidWebTrustAnchorError`，错误详情列出该 DID 与已配置锚；发生在 `buildVerificationBundle`/resolver 调用之前，**不会发起任何抓取** |
| 白名单解析器 | `didResolver` 未显式给出且配置了 `allowedDomains` 时，自动构造 `DidWebResolver({ allowedDomains })` 作为快照解析器；自定义 `didResolver` 仍受前置锚检查约束 |
| 配置文件校验 | `DidWebResolver` 构造改用 `normalizeAllowedDomains`；非法白名单不再被静默过滤 |
| 签前链验证 | `collect` 构建带快照的 bundle 后，用 `SnapshotDidResolver(bundle.did_documents)` 对每条采集链执行 `verifyChain`（`requireDidBinding`、按 agent 的 `expectedDids` pin、`requireDidHostMatch`）。失败抛 `CollectionVerificationError`（`failures[{agentId, status, message}]`）；`verifyChains: false` 可显式跳过 |
| 统计与输出 | `CollectStats` 新增 `didWebAssertions` / `didWebAnchored`；CLI 在存在 did:web 断言时向 stderr 输出 `did:web trust anchors: anchored=N/M` |
| CLI `collect` | 新增 `--allow-unanchored-did-web`（等价 `requireDidWebTrust:false`）、`--no-verify-chains`；`--allowed-domain` 先经 `normalizeAllowedDomains` 校验，非法为用法错误退出码 `2`；`--expected-did` / `--require-did-host-match` 复用为锚；`--help` 文案说明 did:web 锚规则与链验证 |
| 导出 | `src/index.ts` 导出 `normalizeAllowedDomains`、`didWebHost`、`didWebHostname`、`allowedDomainMatchesHost`、`matchDidWebTrustAnchor`、`DidWebTrustAnchorError`、相关类型；`collect.ts` 导出 `listDidWebAssertions`、`CollectionVerificationError`、`DidWebAssertion`、`CollectionVerificationFailure` |
| 测试 | 新增 `tests/collect-trust.test.ts` 8 项（见 §3） |
| 版本与文档 | `package.json` / `package-lock.json` → `0.9.0`；TS README（v0.9.0、140 tests、模块表、`did:web trust anchors in collect` 章节、边界）；Python SDK README 进展更新 |

## 2. 关键设计决策

- **默认失败关闭（行为收紧）**：`requireDidWebTrust` 默认 `true`。包含 did:web 断言的链若没有任何锚
  （未配 `allowedDomains`、无精确 `expectedDids` pin、未开 `requireDidHostMatch`），`collect` 直接失败且
  **零抓取**（单测记录 fetcher 调用次数为 0），而不是像 v0.8.0 那样用默认 resolver 抓任意主机。需要
  旧行为时显式 `requireDidWebTrust: false` / `--allow-unanchored-did-web`（此时 `didWebAnchored=0`）。
- **检查全部 epoch**：`did_binding.did` 可能在迁移历史中变化；信任门禁遍历每条链所有文档，
  `listDidWebAssertions` 去重后只计唯一 `(agentId,did)`；单测用“第 2 个 epoch 改成 `did:web:other.org`”
  验证同样被前置拒绝。
- **锚检查与抓取约束分层**：`expectedDids` pin 可作为锚但不会绕过 `allowedDomains` 解析器白名单
  （若同时配置且 pin 的 DID 不在白名单，抓取阶段仍会被 `DidWebResolver` 拒绝）；`didResolver` 注入
  仅用于测试/离线场景，不能绕过前置锚门禁。
- **签前链验证**：采集库不再“只打包不校验”身份链。bundle 生成后的 `verifyChain` 使用包内快照
  （离线）并按与 `verification_policy` 相同的选项检查，因此 `--no-snapshot` + did:web 在默认
  `verifyChains:true` 下必然失败（`did:web requires a resolver or snapshot`），须显式
  `--no-verify-chains` 才产出无快照包——避免产出一个“看起来签名完成、实际无法通过 DID 断言”的包。
- **不写入 bundle 的 `verification_policy`**：信任锚属于采集侧策略；bundle 内策略只是导出方声明，
  不能作为验证方信任根（验证方仍应带外 pin `expectedDids`/白名单或强制 `requireDidBinding`）。
  保持 `verification_policy` 三字段不变，Python/TS 验证包线格式与逐字节互验不受影响。
- **错误语义**：复用 `DidResolutionError` 体系（`DidWebTrustAnchorError` 继承之）保持捕获一致性；
  链验证失败单独用 `CollectionVerificationError` 与网络/解析错误区分。CLI `collect`：锚失败/链验证
  失败 → 退出码 `1` 并输出 `collect failed: …`；非法 `--allowed-domain` → 退出码 `2`。
- **白名单严格化**：此前 `DidWebResolver` 静默丢弃空域名，且接受 `https://` 等无效项直到抓取才失败；
  现统一由 `normalizeAllowedDomains` 拒绝，避免配置错误变成“以为有限制实际没生效”。

## 3. 验证结果

| 检查项 | 结果 |
| --- | --- |
| `npm test`（`tsc -p .` + `node --test --test-concurrency=1 dist/tests/*.test.js`） | **140 passed / 0 failed**（原 132 + `collect-trust.test.ts` 8） |
| `npm run typecheck`（strict，`--noEmit`） | **exit 0** |
| 信任锚原语单测（3 项） | `normalizeAllowedDomains` 归一/去重与 10 类非法输入拒绝；`matchDidWebTrustAnchor` 覆盖 pin 精确匹配（含 `#fragment` 差异）、域名精确/子域/端口、仿冒域拒绝、host-match 开关与端口不匹配、失败详情列出全部已配置锚、非法 DID 语法；`listDidWebAssertions` 跨 epoch 去重并忽略 `did:key`/畸形文档 |
| 采集库单测（4 项） | ① 默认严格：未锚定 did:web 抛 `DidWebTrustAnchorError`、`dids=[did:web:example.com]`、fetcher 0 次调用；`requireDidWebTrust:false` 放行且 `anchored=0`、`verifyBundle` 通过。② 域名白名单（大小写/尾点归一）+ stub resolver：快照 1 次、`did_documents[0]` 的 `did/url/sha256/document.id` 正确、bundle 策略字段保持、`verifyBundle` PASS（summary.did_documents=1）；精确 `expectedDids` pin 单独可锚定并通过；错误 pin 拒绝且零抓取；`requireDidHostMatch` 锚定并通过。③ 两 epoch 迁移链：同一 DID 去重为 1 条断言、快照只抓 1 次、`verifyBundle` PASS；第 2 个 epoch 换成 `did:web:other.org` 被前置拒绝且零抓取。④ `--no-snapshot` 触发 `CollectionVerificationError`（`failures[0].agentId=ALICE`，消息含 `did:web requires a resolver or snapshot`）；`verifyChains:false` 可产出无快照包；`requireDidBinding:true` 但文档缺绑定 → `CollectionVerificationError`（`did_binding required but absent`） |
| 采集 CLI 单测（1 项，8 个断言场景） | 未锚定默认 → exit 1 + `/trust anchor check failed/`；非法 `--allowed-domain https://example.com` → exit 2 + `/invalid allowed domain/`；`--require-did-host-match --no-snapshot` → host-match 通过锚检查但链验证失败（exit 1 + `/collected identity chain verification failed/`，无 trust anchor 错误）；`--allowed-domain example.com --no-snapshot --no-verify-chains -o …` → exit 0、`anchored=1/1`、bundle 无快照且策略字段正确；`--expected-did … --require-did-binding` → exit 0、`anchored=1/1`、策略写入 pin；`--allow-unanchored-did-web` → exit 0、`anchored=0/1` |
| 原有回归 | 132 项原有 TS 测试全绿（`collect` 无 did:web 的既有路径、`build`/`verify`、异步节点、真实 aWeb 集成、控制台均未受影响）；`--help` 文案已更新 |
| Python 全量回归 | **166 passed**（Python 源码未改）；`agentlink-protocol/validate.py` → **PASS** |

## 4. 变更文件

- `agentlink-ts-sdk/src/did.ts`：`normalizeAllowedDomains`、`didWebHost`、`didWebHostname`、`allowedDomainMatchesHost`、`matchDidWebTrustAnchor`、`DidWebTrustAnchorError`；`DidWebResolver` 白名单改严格校验。
- `agentlink-ts-sdk/src/collect.ts`：`listDidWebAssertions`、`DidWebAssertion`、`CollectionVerificationFailure`、`CollectionVerificationError`；`AutoCollectOptions` 新增 `allowedDomains` / `requireDidWebTrust` / `verifyChains`；`CollectStats` 新增 `didWebAssertions` / `didWebAnchored`；前置锚门禁、自动白名单 resolver、签前 `verifyChain`。
- `agentlink-ts-sdk/src/cli.ts`：`collect` 新增 `--allow-unanchored-did-web`、`--no-verify-chains`、`--allowed-domain` 严格校验（exit 2）、stderr 信任锚覆盖行、USAGE 说明。
- `agentlink-ts-sdk/src/index.ts`：导出信任锚与采集验证 API/类型。
- `agentlink-ts-sdk/tests/collect-trust.test.ts`（新，8 项）：信任锚原语、跨 epoch 采集、失败关闭、链验证与 CLI。
- `agentlink-ts-sdk/package.json` / `package-lock.json`：版本 `0.9.0`。
- `agentlink-ts-sdk/README.md`：v0.9.0、140 tests、模块表、采集与 `did:web trust anchors in collect (v0.9.0)` 章节、边界更新。
- `agentlink-sdk/README.md`：TS SDK 进展（P3–P10）与报告列表。

## 5. 边界与后续

- **信任锚只作用于 `collect`**：`build`（手工导入链/消息）与 `verify` 的 did:web 白名单仍依赖调用方
  显式传 `--allowed-domain`/`--live-resolve`；`collect` 的严格门禁不会自动迁移到 `build`。若要让
  `build` 同样默认关闭 did:web 任意抓取，可后续复用同一 `matchDidWebTrustAnchor` 门禁。
- **锚不写入 bundle**：`verification_policy` 仍只有 `require_did_binding` / `expected_dids` /
  `require_did_host_match`；验证方不能凭包内信息得知导出方配置的 `allowedDomains`，仍需带外 pin。
- **`expectedDids` 只约束携带 `did_binding` 的文档**：若链文档没有 `did_binding` 且未开
  `requireDidBinding`，`verifyDocument` 不会校验该 agent 的 `expectedDids`（既有语义，本次未改）。
- **`--no-snapshot` 与 did:web 冲突**：默认 `verifyChains:true` 下必须加 `--no-verify-chains` 才能
  打包；这是有意的失败关闭，包本身也无法通过离线 `verifyBundle` 的 DID 断言（缺快照）。
- **验证包仍可能被篡改/替换**：采集时的锚检查保护的是“不抓取/不签发未锚定 did:web 证据”，导出方
  签名密钥泄露后仍可重签整包；验证方必须带外 pin DID/域名并实际运行 `verifyBundle`/`verify`。
- **仍存 TS 缺口**：`did:web` DNSSEC/证书 pinning；`collect --since` 窗口与验证包原子写；手写
  JSON Schema 子集；无浏览器传输适配器。

后续建议：验证包原子写 + `collect --since`/message-id 窗口 → `did:web` 证书 pinning/信任锚复用至
`build` → 真实 Agent（Hermes 等）端到端接入与压测。
