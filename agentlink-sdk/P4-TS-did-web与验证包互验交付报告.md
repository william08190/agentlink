# P4 TS did:web 与验证包互验 交付报告

> 日期：2026-12-16 · 包：`agentlink-ts-sdk/`（`@agentlink/sdk` v0.3.0）· 零运行时第三方依赖

## 1. 交付范围

补齐 TypeScript SDK 与 Python SDK 的最后两块协议能力：**`did:web` 解析/信任锚**与**离线验证包构建/核验**
（SPEC §12.5 / §12.6），实现双向互验：TS 能离线验证 Python 生成的验证包，TS 构建的验证包可由 Python
`verify_bundle` 验证通过。

| 能力 | 实现 |
| --- | --- |
| did:web URL 推导 | `didWebUrl`：`did:web:<host>` → `https://<host>/.well-known/did.json`；`did:web:<host>:<path...>` → `https://<host>/<path...>/did.json`；端口 `%3A`；忽略 `#fragment`；拒绝 `..`、编码斜杠/问号、userinfo、非法端口、非 ASCII、畸形百分号编码；路径编码与 Python `quote(safe="-._~")` 逐字符一致 |
| DID 文档选键 | `ed25519PublicFromDidWebDocument`：`doc.id` 必须等于基址、拒绝 `deactivated`/重复 id/错误 controller/越权 id；支持 `publicKeyMultibase`（`z` base58btc / `u` base64url，须 `0xed01`+32B）、`publicKeyJwk`（OKP Ed25519，拒私钥 `d`）、旧版 `publicKeyBase58`；`assertionMethod` 引用/内嵌对象授权过滤；`#fragment` 精确选键；无 fragment 必须唯一 Ed25519 断言键，多键报 ambiguous |
| 离线快照 | `SnapshotDidResolver`：校验快照 `did` 为基址、`document.id == did`、`sha256 == canonicalSha256(document)`、去重；未知 DID 报 `no offline DID document snapshot`；永不触网 |
| 在线 HTTPS resolver | `DidWebResolver`（async）：可注入 `fetcher(url, timeoutMs, maxBytes)`，默认 `defaultDidWebFetcher` 使用 Node 全局 `fetch`：仅 HTTPS、`redirect: "manual"` 强制同源 HTTPS 重定向（最多 3 跳）、超时 `AbortSignal.timeout`、流式读取 256KB 上限、HTTP 非 200 拒绝；TTL 缓存（默认 300s，注入 `clock`）、并发去重 `inflight`、`invalidate`/`clear`/`forceRefresh`、`allowedDomains` 白名单（精确/子域，抓取前拒绝）；`toSnapshotResolver(dids)` 把在线结果转为同步 resolver 供身份链/验证包同步校验 |
| DID 断言与信任锚 | `buildDidBinding`/`verifyDidBinding` 支持 did:key 与 did:web（did:web 必须传同步 `resolver`，缺失明确失败；`requireDidHostMatch` 要求 DID 主机等于 `agent_id` 域名，端口/`443` 归一）；`resolveDidPublicKey` 统一分派；`did:aw` 明确不支持 |
| 身份链路贯通 | `verifyDocument` / `buildProof` / `verifyChain` / `IdentityStore.migrate` / `IdentityStore.verify` / `IdentityRegistry.publish` / `verify` 全部透传 `resolver` 与 `requireDidHostMatch`；错误归口 `ERR_DID_ASSERTION_INVALID` |
| 验证包构建 | `buildVerificationBundle`（async）：校验 chains / exporter 最新文档签名密钥与 keystore 一致；自动发现链与 `expectedDids` 引用的 did:web 并抓取快照（可注入 `didResolver` / `snapshotDidWeb:false`）；拒绝 E2EE 加密信封；规范化 `{envelope, receipts}`；`content_digest = sha256(canonical JSON without manifest)`；`manifest.signature` 为 §7 Ed25519（sign `canonicalJson(payload)`），字段与 Python `agentlink/bundle.py` 完全一致 |
| 验证包核验 | `verifyBundle`（sync，默认离线）：格式校验、`did_documents` 快照完整性、manifest payload/digest/signature（必须导出方最新文档密钥且 key_id/epoch 匹配）、逐条身份链 `verifyChain`（policy + 验证方参数覆盖/加严、`expectedDids` pin、host-match）、消息 envelope 结构/sender 链/§7 签名/重复 message_id、收据 schema/`message_id`/签名 actor 链与验签；`BundleVerification` 提供 `ok/checks/summary/errors`、`toText()` PASS/FAIL、`toJSON()`；畸形输入返回失败报告不崩溃 |
| 结构校验补充 | `validateReceiptStructure` 镜像 `receipt.schema.json`（state 枚举、UUIDv7、actor、occurred_at、detail/error_code、signature 结构、additionalProperties:false）；`json.ts` 增加 `sha256Hex`/`canonicalSha256` |

## 2. 关键设计决策

- **同步校验 + 异步取数分离**：`verifyDocument/verifyChain/verifyBundle` 保持同步且默认**不触网**
  （只读包内快照 / 注入的同步 resolver），fail-closed；需要在线复核 did:web 时显式
  `await new DidWebResolver(...).toSnapshotResolver(dids)` 或 `await resolver.resolvePublicKey(did)`，
  避免同步接口隐式发网络请求。`buildVerificationBundle` 需要抓快照因此为 async。
- **验证方策略可覆盖**：包内 `verification_policy` 只是导出方声明；`verifyBundle` 的
  `expectedDids` / `requireDidBinding` / `requireDidHostMatch` 可加严或覆盖，`resolver` 可替换快照解析器。
- **快照与 manifest 双保险**：DID 快照篡改会同时触发 `did_documents` 校验失败（url/id/sha256）和
  manifest 摘要/签名失败；即使攻击者重算 digest，也因缺导出方私钥无法通过 manifest 验签。
- **线格式零分歧**：字段名全部沿用 Python 的 snake_case（`bundle_type/created_at/exporter/verification_policy/expected_dids/did_documents/messages/manifest/payload/content_digest`），
  canonical JSON 与 Ed25519 确定性保证同输入可重建**逐字节相同**的 bundle。

## 3. 跨语言互验证据

| 方向 | 证据 |
| --- | --- |
| Python 包 → TS 验证 | `tests/fixtures/python-bundle.json` 为 Python `build_verification_bundle` 生成（含 2 epoch did:web 断言链 + did:key 协作方链 + did:web 快照 + 签名消息 + 签名/未签名收据 + manifest）。TS `verifyBundle(bundle)` **PASS**：format / did_documents / manifest / identities / message[0] 全通过，summary 为 agents=2、did_documents=1、messages=1、receipts=2、signed_receipts=1 |
| Python 包 → TS 重建 | TS 用同一 keystore（由夹具种子恢复）、同输入、同 `createdAt`、stub did:web resolver 调用 `buildVerificationBundle`，结果与 Python 夹具 **deepEqual / canonicalJson 完全相等**（含确定性 manifest 签名） |
| TS 包 → Python 验证 | TS 用全新生成密钥构建 did:web 身份链 + did:web 文档快照 + 签名消息 + 签名收据 + 验证包（`/tmp/ts-bundle.json`），Python `verify_bundle(..., require_did_binding=True, require_did_host_match=True)` 返回 **ok=True**，输出 PASS 报告 |
| did:web 真实网络 | TS `DidWebResolver` 默认 HTTPS fetch 成功解析 `did:web:veramo.io#root-2`（legacy base58）与 `#root-3`（multibase），两者得到同一 Ed25519 公钥；`#root-1`（secp256k1）与 `did:web:identity.foundation`（仅 P-256）被拒（测试在线执行，离线自动 skip） |

## 4. 验证结果

| 检查项 | 结果 |
| --- | --- |
| `npm test`（`tsc -p .` + `node --test dist/tests/*.test.js`） | **72 passed / 0 failed**（P3/P4 已有 52 + did-web 10 + bundle 10） |
| `npm run typecheck`（strict，`--noEmit`） | **exit 0** |
| Python 全量回归 | 未改动 Python 源码（基线 166 passed）；仅新增 TS 夹具 |
| TS↔Python 互验实跑 | 双向通过（见 §3） |

新增测试覆盖点：

- **`tests/did-web.test.ts`（10）**：URL 推导向量与 18 类非法/注入 DID 拒绝（含与 Python 一致的路径转义）；多编码（z/u multibase、JWK、legacy base58、vk2020）与非法密钥材料；fragment 选键/歧义拒绝/assertionMethod 授权/内嵌对象/混合 P-256+Ed25519；10 类文档结构异常；`SnapshotDidResolver` 完整性/未知 DID/重复/坏摘要；`DidWebResolver` 缓存 TTL/invalidate/forceRefresh/ttl=0、多种 fetcher 返回类型、畸形返回、allowedDomains 抓取前拒绝、网络错误/自定义错误、大小限制；`toSnapshotResolver` + `verifyDidBinding` 域名匹配/缺失 resolver/不匹配；身份文档/链/迁移在 did:web 快照下验证（含无快照 `ERR_DID_ASSERTION_INVALID`、expectedDid 错误、host mismatch）；默认 fetcher 拒绝 http/file；真实 veramo.io 在线样本。
- **`tests/bundle.test.ts`（10）**：离线验证 Python 夹具 bundle 与报告字段；TS 重建与 Python bundle 逐字节一致；manifest 篡改（内容/策略/DID 文档/重算 digest+payload 后伪造签名）；身份链篡改；快照 sha/url/重复/缺快照（离线失败 + 注入 sync resolver 通过）；策略覆盖与 expectedDid pin、强制 requireDidBinding、did:web host mismatch；builder 校验（keystore 不匹配/缺 exporter/加密信封/非法 expectedDids/非法 chains）与 did:web 自动快照发现；消息/收据完整失败矩阵（无签名、篡改、重复 id、schema 非法、发送方链缺失、收据 schema/id 不匹配/签名篡改/actor 链缺失、加密信封注入）；畸形输入不崩溃；文本/JSON 报告。

## 5. 变更文件

- `agentlink-ts-sdk/src/did.ts`：重写扩展为 did:key + did:web（URL、文档解析、`SnapshotDidResolver`、`DidWebResolver`、默认 HTTPS fetcher、`verifyDidBinding` resolver/host-match、`resolveDidPublicKey`、`DidResolutionError`）。
- `agentlink-ts-sdk/src/identity.ts`：`verifyDocument/verifyChain/buildProof/IdentityStore.migrate/IdentityRegistry` 透传 `resolver` 与 `requireDidHostMatch`。
- `agentlink-ts-sdk/src/json.ts`：`sha256Hex`、`canonicalSha256`。
- `agentlink-ts-sdk/src/validate.ts`：`validateReceiptStructure`。
- `agentlink-ts-sdk/src/bundle.ts`：新增验证包构建/核验。
- `agentlink-ts-sdk/src/index.ts`：导出新 API 与类型。
- `agentlink-ts-sdk/tests/did-web.test.ts`、`tests/bundle.test.ts`、`tests/fixtures/python-bundle.json`。
- `agentlink-ts-sdk/package.json` / `package-lock.json`：版本 `0.3.0`。
- `agentlink-ts-sdk/README.md`、`agentlink-sdk/README.md`：用法、模块、互操作、测试计数与边界。

## 6. 已知边界与后续

- **无 TS 验证包 CLI**：目前仅库 API（`buildVerificationBundle` / `verifyBundle`）；Python 侧有 `tools/verify_bundle.py`。
- **同步身份/验证接口不触网**：did:web 在线校验必须显式 `await DidWebResolver.toSnapshotResolver()` 后再传入同步校验函数；`DidWebResolver.resolveDocument/PublicKey` 本身为 async。未提供「同步接口内部自动网络解析」。
- **did:web 信任根**：DNS + TLS + 系统 CA，无 DNSSEC/证书 pinning（与 Python 一致）；默认 fetcher 依赖 Node ≥ 20 全局 `fetch`。
- **快照时效**：包内快照只证明导出时刻的 DID 文档；在线复核需重新抓取快照/使用外部 resolver，不验证快照 `retrieved_at` 新鲜度。
- **验证包策略不可当信任根**：验证方仍应通过 `expectedDids` / `requireDidBinding` / `requireDidHostMatch` / `resolver` 带外 pin；验证包只校验快照自洽与 manifest 签名。
- **仍为手写结构校验**：`validateEnvelopeStructure` / `validateReceiptStructure` 镜像 v1 schema，未引入 AJV；schema 变更需同步。
- **未移植**：aWeb 传输适配器、控制台、TS 侧真实 aWeb E2EE 集成测试、旧版裸 base64 E2EE 签名单测（Python 侧覆盖）。
- **性能/DoS**：`DidWebResolver` 有单文档 256KB 与 5s 超时，但无全局抓取并发上限；verifyBundle 对超大包未设大小限制（调用方需自行控制输入）。

后续建议：TS/aWeb 传输适配器（真实服务器端到端）→ TS 验证包 CLI（复用同一套 API）→ TS E2EE legacy 向量与真实 aWeb 集成。
