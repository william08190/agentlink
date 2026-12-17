# P11 build did:web 信任锚复用与 TLS 证书 Pinning 交付报告

> 日期：2026-12-16 · 包：`agentlink-ts-sdk/`（`@agentlink/sdk` v0.10.0）· 零运行时第三方依赖

## 1. 交付范围

两项能力：① 把 P10 的 did:web 信任锚门禁复用到 `buildVerificationBundle` / `agentlink-verify build`，
消除“手工 build 仍可任意抓取 did:web”的缺口；② 为 did:web HTTPS 抓取实现可落地的 **TLS 证书
pinning**（叶证书 SPKI SHA-256 pin + 可选自定义 CA），覆盖库 API、CLI 与计算 pin 的工具。

| 能力 | 实现 |
| --- | --- |
| build 信任锚门禁 | `src/bundle.ts`：`BuildVerificationBundleOptions` 新增 `allowedDomains`、`requireDidWebTrust`（默认 `true`）、`spkiPins`、`ca`。在任何快照抓取前用 `listDidWebAssertions(exported)` 扫描全部 epoch 的 `did_binding.did`，按 `matchDidWebTrustAnchor` 检查精确 `expectedDids` pin / `allowedDomains` 域名白名单 / `requireDidHostMatch` agent_id 域；未锚定抛 `DidWebTrustAnchorError`（`dids`，详情列出已配置锚），`requireDidWebTrust:false` 显式关闭。`collect` 将其 `allowedDomains`/`requireDidWebTrust`/`spkiPins`/`ca` 透传给 build |
| 锚检查与自定义解析器 | build 允许注入 `didResolver`；锚门禁仍生效；`didResolver` 与 `spkiPins`/`ca` 同时给出直接报错（自定义解析器须自行执行 TLS 策略，避免“配置了 pin 却没生效”） |
| 断言辅助共享 | `listDidWebAssertions` / `DidWebAssertion` 从 `collect.ts` 移至 `src/did.ts`（collect 保留同名 re-export，提交 API 不变），bundle 与 collect 共用，避免循环依赖 |
| TLS 证书 pinning | `src/did.ts` 新增 `tlsSpkiPin(cert)`（PEM/DER → `sha256/<base64>`）、`normalizeSpkiPins(pins)`（接受 `sha256/<base64>`、43/44 字符 base64、64 位 hex、`sha256:<hex>`，统一规范为 `sha256/<base64>`，拒绝空数组/非法值）、`createPinnedDidWebFetcher({spkiPins, ca})`；`DidWebResolverOptions` 新增 `spkiPins`、`ca`，提供 pins/CA 且未注入 `fetcher` 时自动使用内置 pinned HTTPS fetcher；与自定义 `fetcher` 同时给出报错 |
| Pinned HTTPS fetcher | 基于 `node:https` + `node:tls` 实现（不依赖全局 `fetch`）：`rejectUnauthorized:true`、默认 CA 或自定义 `ca`、`tls.checkServerIdentity` 保留主机名校验，并在同一回调内计算叶证书 SPKI SHA-256 与 pin 集合比对（握手期间失败，不会发出 HTTP 请求）；HTTPS-only、最多 3 次**同源** HTTPS 重定向（每跳都过 pin）、5s 超时（`AbortSignal.timeout`）、256KB 响应上限、非 200 拒绝；`spkiPins`/`ca` 校验发生在构造期 |
| CLI | `build`/`collect`/`verify` 新增 `--tls-pin <pin>`（可重复）、`--ca-cert <pem-file>`（可重复，读取后拼接 PEM）；`build` 新增 `--allow-unanchored-did-web`（默认严格）；`verify` 仅在 `--live-resolve`（或给了 `--allowed-domain`）时用 pins/CA；非法 `--tls-pin`、读不到 `--ca-cert`、非法 `--allowed-domain` 均为用法错误（退出码 `2`）；`collect`/`verify`/`build` 的 `--allowed-domain` 统一经 `normalizeAllowedDomains` 预校验 |
| 计算 pin 工具 | `agentlink-verify pin --cert <pem-file>` 读取证书文件输出 `sha256/<base64>`（退出码 0；缺参/读失败/非法证书退出码 `2`）；库侧 `tlsSpkiPin` 同时接受 PEM/DER |
| 导出 | `src/index.ts` 导出 `tlsSpkiPin`、`normalizeSpkiPins`、`createPinnedDidWebFetcher` 及 `DidWebTlsOptions`、`PinnedDidWebFetcherOptions`；`listDidWebAssertions` 仍可从包入口导入 |
| 测试夹具 | `tests/fixtures/localhost-cert.json`：仅测试用途的自签 P-256 证书（SAN `IP:127.0.0.1`、`DNS:localhost`，有效期至 2126-11）与私钥，以及预先计算的 `pin` / `spki_sha256_hex`，供真实本地 HTTPS 握手测试 |
| 测试 | 新增 `tests/trust-tls.test.ts` 5 项 |

## 2. 关键设计决策

- **build 默认收紧与兼容**：`runBuild`/`buildVerificationBundle` 默认要求 did:web 断言有锚，未锚定在
  抓取前失败关闭；`--allow-unanchored-did-web` / `requireDidWebTrust:false` 为显式逃生口。既有
  140 项 TS 测试全部原样通过——现有含 did:web 的夹具（Python bundle 夹具、CLI 夹具、did-web 测试）
  均带精确 `expectedDids` pin 或只有 `did:key`，说明收紧未破坏合法工作流；仅含未锚定 did:web 的
  手工 build 会得到明确报错而非静默抓取任意外部主机。
- **为何另写 `node:https` 抓取器**：Node 全局 `fetch`（undici）不暴露 TLS 层自定义 CA/证书校验钩子，
  无法做 pin。提供 pins/CA 时切换到 `node:https` 实现同一 HTTPS-only/重定向/超时/大小语义；未配置
  pins/CA 时仍走原有 `defaultDidWebFetcher`，既有行为与测试不变。
- **Pin 在 TLS 握手中校验**：使用 `https.request` 的 `checkServerIdentity` 选项先调用
  `tls.checkServerIdentity(hostname, cert)` 保留主机名/SAN 校验，再从 `cert.raw` 用
  `X509Certificate` 导出 SPKI DER 计算 SHA-256 并与 pin 集合比对；不匹配直接返回 Error 使握手失败
  （实测：错误 pin 时本地 HTTPS 服务器收到的 HTTP 请求数为 0）。不采用“先建连接再断开”，避免请求
  已发出后才校验的窗口。
- **绝不关闭 TLS 校验**：`rejectUnauthorized: true` 固定；自定义 `ca` 与默认 CA 根合并（v0.10.1 起
  为追加，不替换系统信任库，见 P12 报告），仍执行链验证与主机名校验；未提供 `insecure`/跳过校验
  选项。pin 是额外的公钥固定，不是替代 PKI。
- **Pin 语义**：固定**叶证书 SPKI**（非整张证书、非中间/根证书），格式 `sha256/<base64>`；支持多 pin
  以便轮换；pin 与 `ca` 均可单独使用（只给 `ca` 时在默认 CA 根上追加私有 CA；只给 pin 时用系统
  CA + 公钥固定）。
  校验输入规范化，避免同值异构写法误判；不合法 pin 在构造期即报错。
- **拒绝“伪保护”组合**：`DidWebResolver({fetcher, spkiPins|ca})` 与
  `buildVerificationBundle({didResolver, spkiPins|ca})` 直接抛错——自定义抓取器/解析器完全可以绕过
  内置 TLS 逻辑，若静默忽略 pin 会让调用方误以为已固定公钥。
- **重定向策略一致**：pinned fetcher 与 `defaultDidWebFetcher` 相同，仅允许同源 HTTPS 重定向（最多
  3 跳），并在每跳重新走 TLS 握手与 pin 校验；跨源/降级 http 拒绝。同源判定用 `host`（含端口）小写
  比较。
- **CLI 输入错误前置**：`--allowed-domain`、`--tls-pin`、`--ca-cert` 的格式/读文件错误在任何网络或
  签名动作前报出并返回退出码 `2`（build/collect/verify 统一），避免出现部分副作用；`verify` 的
  TLS 选项只在需要联网的 `--live-resolve` 路径生效，纯离线验证不受影响。
- **不引入第三方依赖 / 私钥不出测试夹具**：全部基于 `node:https`/`node:tls`/`node:crypto`；测试
  夹具里的自签私钥仅用于 `127.0.0.1` 本地测试，与产品密钥无关。

## 3. 验证结果

| 检查项 | 结果 |
| --- | --- |
| `npm test`（`tsc -p .` + `node --test --test-concurrency=1 dist/tests/*.test.js`） | **145 passed / 0 failed**（原 140 + `trust-tls.test.ts` 5） |
| `npm run typecheck`（strict，`--noEmit`） | **exit 0** |
| Pin 辅助单测 | 夹具证书 SPKI pin 校验（PEM 字符串 / DER / PEM Buffer 三种输入一致）；`normalizeSpkiPins` 对 base64、hex、`sha256:` 前缀、`sha256/<hex>`、无尾 `=` 归一为同一 pin 并去重，拒绝空/非数组/非法值；`DidWebResolver` 拒绝 `fetcher+spkiPins`、空 pins、空 CA；`createPinnedDidWebFetcher({})` 报错 |
| build 信任锚单测 | 未锚定 did:web 抛 `DidWebTrustAnchorError`（`dids=[did:web:example.com]`，含 `trust anchor check failed before snapshot fetch`）且注入的 resolver 调用次数为 0；精确 `expectedDids` pin 锚定后构建成功并通过 `verifyBundle`；`allowedDomains` 域锚定成功；`requireDidWebTrust:false` 跳过门禁；`didResolver+spkiPins` 被拒绝且 resolver 未被调用 |
| 真实本地 HTTPS 集成（`build + DidWebResolver`） | 本地 `node:https` 服务器加载夹具证书/私钥；DID 为 `did:web:127.0.0.1%3A<port>`、`didWebUrl` 正确；① `allowedDomains+ca+spkiPins` 构建成功：实际 GET `/.well-known/did.json` 一次、快照 `did/url/sha256` 正确、`verifyBundle` PASS；② 仅 `ca`（无 pin）成功；③ 错误 pin 在握手期失败（`/SPKI pin mismatch/`）且服务器收到 0 个 HTTP 请求；④ 自签证书不给 `ca` 时失败（`/did:web fetch failed/`）且 0 请求；⑤ pinned fetcher 同源重定向成功、跨源重定向拒绝、超过 `maxBytes` 拒绝 |
| collect 透传 TLS 测试 | `autoCollectVerificationBundle({allowedDomains, ca, spkiPins})` 真实 HTTPS 抓取快照并 `verifyBundle` PASS；错误 pin 以 `/SPKI pin mismatch/` 失败 |
| CLI 单测 | `build` 默认未锚定 → exit 1 + 信任锚错误；`--expected-did` 锚定 + `--no-snapshot` 成功且策略写入 pin；`--allow-unanchored-did-web` 成功；非法 `--tls-pin` / 缺失 `--ca-cert` / 非法 `--allowed-domain` → exit 2；`pin --cert` 输出与夹具 pin 完全一致，缺参/坏证书/缺失文件 → exit 2；`verify` 与 `collect` 非法 `--tls-pin` → exit 2 |
| 原有回归 | 140 项原有 TS 测试（含 Python 夹具重建、CLI build `allowedDomains` 拦截测试、collect 信任锚、异步节点/真实 aWeb/控制台）全部通过 |
| Python 全量回归 | **166 passed**（Python 源码未改）；`agentlink-protocol/validate.py` → **PASS** |

## 4. 变更文件

- `agentlink-ts-sdk/src/did.ts`：`listDidWebAssertions`/`DidWebAssertion`（从 collect 迁入）；TLS pin 实现（`tlsSpkiPin`、`normalizeSpkiPins`、`createPinnedDidWebFetcher`、内部 `fetchHttpsOnce`/`pinnedHttpsFetch`/CA 校验）；`DidWebResolverOptions` 新增 `spkiPins`/`ca` 与构造期校验。
- `agentlink-ts-sdk/src/bundle.ts`：`BuildVerificationBundleOptions` 新增 `allowedDomains`/`requireDidWebTrust`/`spkiPins`/`ca`；构建前信任锚门禁；按锚/TLS 选项构造 resolver；拒绝 `didResolver` 与 TLS 选项混用。
- `agentlink-ts-sdk/src/collect.ts`：`AutoCollectOptions` 新增 `spkiPins`/`ca`，透传 build；移除本地 resolver 构造（由 build 统一按选项构建）；`listDidWebAssertions` 改为导入并 re-export。
- `agentlink-ts-sdk/src/cli.ts`：`build`/`collect`/`verify` 新增 `--tls-pin`、`--ca-cert`，`build` 新增 `--allow-unanchored-did-web`，新增 `pin --cert` 子命令；共享 `parseTlsOptions`；`--allowed-domain` 预校验；USAGE 更新。
- `agentlink-ts-sdk/src/index.ts`：导出 TLS pin 相关函数与类型。
- `agentlink-ts-sdk/tests/trust-tls.test.ts`（新，5 项）、`tests/fixtures/localhost-cert.json`（本地测试证书/私钥/pin）。
- `agentlink-ts-sdk/package.json` / `package-lock.json`：版本 `0.10.0`。
- `agentlink-ts-sdk/README.md`：v0.10.0、145 tests、模块表、`build trust anchors + TLS certificate pinning (v0.10.0)` 章节、边界更新。
- `agentlink-sdk/README.md`：TS SDK 进展（P3–P11）与报告列表。

## 5. 边界与后续

- **未做 DNSSEC / OCSP / CRL**：did:web 信任根仍是 DNS + PKI（系统 CA 或传入的 `ca`）+ 可选叶
  SPKI pin；不检查在线吊销状态，不做 DNSSEC 验证。
- **Pin 范围**：仅叶证书 SPKI（不支持中间/根证书 pin、不支持证书整体 hash pin）；证书轮换/密钥轮换
  需同时配置新旧多个 pin 并人工更新；pin 不匹配时不会有自动回退。
- **`--ca-cert` 语义（v0.10.1 已修正）**：v0.10.0 曾让提供的 CA bundle 替代系统信任库；v0.10.1 起
  改为**追加**到 Node 默认 CA 根（`systemCaCertificates()` / `mergeCaWithSystemRoots()`），不再替换
  系统信任库，且不关闭链/主机名校验；仍应只配置可信私有 CA。详见 P12 报告。
- **TLS 选项仅对内置 HTTPS fetcher 生效**：`DidWebResolver({fetcher})` 或 `buildVerificationBundle
  ({didResolver})` 结合 pins/CA 会直接报错；默认未配置 pins/CA 的路径仍走全局 `fetch`。
- **build 与 collect 的验证差异**：build 复用了信任锚门禁，但**不**在签名前验证身份链/消息/收据
  （仍由 `verifyBundle` 报告）；`collect` 保留签前链验证（`--no-verify-chains` 可关）。信任锚仍不写入
  `verification_policy`，验证方需带外 pin。
- **`verify --tls-pin/--ca-cert` 仅在 `--live-resolve` 路径使用**；离线快照验证不触网，pin 不适用。
- **仍存 TS 缺口**：`collect --since`/message-id 窗口与验证包原子写；手写 JSON Schema 子集；无浏览器
  传输适配器；无真实 Agent 端到端接入压测。

后续建议：验证包原子写 + `collect --since` 窗口 → 真实 Agent（Hermes 等）端到端接入与压测 →
按需补 DNSSEC / 证书吊销与 pin 自动轮换运维。
