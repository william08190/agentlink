# P12 --ca-cert 追加系统信任库交付报告

> 日期：2026-12-16 · 包：`agentlink-ts-sdk/`（`@agentlink/sdk` v0.10.1）· 零运行时第三方依赖
> 完整边界说明：`CA-CERT追加系统信任库边界说明.md`

## 1. 背景与交付范围

P11 的已知边界：`--ca-cert` / `ca` 提供给 `node:https` 的 `ca` 选项会**替换** Node 的系统信任库，
导致配置私有 did:web CA 后无法再验证使用公共 CA 的其他 did:web 主机。本次把该边界补上：**自定义
CA 与 Node 默认 CA 根合并（追加），不再替换系统信任库**，同时保留原有链验证、主机名校验与 pin 行为。

| 能力 | 实现 |
| --- | --- |
| 默认 CA 根读取 | `src/did.ts` 新增 `systemCaCertificates()`：通过命名空间导入 `node:tls` 并特性检测 `tls.getCACertificates("default")`（Node ≥ 22.15，包含 bundled Mozilla 根、系统信任库与 `NODE_EXTRA_CA_CERTS`）；不可用时回退到 `tls.rootCertificates`（Node 20/22 早期也可加载模块，不因缺失命名导出而崩） |
| 合并语义 | 新增 `mergeCaWithSystemRoots(ca)`：校验自定义 CA 后，返回「默认 CA 根 + 自定义 PEM」的数组，按 `trim()` 内容去重，保留原始 PEM；接受 `string` / `Buffer` / 数组（数组内 `Buffer` 转为 UTF-8 PEM）；空/无 `-----BEGIN CERTIFICATE-----` 的输入抛 `DidResolutionError` |
| Pinned HTTPS fetcher | `createPinnedDidWebFetcher` 在提供 `ca` 时先算出 `effectiveCa = mergeCaWithSystemRoots(customCa)` 再传给 `https.request({ ca: effectiveCa, rejectUnauthorized: true, ... })`；不提供 `ca` 时保持原默认信任库；`spkiPins` 校验、同源重定向、超时/大小上限不变 |
| `DidWebResolver` | 构造期校验 `ca`（现要求 PEM 证书）；`spkiPins`/`ca` 仍不能与自定义 `fetcher` 混用 |
| CLI | `parseTlsOptions` 读取每个 `--ca-cert` 文件后校验包含 `-----BEGIN CERTIFICATE-----`，不合法立即报错并退出码 `2`；USAGE 明确 `--ca-cert` 为「appends to Node's default CA roots (does not replace them)」 |
| 导出 | `src/index.ts` 导出 `systemCaCertificates`、`mergeCaWithSystemRoots` |
| 文档 | TS README（v0.10.1、146 tests、`ca` 语义与边界）；Python SDK README 进展与报告列表；P11 报告中过时的「替换系统信任库」描述已加 v0.10.1 修正说明并指向本报告 |
| 测试 | `tests/trust-tls.test.ts` 新增 1 项（共 6 项）：默认根保留、自定义 CA 追加、去重/数组/Buffer、非 PEM 拒绝、CLI 非法 CA 文件退出码 `2` |

## 2. 关键设计决策

- **为什么不用 `ca` 直接拼接固定列表**：Node 实际默认信任根取决于运行时（`--use-system-ca`、
  `--use-bundled-ca`、`NODE_EXTRA_CA_CERTS`、OpenSSL 默认路径等）。`tls.getCACertificates("default")`
  正是 Node 为默认 TLS 客户端返回的 CA 集合，直接在其后追加自定义 PEM 与“未传 `ca` 时 Node 默认行为”
  等价，同时保留用户环境通过 `NODE_EXTRA_CA_CERTS` 注入的企业根。
- **兼容旧 Node 的加载安全**：`getCACertificates` 在 v22.15 才加入；采用 `import * as nodeTls` +
  运行时 `typeof` 检测，避免在 Node 20/22 早期静态命名导入失败；回退到 `tls.rootCertificates`
  （仅 bundled 根），并在 README 边界标明该回退不包含系统库/NODE_EXTRA_CA_CERTS。
- **去重但不改证书内容**：对默认根与自定义证书按 `trim()` 去重，避免同一 CA 在多个来源重复出现；
  输出仍为 PEM 字符串数组，保持 Node `ca` 选项语义。自定义证书在前/后顺序不影响校验，默认根在前
  便于调试与断言。
- **只追加可信根，不放松校验**：`ca` 不是“跳过证书验证”；`rejectUnauthorized: true` 与
  `tls.checkServerIdentity` 原样保留，pin 仍在同一 TLS 握手回调内校验且失败不发 HTTP 请求。
- **提前拒绝坏 CA**：`normalizeCaOption` 要求非空且含 PEM 证书标记（`-----BEGIN CERTIFICATE-----`），
  库调用在构造期、CLI 在参数解析阶段就失败（退出码 `2`），避免到实际握手才报模糊 OpenSSL 错误；
  CA 仍只支持 PEM（不支持 DER CA 文件）。
- **不改验证包格式/Python 互验**：CA/pins/trust anchors 都只属于采集/抓取侧策略，不写入
  `verification_policy`，Python 166 项与协议校验不受影响。

## 3. 验证结果

| 检查项 | 结果 |
| --- | --- |
| `npm test`（`tsc -p .` + `node --test --test-concurrency=1 dist/tests/*.test.js`） | **146 passed / 0 failed**（原 145 + 新增 CA 追加测试 1；`trust-tls.test.ts` 共 6 项） |
| `npm run typecheck`（strict，`--noEmit`） | **exit 0** |
| CA 追加单测 | `systemCaCertificates()` 返回非空默认根；`mergeCaWithSystemRoots(CERT.cert)` 长度 = 去重默认根数 + 1，且**每一个默认根均保留**、自定义证书存在；`[Buffer.from(CERT.cert), CERT.cert]` 与单字符串结果等长（去重生效）；`""` / `"not a certificate"` / `["cert", "nope"]` / `[]` 均抛 `ca must be a non-empty PEM certificate...`；`new DidWebResolver({ca:"not a certificate"})` 同步报错 |
| 本地 HTTPS 回归 | 既有 `ca: CERT.cert`（自签本地证书）真实握手测试继续通过：`build` 构建+快照+`verifyBundle` PASS；仅 `ca` 成功；错误 pin 0 HTTP 请求失败；无 `ca` 自签失败；`collect` 透传 pins/CA 成功 |
| CLI 单测 | `--ca-cert bad-ca.pem`（内容非 PEM）→ exit 2 + `does not contain a PEM certificate`；缺失文件 exit 2；非法 `--tls-pin`/`--allowed-domain` 仍 exit 2；`pin --cert`/`build`/`verify`/`collect` 既有场景全部通过 |
| 原有回归 | 145 项原有 TS 测试全部通过（含信任锚、异步节点、真实 aWeb 集成、控制台、Python 夹具互验） |
| Python 全量回归 | **166 passed**（Python 源码未改）；`agentlink-protocol/validate.py` → **PASS** |

## 4. 变更文件

- `agentlink-ts-sdk/src/did.ts`：`node:tls` 改为命名空间导入；`systemCaCertificates`、`mergeCaWithSystemRoots`；`normalizeCaOption` 增加 PEM 校验；`createPinnedDidWebFetcher` 使用合并后的 CA 数组；`fetchHttpsOnce`/`pinnedHttpsFetch` 的 `ca` 参数收窄为 `string[] | undefined`；注释更新为追加语义。
- `agentlink-ts-sdk/src/index.ts`：导出 `systemCaCertificates`、`mergeCaWithSystemRoots`。
- `agentlink-ts-sdk/src/cli.ts`：`parseTlsOptions` 对每个 `--ca-cert` 文件做 PEM 标记校验；USAGE 说明追加而非替换。
- `agentlink-ts-sdk/tests/trust-tls.test.ts`：新增 CA 追加测试与 CLI 坏 CA 文件断言（共 6 项）。
- `agentlink-ts-sdk/package.json` / `package-lock.json`：版本 `0.10.1`。
- `agentlink-ts-sdk/README.md`：v0.10.1、146 tests、模块表、`ca` 追加语义、错误与边界说明。
- `agentlink-sdk/README.md`：TS SDK 进展（P3–P12）与报告列表。
- `agentlink-sdk/P11-build信任锚与TLS证书Pinning交付报告.md`：修正 CA 语义描述并指向本报告。

## 5. 边界与后续

- **旧 Node 回退**：无 `tls.getCACertificates` 的 Node（< 22.15）只能回退到 bundled
  `tls.rootCertificates`，不会合并系统信任库或 `NODE_EXTRA_CA_CERTS`；要在旧运行时使用私有 CA，
  仍可依赖 pin（SPKI）或升级 Node。
- **CA 仍必须是 PEM**：`ca`/`--ca-cert` 拒绝 DER/非证书内容；多证书可放在同一 PEM 文件或用数组/
  重复 `--ca-cert` 提供，合并结果去重；`ca` 是信任根集合的追加，任何加入的 CA 都会被视为可信根，
  只应配置可信私有 CA。
- **Trust store 行为取决于 Node 启动选项**：`tls.getCACertificates("default")` 返回的内容随
  `--use-system-ca`/`--use-bundled-ca`/`NODE_EXTRA_CA_CERTS` 等环境变化；本项目不另行读取系统
  CA 路径或做 DNSSEC/OCSP/CRL。
- **既有 P11 边界仍有效**：pin 仅叶证书 SPKI（无中间/根 pin、手动轮换）；TLS 选项仅内置 HTTPS
  fetcher；自定义 fetcher/resolver 不得混用 pins/CA；`build` 不验证身份链、信任锚不写入验证包；
  `--live-resolve` 外 TLS 选项不生效。

后续建议：验证包原子写 + `collect --since`/message-id 窗口 → 真实 Agent（Hermes 等）端到端接入与
压测 → 按需补 DNSSEC/证书吊销与多 CA 运维。
