# P7 TS 控制台与验证包自动采集交付报告

> 日期：2026-12-16 · 包：`agentlink-ts-sdk/`（`@agentlink/sdk` v0.6.0）· 零运行时第三方依赖

## 1. 交付范围

补齐 TypeScript SDK 两项能力：**验证包自动采集**（身份链/收件箱/收据/网关审计 → 清单签名验证包，
含 `agentlink-verify collect` CLI）与 **人类控制台**（`agentlink-console`：状态摘要、自包含 HTML 报告、
本地多用户 Web 控制台、策略编辑、CSRF、审计日志），功能与 Python `tools/console.py` 及
`verify_bundle.py` 手工导入路径对齐，并消除“手工拼装 messages JSON”的断点。

### 1.1 验证包自动采集（`src/collect.ts` + `cli collect`）

| 能力 | 实现 |
| --- | --- |
| 身份链合并 | `collectIdentityChains({chains?, identityPaths?, registryPaths?, chainPaths?})`：支持 `IdentityStore` 文件（`{agent_id,docs,proofs}`）、`IdentityRegistry` 文件（`{chains:{aid:chain}}`）、单链/链数组文件、内存链；按 `agent_id` 去重：更高 epoch 胜出（warning 记录替换）、相同链静默忽略、更旧/同 epoch 冲突保留先者并 warning；畸形条目 warning 忽略 |
| 收件箱采集 | `collectMessagesFromTransport(transport, {crypto?, limit=200, onlyUnread=false, knownSenders?})`：调用 `transport.receive(limit, onlyUnread)`（AwebAdapter 传 `--show-all` 含已读历史）；仅保留 `protocol:"agentlink"` 且带 §7 签名对象的信封；`al-e2ee-v1` 密文用 `CryptoContext.openEnvelope` 解密（解密后内层仍须有 §7 签名）；跳过并计数：非 AgentLink 邮件、无 crypto 的密文、解密失败、无签名、结构畸形、重复 `message_id`、发送方无已采集身份链；**通过筛选但签名/结构被篡改的消息保留**，交由 `verifyBundle` 报 FAIL 而不是隐藏 |
| 收据文件 | `collectReceiptsFromPaths(paths)`：支持 `.json`（单条/数组/`{receipts:[...]}`）与 `.jsonl`/`.ndjson` 与目录（递归、仅收据扩展名、排序确定）；坏 JSONL 行 warning 忽略，坏 JSON 文件抛错；缺失路径报 `receipts path not found` |
| 审计合成收据 | `receiptsFromAuditLog(stateDir, actor)`：读取 `<stateDir>/audit.jsonl` 网关审计记录（`message_id`/`states_visited`/`ts`），按 `(message_id,state)` 去重合成**未签名**收据（`state` 小写白名单、`actor` 默认导出方、`detail:"gateway audit"`）；缺少审计文件只 warning；`stateDir` 不存在在 `autoCollect` 中抛错 |
| 收据挂载 | 收据须过 `validateReceiptStructure`、`message_id` 命中已采集消息、带 `signature` 时 `actor` 必须拥有已采集身份链；按消息规范化 JSON 去重；未匹配/非法/缺签名者链路均计入 `receiptsSkipped` 并（部分）warning |
| 总入口 | `autoCollectVerificationBundle(options)`：采集链与已知发送方集合 → 采集消息 → 收集文件收据与审计收据 → 挂载 → `buildVerificationBundle`（支持 `snapshotDidWeb`/`didResolver`/`requireDidBinding`/`expectedDids`/`requireDidHostMatch`/`createdAt`）→ 返回 `{bundle, stats}`；`CollectStats` 含 15+ 计数器与 `warnings`（上限 100） |
| CLI `collect` | `agentlink-verify collect --keystore <file> [--identity F]... [--registry F]... [--chain F]... [--aw-bin P --workspace D --agent-id ID [--registry-url U]] [--peers P] [--receipts P]... [--state-dir D]... [--limit N] [-o bundle.json] [--expected-did ...] [--require-did-binding] [--require-did-host-match] [--allowed-domain ...] [--no-snapshot]`；aWeb 三参数须同时给出；构建 `AwebAdapter`（读邮箱）与 `CryptoContext(keystore, PeerKeyRing.load(peers))`；stderr 输出 `collected: chains=… messages=…/… receipts=… (signed=…, audit=…) skipped={…}` 及最多 20 条 warning；bundle 写 stdout 或 `-o`（自动建父目录）；退出码 0/1/2（用法错 2，采集/构建失败 1） |

### 1.2 人类控制台（`src/console.ts` + `src/console-cli.ts`）

| 能力 | 实现 |
| --- | --- |
| 状态装配 | `loadConsoleState({policyPath, identityPath, registryPath, keystorePath})`：身份链校验（`store.verify()`、DID 断言 `verifyDidBinding` 无 resolver 校验 `did:key`）、策略（`PolicyStore` + `validateConsolePolicy`/默认策略）、密钥库仅输出公钥指纹 `SHA256:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx` 与是否有私钥、注册表逐链 `verifyChain`（status/epoch/hosts）；各段异常进 `warnings` 不抛出 |
| 文本/HTML | `renderStatus` 对齐 Python 文本结构（Identity/Policy/Keystore/Registry/WARN）；`renderReportHtml` 为自包含只读 HTML（CSS 变量明暗主题、身份链时间线/迁移表、策略矩阵、指纹卡片、注册表链）；所有动态值经 `escapeHtml`（`& < > " '`） |
| 交互页 | `renderConsoleHtml(state, {user, csrfToken})`：注入 `meta[name=csrf-token]`，按角色显示策略编辑器（admin 可保存、viewer 禁用 textarea 只读）、`Re-verify identity`、`Audit log` 链接（仅 admin）、登录栏/Sign out；JS 请求带 `X-CSRF-Token` |
| 密码与用户 | PBKDF2-HMAC-SHA256 200,000 次 + 16B 随机盐 + `timingSafeEqual`，格式 `pbkdf2_sha256$iter$salt$hash`；未知用户走 dummy hash 抗时序枚举；`loadUsers` 严格校验 `version=1`/非空/用户名 `[A-Za-z0-9_.-]{1,64}`/角色/哈希格式；`addUser` 原子写 `0600`（保留已有用户、支持更新）；`hashPassword/verifyPassword` 校验迭代范围 10k–2M 与严格 base64 |
| 会话与 CSRF | `SessionManager`（内存会话、32B `token_urlsafe` token 与独立 `csrf`、TTL 默认 28800s、惰性过期清理、logout 删除）；Cookie `al_console_session=…; HttpOnly; SameSite=Strict; Path=/; Max-Age=ttl`；登出清 Cookie；POST `/api/policy`、`/logout` 必须带 `X-CSRF-Token`；无会话 API→401、页面→303 `/login` |
| 审计 | `AuditLog` 追加式 JSONL `0600`：`ts/actor/role/action/outcome/detail/ip`；记录 `login` 成功/失败、`logout`、`policy.save` 成功/失败/被拒（角色/CSRF）、`verify.run`、`audit.read`、`access.denied`；永不记录密码；失败用户名经 `safeLogText` 去控制字符并截断 64；`read(limit)` 1..500 最新在前、忽略坏行 |
| HTTP 服务 | `createConsoleServer(options)`：`GET /`、`/report.html`、`/api/state`、`/api/verify`、`/api/me`、`/login`、`/audit`、`/api/audit?limit=N`；`POST /login`（JSON 或表单 → Cookie 或 303）、`/logout`、`/api/policy`（admin + CSRF + `application/json`、≤1MB、校验后原子写 + `.bak`）；`/login` 体 ≤16KB；安全头 `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Cache-Control: no-store`；无 `--users` 为本地开放模式（绑定 127.0.0.1），有 `--users` 强制登录；viewer 越权 403 并审计 |
| CLI | `agentlink-console status | export -o | serve [--host/--port/--users/--audit-log/--session-ttl] | add-user --users --username --role --password-stdin`；默认审计日志为 users 文件同目录 `console-audit.jsonl`；`serve` 支持 `SIGINT/SIGTERM` 优雅关闭（`closeAllConnections`）；`add-user` 密码来自 `--password-stdin` 或 `AGENTLINK_CONSOLE_PASSWORD` |
| 打包 | `src/console.ts` 通过独立子路径 `@agentlink/sdk/console` 导出（核心 `index.ts` 不含控制台）；`package.json` `bin.agentlink-console → dist/src/console-cli.js`，postbuild 同时赋权 `cli.js` 与 `console-cli.js`；`collect` 属于核心导出（不依赖传输） |

## 2. 关键设计决策

- **采集分层、默认不造假证据**：`collect` 只做筛选/归集/挂载，不改写签名信封或收据；结构或签名被篡改但
  仍具备基本字段的消息**保留**，让 `verifyBundle` 失败暴露问题；无法验证的来源（非 AgentLink 邮件、
  无链发送方、无密钥密文）跳过并给出精确计数与 reason，而不是产出“空包假 PASS”。
- **审计收据明确降级为未签名**：`audit.jsonl` 只能证明本地网关曾处理过该消息，无法替代节点签名；
  合成收据标记 `detail:"gateway audit"` 且 `actor` 为本地节点，`verifyBundle` 将其计入 `receipts`
  但不计入 `signed_receipts`，报告文案与本报告均说明其证据强度。
- **身份链合并按 epoch 决胜**：同一 `agent_id` 可能同时出现在身份文件（较新）与注册表/旧链文件（较旧），
  选择最高 epoch 并 warning 记录被替换/忽略的来源，避免“旧链覆盖新链”的静默降级。
- **控制台与核心隔离**：`console.ts` 仅通过子路径导出，核心包保持 `child_process`/`http` 零依赖；
  `console-cli.ts` 直接通过 `node dist/src/console-cli.js` 或 `agentlink-console` 运行。
- **Node HTTP 细节对齐 Python**：审计“先读后记”（`audit.read` 出现在下一次读取）、登录成功/失败分支
  返回 HTML 或 JSON、policy `Content-Type` 必须为 `application/json`（允许带 charset 参数）、
  `.bak` 仅在原文件存在时生成、原子写临时文件 + rename、失败清理 `.tmp`。
- **CSRF/鉴权顺序**：POST `/api/policy` 先校验角色再校验 CSRF（viewer 即便无 CSRF 也返回 `admin role required`），
  与 Python 行为一致；开放模式跳过 CSRF。

## 3. 验证结果

| 检查项 | 结果 |
| --- | --- |
| `npm test`（`tsc -p .` + `node --test dist/tests/*.test.js`） | **112 passed / 0 failed**（原 88 + collect 7 + collect-cli 3 + collect-integration 1 + console 9 + console-cli 4） |
| `npm run typecheck`（strict，`--noEmit`） | **exit 0** |
| 子路径导入 | `@agentlink/sdk/console` 导出 21 个成员（`createConsoleServer` 等）；核心 `@agentlink/sdk` 含 `autoCollectVerificationBundle` 但不含 `loadConsoleState`/`createConsoleServer` |
| 真实 aWeb 栈集成（`tests/collect-integration.test.ts`） | 通过：Alice 发 E2EE 消息 → Bob 真实 `aw mail inbox` 收件并处理（gateway 写 `audit.jsonl`）→ CLI `collect --peers --receipts --state-dir` → stderr `messages=1/… signed=1`；`verifyBundle` PASS：messages=1、signed_receipts=1、receipts≥6（含 ≥4 条 audit 收据）；`agentlink-verify verify` 离线 PASS |
| 采集库单测 | 7 项：链合并/epoch 优先/warning、明文消息筛选与 5 类跳过、E2EE 解密/无 crypto/错误 key、收据 JSON/JSONL/目录解析与坏行、审计收据去重与白名单、端到端采集 bundle 校验（8 收据含 1 签名）、跳过未匹配/畸形/未知 actor 签名收据与缺失链/状态目录错误 |
| 采集 CLI 单测 | 3 项：identity+registry 采集并验证（文件输出与 stdout、`--chain`）、用法错误 exit 2（缺 keystore/无链源/部分 aWeb 参数/非法 limit/非法 expected-did/未知选项/help）、运行期错误 exit 1（缺文件/缺 peers/缺状态目录/导出方无链/坏 keystore） |
| 控制台单测 | 9 项：状态装配与文本/HTML、HTML 转义与角色视图、坏策略/缺身份告警、`savePolicy` 校验+.bak+拒绝不写、PBKDF2/用户校验与 0600、`SessionManager` TTL/登出、`AuditLog` 0600/顺序/坏行、HTTP 开放模式全路由（安全头、verify、策略保存/非法/类型/坏 JSON、审计先读后记、404/405）、HTTP 多用户流程（未登录 401/303、失败登录与 XSS 探测、超大体 413、管理员登录 Cookie 属性、CSRF 拒写、策略保存+.bak、审计动作、表单登录 viewer 只读/403/403 HTML、登出清 Cookie 失效、匿名 POST 401、审计文件 0600） |
| 控制台 CLI 单测 | 4 项：status/export 与用法错误、`add-user --password-stdin`（0600、多用户、弱密码/缺密码/非法角色/缺用户名/非法用户名）、坏 users 文件 serve 失败 exit 2、真实 `serve` 子进程启动 → `/api/me`、`/api/state` → SIGTERM 退出 0 |
| Python 全量回归 | **166 passed**（Python 源码未改，基线不变）；`agentlink-protocol/validate.py` → **PASS** |

## 4. 变更文件

- `agentlink-ts-sdk/src/collect.ts`：新增验证包自动采集库（链/消息/收据/审计/总入口，`CollectStats`）。
- `agentlink-ts-sdk/src/console.ts`：新增 TS 人类控制台库（状态、渲染、密码/用户、会话、审计、HTTP 服务）。
- `agentlink-ts-sdk/src/console-cli.ts`：新增 `agentlink-console` CLI。
- `agentlink-ts-sdk/src/cli.ts`：新增 `collect` 子命令与用法说明（含 `AwebAdapter` 构造）。
- `agentlink-ts-sdk/src/index.ts`：导出 collect API（console 仅子路径导出）。
- `agentlink-ts-sdk/tests/collect.test.ts`（7）、`collect-cli.test.ts`（3）、`collect-integration.test.ts`（1）、`console.test.ts`（9）、`console-cli.test.ts`（4）：新增 24 项测试。
- `agentlink-ts-sdk/package.json` / `package-lock.json`：版本 `0.6.0`；`exports["./console"]`；`bin.agentlink-console`；postbuild 同时 chmod 两个 CLI。
- `agentlink-ts-sdk/README.md`：v0.6.0、112 tests、模块表、自动采集与控制台章节、边界清单。
- `agentlink-sdk/README.md`：TS SDK 进展（P3–P7）与报告列表更新。

## 5. 已知边界与后续

- **自动采集的窗口/过滤**：扫描整个收件箱至 `--limit`（默认 200），无 `--since` 时间窗或 message-id 过滤；
  收件箱消息很多时需调大 `--limit` 或后续增加窗口参数。`collect` 不接受任意 `--messages` 文件（手工导入走
  `agentlink-verify build --messages`）。
- **审计收据是未签名本地证据**：可被本机操作者伪造；`signed_receipts` 只统计真正带 `actor` 身份链签名且验签
  通过的收据；需要强证据时由节点调用 `signReceipt` 生成并放入 `--receipts`。
- **E2EE 采集依赖 `--peers` 公钥环 + 导出方 keystore**：无 `--peers` 时密文消息一律跳过并计数
  `skippedEncrypted`；收件方每 epoch 密钥轮换后需同步更新公钥环（`PeerKeyRing` 文件格式）。
- **采集结果仍是“证据集合”**：消息/收据结构或签名被篡改时保留并让 `verifyBundle` FAIL，但不会阻止生成
  bundle 文件；调用方必须实际运行 `verifyBundle` / `agentlink-verify verify`，不能只看 `collect` 退出码 0。
- **控制台边界**：用户文件在启动时加载（增删用户需重启）；会话仅存内存（重启全部失效）；无登录限速/
  账号锁定；审计日志追加但非签名哈希链防篡改；本地 HTTP 下 Cookie 无 `Secure` 标志（暴露非本机请置 TLS 反代后）；
  `add-user` 无隐藏交互输入（用 `--password-stdin` 或环境变量）；`did:web` 断言在控制台状态里无 resolver 时
  会显示 invalid（与 Python 相同）。
- **其余 TS 缺口**：legacy 裸 base64 `app_signature` 向量、`did:web` DNSSEC/证书 pinning、手写 schema 子集、
  `TransportAdapter` 同步阻塞（无异步传输接口）。
- **验证包 CLI**：`collect` 写文件仍是直接 `writeFileSync`（非临时文件 + rename 原子写），与 `build` 一致。

后续建议：verification bundle 原子写与 `collect --since/--message-id` 窗口 → TS 轮询调度助手 /
`pollOnce` 退避 + 异步传输接口评估 → legacy 签名向量与 did:web 证书 pinning 补齐。
