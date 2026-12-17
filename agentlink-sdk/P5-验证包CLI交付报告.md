# P5 TS 验证包 CLI 交付报告

> 日期：2026-12-16 · 包：`agentlink-ts-sdk/`（`@agentlink/sdk` v0.4.0）· 零运行时第三方依赖

## 1. 交付范围

为 TypeScript SDK 搭建与 Python `tools/verify_bundle.py` 对等的离线验证包 CLI：
`agentlink-verify build | verify`（`src/cli.ts` → `dist/src/cli.js`），支持文本/JSON 报告与明确退出码，
并接入 `package.json` 的 `bin` 与构建后可执行权限。

| 能力 | 实现 |
| --- | --- |
| 可执行入口 | `src/cli.ts`（`#!/usr/bin/env node`）；`package.json` `bin.agentlink-verify = dist/src/cli.js`；`postbuild` 自动 `chmod 755`；`node dist/src/cli.js ...` 或安装/`npm link` 后直接 `agentlink-verify ...`；`isDirectRun` 保护避免被 import 时执行 |
| 子命令 `build` | `--chain`（可重复，1 个或多个链 JSON）`--keystore`（必需）`--messages`（`[{envelope, receipts}]` 或 `{messages: [...]}`）`-o/--output`（默认 `-` 输出 stdout；写文件自动建父目录并报 byte size）`--expected-did AGENT_ID=DID`（可重复）`--require-did-binding` `--require-did-host-match` `--allowed-domain`（可重复，did:web 快照抓取白名单）`--no-snapshot`；异步 `buildVerificationBundle` 构建并签 manifest |
| 子命令 `verify` | `<bundle.json>` 位置参数；默认离线（只用包内 did:web 快照）；`--json` 输出 `BundleVerification.toJSON()`（`ok/checks/summary/errors`），默认 `toText()` PASS/FAIL 报告；`--expected-did`（可重复，覆盖/追加 pin）`--require-did-binding` `--require-did-host-match`（覆盖/加严包内策略）`--live-resolve` `--allowed-domain`（均启用在线 did:web 复核，与 Python CLI 语义一致） |
| 在线复核流程 | 扫描 bundle 的 `did_documents[].did`、各身份链文档 `did_binding.did`、`expectedDids` 中全部 did:web 目标 → `DidWebResolver({allowedDomains}).toSnapshotResolver(targets)` 异步抓取（每文档 5s 超时 / 256KB / 仅 HTTPS / 同源重定向）→ 以同步快照 resolver 交给 `verifyBundle`；抓取/白名单失败不降级，输出 `did_resolve` FAIL 报告并退出 1 |
| 退出码 | `0` 验证通过 / `1` 验证失败、构建失败或在线解析失败 / `2` 用法或输入错误（缺必需参数、未知选项、`--expected-did` 格式错、bundle 文件不可读/非 JSON、verify 位置参数数量不对、未知子命令） |
| 帮助 | 无参数打印 Usage 到 stderr 并退出 2；`--help`/`-h`/`help` 打印 Usage 到 stdout 退出 0；子命令支持 `--help`（`-h`） |
| 错误隔离 | 构建阶段异常统一 `build failed: <原因>` 到 stderr（不输出半成品）；verify 读取失败 `cannot read bundle: <原因>`；参数解析异常带 Usage 提示；live 解析错误结构化进入报告而非堆栈 |
| 测试 | `tests/cli.test.ts` 8 项（真实子进程 `spawnSync(node, dist/src/cli.js, ...)`），覆盖帮助/用法错误、离线验证 Python 夹具包、篡改包 JSON/文本报告、expected-did pin、输入错误、live-resolve 白名单失败与无 did:web 目标路径、build 写文件/nested 目录/stdout、build + verify 往返、多链 + `--no-snapshot`、did:web allowedDomains 构建拦截、缺失输入与加密信封拒绝 |

## 2. 关键设计决策

- **零依赖参数解析**：使用 Node 内置 `util.parseArgs`（`multiple` / `short` / `allowPositionals`），不引入 commander/yargs；
  解析错误统一捕获输出 `error: ... + Usage` 并返回 2。
- **与 Python CLI 语义对齐**：
  - `--expected-did` 解析规则、重复覆盖；`verify` 中 `--allowed-domain` 单独出现也会启用 live 模式（与 Python
    `if args.live_resolve or args.allowed_domain` 一致）；
  - `--json` 字段名/结构由 `BundleVerification.toJSON()` 决定，与 Python `to_dict()` 对齐（snake_case）；
  - build 的 messages 文件支持列表或 `{messages: [...]}`（与 Python CLI 相同）。
- **同步校验 + 异步预取**：`verifyBundle` 保持同步离线；CLI 的 live 模式先把目标 did:web 文档抓完转成
  `SnapshotDidResolver`，再交给 `verifyBundle`。抓取失败构造 `did_resolve` 失败报告（仍输出 text/json）并退出 1，
  不会退回只信包内快照。
- **构建失败不落盘**：`buildVerificationBundle` 全部校验/快照完成并签完 manifest 后才写文件（原子性仅到
  「不写半成品」；写入使用直接 `writeFileSync`，未做临时文件+rename），避免留下未签完的包。
- **直接执行保护**：`import.meta.url === pathToFileURL(process.argv[1]).href` 时才运行 `runCli`，测试/库引用
  `dist/src/cli.js` 不会触发进程退出。

## 3. 验证结果

| 检查项 | 结果 |
| --- | --- |
| `npm test`（`tsc -p .` + `node --test dist/tests/*.test.js`） | **80 passed / 0 failed**（原 72 + CLI 8） |
| `npm run typecheck`（strict，`--noEmit`） | **exit 0** |
| 可执行位 / shebang 冒烟 | `./dist/src/cli.js --help` 正常输出 Usage（`-rwxr-xr-x`，postbuild 设置） |
| CLI 离线验证 Python 夹具包 | 退出 0，PASS；`--json` summary：messages=1、receipts=2、signed=1、alice epoch=1 |
| CLI build + verify 往返 | did:key 绑定链 + 签名消息 + 签名收据 → 写文件（含 nested 目录）→ verify PASS；默认 stdout 输出可解析 |
| live-resolve | 夹具包 + `--live-resolve --allowed-domain allowed.example`：抓取前被白名单拒绝，输出 `did_resolve` FAIL，退出 1，无网络请求；无 did:web 目标的包 `--live-resolve` 不抓取直接 PASS |
| Python 全量回归 | **166 passed**（未改动 Python 源码，基线不变） |

CLI 测试用例（`tests/cli.test.ts`，8 项）：

1. 用法/帮助：无参数退出 2 + Usage；`--help`/`verify --help` 退出 0；未知命令、缺 `--chain`/`--keystore`、未知选项、verify 缺/多位置参数、非法 `--expected-did` 均退出 2；
2. 验证 Python 夹具 bundle：文本 PASS、JSON 报告字段（summary/checks/agents epoch）、`--require-did-binding --require-did-host-match --expected-did` 显式 pin 通过；
3. 篡改 bundle：文本 FAIL 含 manifest/message[0] 失败；JSON `ok=false` + errors；错误 expected-did → `ERR_DID_ASSERTION_INVALID`；缺失 bundle → 退出 2；
4. 缺失/非 JSON 输入文件退出 2 + `cannot read bundle`；
5. live-resolve：白名单拦截（文本/JSON 均 `did_resolve` FAIL 退出 1）；did:key-only 包 `--live-resolve` 不抓取直接 PASS 退出 0；
6. build 写嵌套目录 bundle + verify 往返（receipts=1 signed=1）；默认 stdout 构建；空 messages 可验；
7. build 多 `--chain`（2 条链）与 `--no-snapshot`（`did_documents=[]` 且可验）；
8. build 对 did:web 链走 `--allowed-domain` 白名单在抓取前失败（退出 1 `build failed: ... allowedDomains`）、缺失输入退出 1、加密信封消息被拒退出 1 `E2EE encrypted envelopes`。

## 4. 变更文件

- `agentlink-ts-sdk/src/cli.ts`：新增 CLI（`runCli`、build/verify 子命令、Usage、退出码、live-resolve 预取、失败报告）。
- `agentlink-ts-sdk/tests/cli.test.ts`：新增 8 项子进程 CLI 测试。
- `agentlink-ts-sdk/package.json` / `package-lock.json`：版本 `0.4.0`；新增 `bin.agentlink-verify` 与 `postbuild` 可执行权限。
- `agentlink-ts-sdk/README.md`、`agentlink-sdk/README.md`：CLI 用法、模块表、状态与测试计数（v0.4.0 / 80 tests）。

## 5. 已知边界与后续

- **无构建产物签名校验**：`bin` 指向 `dist/src/cli.js`，需要先 `npm run build`（或发布包含 dist 的包）；源码安装场景需自行 build。
- **build 输出非原子写**：先完成全部校验/签名再写文件，但 `writeFileSync` 非临时文件 + rename；磁盘写失败可能留下截断文件（可后续改原子写）。
- **CLI 未支持从 aWeb / 本地状态目录自动采集消息**：messages 仍需预先准备为 JSON 文件（与 Python CLI 一致）。
- **live-resolve 每次都重新抓包内引用的全部 did:web**：`toSnapshotResolver` 无跨调用缓存（进程一次性 CLI，符合预期）；抓取失败即 `did_resolve` FAIL，不回退包内快照。
- **`--allowed-domain` 的 `allowedDomains` 为空字符串或无效值**：解析器内部会拒绝（空列表兜底报错）；CLI 未额外校验域名格式（由 `DidWebResolver` 校验）。
- **输入大小/DoF 限制**：verify 读取整个 bundle JSON，无大小上限（Python CLI 同级）；build 的 messages 文件同理。
- **TS 侧真实 aWeb 集成/控制台/aWeb 适配器仍未移植**。

后续建议：TS/aWeb 传输适配器（真实端到端）→ TS 验证包原子写与可选采集子命令 → TS 侧真实 aWeb E2EE 集成与 legacy 签名向量。
