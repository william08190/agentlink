# P9 TS 异步传输与异步节点交付报告

> 日期：2026-12-16 · 包：`agentlink-ts-sdk/`（`@agentlink/sdk` v0.8.0）· 零运行时第三方依赖

## 1. 交付范围

落实 P8 评估推荐方案 C：**`AsyncTransportAdapter` + `AsyncAwebAdapter` + `AsyncAgentLinkNode`**，
同步 `TransportAdapter` / `AwebAdapter` / `AgentLinkNode` 保持不变；收发管线抽成共享函数，
同步/异步节点行为一致。

| 能力 | 实现 |
| --- | --- |
| 异步传输接口 | `src/transport.ts`：`AsyncTransportAdapter`（`send`/`receive` 返回 Promise；`identity`/`capabilities` 可为同步或 Promise；可选 `close`）；`toAsyncTransport(syncAdapter)` 将任意同步 `TransportAdapter` 包装为异步接口（校验方法存在、保留同步 `close?`） |
| `AsyncAwebAdapter` | `src/adapters/aweb.ts`（与同步适配器同一子路径 `@agentlink/sdk/adapters/aweb`）：`spawn` 异步子进程，参数/工作目录/环境/16MB 输出上限/临时 body 文件清理与同步一致；超时定时器 `SIGKILL` 子进程并标记 `timedOut`；`error`/`close` 事件归一为同一 `AwRun`；输出超限杀进程并映射为失败。与 `AwebAdapter` 共享 `resolveAwebConfig`（参数校验/`AWID_REGISTRY_URL` 叠加顺序）、`sendArgs`/`inboxArgs`、`receiptFromSendRun`、`messagesFromInboxRun`、`failureMessage`、`capabilitiesFor` |
| 异步节点 | `src/node.ts`：`AsyncAgentLinkNode`（`async sendText` / `async receiveAndProcess`，选项与 `AgentLinkNodeOptions` 相同）。共享 `prepareOutbound`（信封构建、§7 签名、§11 封存、`CryptoError` → `{ok:false,error:KEY_NOT_FOUND}` 失败关闭回执）与 `processIncomingMessage`（E2EE 解包/`requireE2ee` 降级拒绝/明文验签/身份链校验/gateway/`Replied` 标记）；共享 `validateNodeOptions` 与相同 `resolve` 回退链（addressBook → resolver → identityRegistry → defaultAddress） |
| 错误语义 | 与同步完全一致：`AsyncAwebAdapter.send` 失败返回 `SendReceipt{ok:false, error}`（非零退出/坏 JSON/超时/spawn 错误/参数非法，错误文本 ≤500 字符、同样文案如 `aw mail send timed out after 150ms`），`receive` 抛 `AwebAdapterError(exitCode, timedOut)`；节点 `sendText` 在 E2EE 密钥缺失时返回失败回执且不调用 transport；`toAsyncTransport` 包装的同步异常成为 Promise rejection |
| 类型导出 | 核心 index 导出 `AsyncTransportAdapter`、`toAsyncTransport`、`AsyncAgentLinkNode`、`AsyncAgentLinkNodeOptions`、`SendTextOptions`；`AsyncAwebAdapter`/`AsyncAwebAdapterOptions` 仅在适配器子路径导出（核心仍不依赖子进程） |
| 轮询器兼容 | `createNodePoller(bobAsyncNode, ...)` 直接可用（`PollableNode` 已允许 Promise 返回）；`tests/async-aweb-integration.test.ts` 用 `createNodePoller` + 异步节点验证 |
| 测试 | 新增 `tests/aweb-async-adapter.test.ts` 5 项、`tests/async-node.test.ts` 4 项、`tests/async-aweb-integration.test.ts` 1 项（真实 aWeb 栈，缺失自动 skip）；`package.json` test 脚本加 `--test-concurrency=1` 串行执行测试文件（原因见 §2） |

## 2. 关键设计决策

- **共享管线保证 parity**：把原 `AgentLinkNode` 的发信准备与逐条入站处理抽为模块内共享函数
  `prepareOutbound` / `processIncomingMessage` / `verifyPlaintextSignature` / `validateNodeOptions`；
  同步节点改为调用共享函数，异步节点仅在 `transport.send` / `transport.receive` 处 `await`。
  旧 122 项测试全部不改即通过，证明同步行为无漂移；新增 parity 测试逐场景深比较 sync/async 输出。
- **同步 API 零破坏**：`TransportAdapter`、`AgentLinkNode`、`AwebAdapter` 接口与默认行为保持不变；
  异步为新增入口与新导出，`AsyncAwebAdapter` 走既有适配器子路径，核心包仍无 `child_process`。
- **异步子进程语义对齐 `spawnSync`**：同一 `aw` 命令、同一环境与工作目录；超时由 `setTimeout + SIGKILL`
  实现（`close` 后按 `timedOut` 返回，错误文案与同步一致）；stdout/stderr 共享 16MB 累计上限，
  超限杀子进程并作为 `error` 走相同失败映射；`spawn` 的 `error` 事件（如二进制消失）映射为
  `aw mail send failed: ...` / `aw mail inbox failed: ...`；`send` 临时目录 `finally` 清理覆盖超时与失败路径。
- **非阻塞验证**：不依赖“看起来 async”，用 160ms 慢速假 `aw` 验证 `receive()` await 期间 10ms
  定时器持续触发；真实栈用 5ms 心跳 + 100ms 轮询 + 异步 E2EE 收发闭环验证停顿门槛。集成测试在
  测量窗口外预热 E2EE 解密（首次 `node:crypto`/JIT 开销）与轮询器/适配器；并改用“去掉单个最大
  tick 毛刺后的 trimmedMaxGap `<20ms` + 绝对最大间隙 `<60ms`”作为稳健指标——多次实测暴露单次
  宿主调度毛刺可达 18.4ms（接近 20ms 门槛），而同步阻塞在每个 100ms poll 都会超限，该指标不放过
  系统性阻塞、只容忍单次环境噪声。
- **测试串行化**：新增第 4 个真实 aWeb 集成测试文件后，`node --test dist/tests/*.test.js` 默认并行跑
  测试文件，共享本地 aWeb `alice`/`bob` 工作区邮箱的消息会被其它文件抢先消费/标记已读，导致并行时
  偶发等待 30s 超时（实测出现过 2 次失败，单独跑均通过）。修复：`npm test` 使用
  `--test-concurrency=1` 串行执行测试文件（132 项连续两次全绿，约 11.6–11.8s）；非产品缺陷，
  也说明真实集成测试共享工作区时需要隔离或串行。

## 3. 验证结果

| 检查项 | 结果 |
| --- | --- |
| `npm test`（`tsc -p .` + `node --test --test-concurrency=1 dist/tests/*.test.js`） | **132 passed / 0 failed**（原 122 + async adapter 5 + async node 4 + async integration 1）；连续两次一致 |
| `npm run typecheck`（strict，`--noEmit`） | **exit 0** |
| 同步/异步节点 parity（`tests/async-node.test.ts`） | 11 场景深比较一致：签名明文通过、E2EE 打开、篡改签名 `IDENTITY_UNVERIFIED`、无签名 `IDENTITY_UNVERIFIED`、`requireE2ee` 明文降级 `INVALID_ENVELOPE`、坏 body `INVALID_ENVELOPE`、重复回放 `DUPLICATE`、策略拒绝 `FORBIDDEN`、身份链校验通过（epoch 0 元数据 + note）、未知发送方 `IDENTITY_UNVERIFIED`、无 crypto 密文 `KEY_NOT_FOUND`；另有 wiring 校验/`resolve` 回退 parity、`sendText` 明文签名 + E2EE 封存 + 缺密钥 fail-closed 回执 parity、自定义异步 transport await 与 addressBook 别名解析 |
| 异步适配器单测（`tests/aweb-async-adapter.test.ts`） | 5 项：构造校验/identity/capabilities 与同步一致；`send` 回执/参数/env/cwd/临时文件清理与同步深比较一致（含 `--e2ee` 与 env 覆盖 registry）；失败/坏 JSON/超时 150ms/spawn error 映射；`receive` 映射/`--show-all` 参数/异常分类与同步一致；160ms 慢假 `aw` 期间事件循环持续轮转（10ms 定时器多 tick） |
| 真实 aWeb 集成（`tests/async-aweb-integration.test.ts`） | 通过：`AsyncAwebAdapter` + `AsyncAgentLinkNode` + `createNodePoller(intervalMs=100)`，E2EE 消息收到且 `app_signature_verified=true`、状态到 `Replied`；预热 E2EE 解密/轮询路径后 5ms 心跳**最大停顿典型 7–12ms**（多次采样 7.6/7.8/9.9/10.1ms；偶发单次宿主调度毛刺最高 18.4ms，去掉最大一个 tick 的 trimmedMaxGap 6.4–7.9ms），186–193 ticks / ~1.05s，约 10 次 poll，`items=1`、`errors=0`，`stopAndWait()` 后无残留定时器；测试断言 trimmedMaxGap `<20ms` 且绝对 maxGap `<60ms`（同步阻塞会在每次 100ms poll 产生多个 ≥25ms 间隔，无法通过）；对照 P8 同步 `AwebAdapter` 283–333ms 停顿/0 ticks |
| Python 全量回归 | **166 passed**（Python 源码未改）；`agentlink-protocol/validate.py` → **PASS** |

## 4. 变更文件

- `agentlink-ts-sdk/src/transport.ts`：新增 `AsyncTransportAdapter`、`toAsyncTransport`。
- `agentlink-ts-sdk/src/adapters/aweb.ts`：抽取共享配置/参数/解析/错误映射；保留同步 `AwebAdapter`；新增 `AsyncAwebAdapter`（`spawn`、超时/上限/清理/错误事件映射）。
- `agentlink-ts-sdk/src/node.ts`：抽取共享发信/入站管线；保留同步 `AgentLinkNode`；新增 `AsyncAgentLinkNode`、`SendTextOptions` 导出。
- `agentlink-ts-sdk/src/index.ts`：导出异步接口/包装器/异步节点及类型。
- `agentlink-ts-sdk/tests/aweb-async-adapter.test.ts`（5）、`tests/async-node.test.ts`（4）、`tests/async-aweb-integration.test.ts`（1）：新增 10 项测试。
- `agentlink-ts-sdk/package.json` / `package-lock.json`：版本 `0.8.0`；`test` 脚本加 `--test-concurrency=1`。
- `agentlink-ts-sdk/README.md`：v0.8.0、132 tests、模块表、`Async transport + async node (v0.8.0)` 章节、边界清单更新。
- `agentlink-sdk/README.md`：TS SDK 进展（P3–P9）与报告列表更新。

## 5. 边界与后续

- **每操作一次 `spawn`**：`AsyncAwebAdapter` 不维护连接池/keep-alive，无推送，集成模型仍是
  `receive()` 轮询（`createNodePoller` 组合）；单次调用 ~24–34ms（进程启动 + 本地 HTTP 占主导），
  非阻塞但高频轮询有子进程开销，生产高吞吐可后续在 `aw` 侧做常驻/批量或换成 HTTP 适配器。
- **Node-only**：`AsyncAwebAdapter` 依赖 `node:child_process`/`fs`，不适用于浏览器；`AsyncTransportAdapter`
  本身与传输无关，后续可加 `fetch` 形态的异步适配器而不改节点。
- **CPU 仍同步**：`AsyncAgentLinkNode` 中 Ed25519/X25519/AES-GCM 与 gateway 仍同步执行（每消息
  sub-ms–ms 级），异步只解决传输 I/O 阻塞；`toAsyncTransport` 包装同步适配器不会解除其阻塞。
- **未实现 `close()` 生命周期**：`AsyncTransportAdapter.close?` 仅存在于接口，节点不调用；`AsyncAwebAdapter`
  无持久状态无需清理。
- **超时/上限细节**：超时后 `SIGKILL` 并等待 `close` 事件返回（子进程极端不退出时由 OS 回收）；
  16MB 输出超限杀进程并以 `error` 走失败映射；`spawn` 的 Windows `.cmd` shim 仍不支持（与同步适配器一致）。
- **测试说明**：`npm test` 串行化（`--test-concurrency=1`）是共享本地 aWeb 工作区的集成测试需要；
  纯单元测试可并行。基准脚本 `tools/bench-transport.mjs` 未纳入 `npm test`，同步/异步真实栈实测见 P8 报告
  与本报告 §3。
- **仍存 TS 缺口**：`did:web` DNSSEC/证书 pinning；`collect --since` 窗口与验证包原子写；手写 JSON Schema
  子集；无浏览器传输适配器。legacy 裸 base64 签名向量已在 v0.7.1 补齐。

后续建议：`did:web` 信任锚强化（证书 pinning）→ `collect --since` / 验证包原子写 → 视需要做真实 Agent
（Hermes 等）端到端接入与压测。
