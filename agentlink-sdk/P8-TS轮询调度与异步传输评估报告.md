# P8 TS 轮询调度助手与异步传输接口评估报告

> 日期：2026-12-16 · 包：`agentlink-ts-sdk/`（`@agentlink/sdk` v0.7.0）· 零运行时第三方依赖

## 1. 交付范围

本阶段两件事：**实现 TS 轮询调度助手**（`PollingRunner` + `createNodePoller`），并以真实本地 aWeb
栈上的基准实测为依据，**评估 `TransportAdapter` 异步化方案**（评估结论不改生产接口，待确认后实施）。

| 能力 | 实现 |
| --- | --- |
| `PollingRunner<T>` | `src/poller.ts`：同步/异步 `poll(context)`；定时轮询（默认 1000ms，`immediate` 默认 true）；出错（`poll`/`onResult` 抛错或 reject）时指数退避 `min(maxBackoffMs, backoffMs * 2^(n-1))`（默认 `backoffMs=intervalMs`、`maxBackoffMs=max(30000, backoffMs)`），成功后清零；`onError(error, context)` 回调（回调自身抛错被吞掉）；可选向下抖动 `jitter`（0≤j<1，`delay*(1-jitter*r)`）；可选 `batchSize` 满批延迟 0 立即续拉；`countItems` 统计条目数；`onResult` 每次成功 poll 后调用 |
| 生命周期与并发 | `start()` 幂等；`stop()` 取消定时器并停止后续调度（在途 poll 仍完成并上报结果）；`stopAndWait()` 等待在途完成；`pollNow()` 立即单次 poll（共用同一 `inFlight` promise，重叠调用不会并发执行 `receiveAndProcess`）；手动 `pollNow()` 会取消待触发定时器并在完成后重新排程；停止状态下 `pollNow()` 只跑一次不排程 |
| 状态观测 | `status()` → `{running, inFlight, polls, successes, errors, consecutiveErrors, items, lastPollAt, lastError, lastDurationMs, nextPollAt}`（`nextPollAt` 为预计下轮 ISO 时间，停止/触发时清空） |
| 参数校验 | 构造时校验 `poll` 必填函数、`intervalMs ≥ 1`、`backoffMs ≥ 0`、`maxBackoffMs ≥ backoffMs`、`0 ≤ jitter < 1`、`batchSize` 正整数、`onResult/onError/countItems` 类型；`createNodePoller` 校验 `receiveAndProcess`、`limit` 正整数、`onBatch` 类型 |
| `createNodePoller` | 包装 `AgentLinkNode.receiveAndProcess({limit})`：`limit` 默认 200；`onResult` 每次（含空批）调用，`onBatch` 仅非空批调用；`countItems` 统计 `ProcessedMessage[]` 长度；`drainWhenFull` 默认 true（满批立即续拉，可关）；`PollableNode` 为结构化类型（允许同步或 Promise 返回），**已为未来异步节点预留兼容**，`PollingRunner` 的 async `poll`/`onResult` 亦可直接驱动异步传输 |
| 真实栈集成 | `tests/poller-integration.test.ts`：`createNodePoller` + 真实 `AwebAdapter` 轮询 Bob 的 aWeb 收件箱，收取 Alice 消息、校验 verdict 到 `Replied`/`transportVerified=true`，`stopAndWait()` 后状态 `running=false/inFlight=false/nextPollAt=null/errors=0`（无 aWeb 栈自动 skip） |
| 评估基准脚本 | `tools/bench-transport.mjs`（`npm run bench:transport`，仓库内脚本，不进 npm 包）：对真实 `aw` 测量同步 `AwebAdapter`（`spawnSync`）与异步 `spawn` 包装（同参数同 cwd/env）的调用耗时 + 5ms 心跳事件循环最大间隙（含收尾间隙：即使整段零 tick 也计入总阻塞）；支持 `--iterations N`、`--json` |

`PollingRunner` / `createNodePoller` / `PollContext` 等类型自 `@agentlink/sdk` 主导出。

## 2. 异步传输接口评估

### 2.1 问题与实测方法

TS `TransportAdapter` 是同步接口（`send/receive` 同步返回），`AwebAdapter` 用 `spawnSync` 调 `aw`，
调用期间**整个 Node 事件循环被阻塞**。`PollingRunner` 可以把调度改成异步回调，但如果 `poll` 内部仍是
`spawnSync`，阻塞不会消失。为了量化代价，用 `tools/bench-transport.mjs` 在真实本地 aWeb 栈上实测：

- 环境：Node **v22.23.4** · darwin arm64 · 本地 Docker aWeb（`server-aweb-1`/`server-awid-1`/`postgres`/`redis`）+ 真实 `aw` 二进制 + `agentlink-poc` alice/bob 工作区。
- 心跳：`setInterval(5ms)` 记录 tick 间隔与收尾间隔，最大值即事件循环最大停顿；空载基线 10 次迭代同配置下 **8.1ms**（212 ticks / 1200.6ms）。
- 命令：`node tools/bench-transport.mjs --iterations 10 --json`；收件箱 `aw mail inbox --json --limit 50 --show-all`；发送 `aw mail send --to bob --subject ... --body-file <tmp> --json`（无害纯文本邮件，写入本地 Bob 工作区）。
- 同步/异步两侧使用相同命令、工作区、`AWID_REGISTRY_URL`；发送侧双方都在临时目录写 0600 body 文件并清理。

### 2.2 实测结果（10 次迭代）

| 阶段 | 平均调用耗时 | 中位数 | 最小 | 最大 | 事件循环最大停顿 | 心跳 tick 数 |
| --- | --- | --- | --- | --- | --- | --- |
| receive 同步（`spawnSync`） | 28.3 ms | 29.0 ms | 21.6 ms | 39.8 ms | **282.7 ms** | 0 |
| receive 异步（`spawn`） | 23.8 ms | 22.8 ms | 21.7 ms | 27.9 ms | **6.3 ms** | 43 |
| send 同步（`spawnSync`） | 33.3 ms | 32.1 ms | 30.1 ms | 41.4 ms | **333.2 ms** | 0 |
| send 异步（`spawn`） | 34.1 ms | 32.9 ms | 29.9 ms | 47.6 ms | **7.1 ms** | 62 |

（5 次迭代重复运行结果一致：基线最大间隙 6.5ms；sync receive/send 停顿 162.3/176.5ms、心跳 0 tick；async 5.7/5.9ms。）

**解读：**

1. **调用延迟基本持平**：同步 28.3ms/33.3ms vs 异步 23.8ms/34.1ms——进程启动与 `aw` 本地 HTTP 往返占主导，
   异步 `spawn` 没有可测的额外延迟开销（receive 侧异步甚至略快，属噪声量级）。
2. **阻塞代价是完整的调用时长**：同步 10 次连续调用期间心跳 **0 tick**，事件循环最大停顿 ≈ 10 × 单次耗时
   （282.7ms ≈ 10×28.3；333.2ms ≈ 10×33.3）；单次同步调用也会让所有定时器/并发 HTTP 请求延后约 28–33ms。
3. **异步路径心跳保持在基线量级**：max gap 6.3/7.1ms（基线 8.1ms），循环全程可用。
4. **对轮询器的直接影响**：`PollingRunner` 在 poll 完成后才排下一次定时器，所以同步适配器下实际周期
   ≈ `intervalMs + 调用耗时`（满批 drain 时则可能连续阻塞 N × 调用耗时）；1s 轮询单次仍会卡 ~28ms（≈2.8%
   占空比，且突发抖动）。异步适配器下无此漂移与停顿。
5. 本机未含跨机 TLS/公网延迟；若 `aw`/服务端更慢，同步阻塞会等比例放大——这也是评估推荐异步路线的核心原因。

### 2.3 方案对比

| 方案 | 事件循环阻塞 | 改动面 / 兼容性 | 复用现有同步核心 | 复杂度 / 风险 | 结论 |
| --- | --- | --- | --- | --- | --- |
| **A. 维持同步适配器 + 同线程轮询（现状，P8 默认）** | 每次调用阻塞完整耗时（~28–34ms；批量为 N×） | 无改动 | 完全复用 | 最低 | 仅适合低频后台代理（间隔 ≥ 1s）；聊天/HTTP 托管场景不理想 |
| **B. Worker 线程托管同步适配器** | 同步适配器在 worker 内不再阻塞主线程；但主线程若同步等待结果仍需 `Atomics.wait`（照样阻塞），否则必须走异步消息桥 | 需新增 worker 协议/序列化/生命周期 | 适配器代码可复用 | 中高（错误传播、超时、关闭、双线程状态） | 单独做收益有限；适合作为 C 的补充（把适配器本身放 worker） |
| **C. `AsyncTransportAdapter` + `AsyncAgentLinkNode`（推荐）** | **无**：`await` 异步 I/O | 新增异步接口与异步节点（新导出，不破坏同步 API）；AwebAdapter 异步版用 `spawn` | crypto / gateway / policy 保持同步并复用，抽取共享入站管线避免逻辑分叉 | 中（约 250–350 行 + 测试） | **P9 首选**：与实测结论匹配，P8 轮询器零改动即可驱动（`PollableNode`/async poll 已兼容） |
| **D. 核心全链路异步化（crypto/gateway/policy 全 Promise）** | 无 | 全面破坏性改动，所有调用方与测试需迁移 | — | 高，且无收益（CPU 计算本身亚毫秒–毫秒级） | 否决 |
| **E. 整个 Node 托管在 Worker / 独立进程** | 主线程无阻塞 | 宿主级运行时改造，需消息协议与状态迁移 | 完全复用现有 Node | 高 | 长期可作为“多 Agent 宿主/浏览器”形态，非近期 |

### 2.4 推荐路线与 P9 设计草案

**短期（现在）**：使用 `createNodePoller` 时保持轮询间隔 ≥ 500–1000ms，接受单次 ~30ms 的阻塞预算；
对时延敏感的聊天/HTTP 服务宿主，将轮询与节点放进 Worker，或等待 P9。

**P9 推荐实施 C**（最小侵入、与现有同步 API 并存）：

```ts
export interface AsyncTransportAdapter {
  send(to: string, body: string, options?: SendOptions): Promise<SendReceipt>;
  receive(limit?: number, onlyUnread?: boolean): Promise<ReceivedMessage[]>;
  identity(): string | Promise<string>;
  capabilities(): Record<string, unknown> | Promise<Record<string, unknown>>;
  close?(): void | Promise<void>;
}

// AsyncAwebAdapter: spawn/execFile + 超时/上限/临时文件清理，参数与错误语义复用同步适配器
// AsyncAgentLinkNode: async sendText / receiveAndProcess；crypto/gateway/policy 仍同步复用
// 可提供 toAsyncTransport(syncAdapter) 包装器，同步适配器一行升级
```

- **不改 `TransportAdapter` / `AgentLinkNode`**：内存传输、核心/浏览器裁剪、既有 118 项测试与用户代码不受影响；
  异步是新增入口（`AsyncTransportAdapter`、`AsyncAgentLinkNode`、`AsyncAwebAdapter`）。
- **共享管线**：把 `AgentLinkNode` 的入站流程（解 E2EE→身份链校验→网关）抽成私有函数，同步/异步节点共用，
  仅传输调用处 `await`；避免两套逻辑漂移。
- **P9 验收标准**：与同步节点在相同夹具上产生一致 verdict/状态；真实 aWeb E2EE 以 100ms 间隔连续轮询时
  事件循环最大停顿 `< 20ms`（对照本报告同步 ~283ms）；现有 118 项测试与 Python 166 项全绿；错误映射不变
  （`SendReceipt{ok:false}`、`AwebAdapterError`、`CryptoError`、`ProtocolGateway` verdict）。
- 若 P9 同时出现浏览器/边缘需求，可顺势将 `AsyncAwebAdapter` 的传输边界替换为 `fetch`（适配器接口已
  Promise 化），无需再改节点。

## 3. 验证结果

| 检查项 | 结果 |
| --- | --- |
| `npm test`（`tsc -p .` + `node --test dist/tests/*.test.js`） | **118 passed / 0 failed**（原 112 + poller 5 + poller-integration 1） |
| `npm run typecheck`（strict，`--noEmit`） | **exit 0** |
| 轮询器单元测试（`tests/poller.test.ts`） | 5 项：周期轮询/幂等 start/统计/stop；指数退避（100→200→250 封顶）与成功清零、`onError` 上下文；重叠 poll 共享在途、`stopAndWait` 等在途完成且不排程、停止后 `pollNow` 单次不排程；`createNodePoller` 满批 drain（延迟 0）/非空 `onBatch`/`countItems`/`drainWhenFull:false`；参数校验 + 向下抖动（100×0.9=90）+ `onResult` 抛错按错误退避 |
| 轮询器真实栈集成测试（`tests/poller-integration.test.ts`） | 通过：真实 aWeb 收件箱轮询到 Alice 消息，verdict ok & `Replied`、`transportVerified=true`，`stopAndWait()` 后 `errors=0`、无残留定时器 |
| 异步传输基准（10 次迭代） | 见 §2.2 表；脚本 `tools/bench-transport.mjs` 可复现（`npm run bench:transport -- --iterations 10 --json`） |
| Python 全量回归 | **166 passed**（Python 源码未改）；`agentlink-protocol/validate.py` → **PASS** |

## 4. 变更文件

- `agentlink-ts-sdk/src/poller.ts`：新增 `PollingRunner`、`createNodePoller`、`PollableNode` 等类型。
- `agentlink-ts-sdk/src/index.ts`：导出轮询 API。
- `agentlink-ts-sdk/tests/poller.test.ts`（5）、`tests/poller-integration.test.ts`（1）：新增 6 项测试。
- `agentlink-ts-sdk/tools/bench-transport.mjs`：同步 vs 异步传输基准脚本（含心跳阻塞测量）。
- `agentlink-ts-sdk/package.json` / `package-lock.json`：版本 `0.7.0`；新增 `bench:transport` 脚本。
- `agentlink-ts-sdk/README.md`：v0.7.0、118 tests、模块表、轮询章节、异步评估摘要与边界。
- `agentlink-sdk/README.md`：TS SDK 进展（P3–P8）与报告列表更新。

## 5. 边界与后续

- **轮询器**：统计仅在内存（重启清零/不持久化）；抖动只向下不向上；`stop()` 不中止在途 poll（对同步 `aw`
  也无法中止）；定时基于 `setTimeout`，无补跑（除满批 drain 立即续拉）；`onResult`/`onBatch` 抛错会按 poll
  错误计入退避；`limit` 上限受传输层约束（aWeb inbox 分页需调大 `limit`）。
- **同步适配器仍阻塞**：`PollingRunner` 本身不能消除 `AwebAdapter` 的同步阻塞；在 P9 异步节点落地前，
  仅建议低频轮询或 Worker 托管；`PollingRunner` 接受异步 poll，届时无需改动。
- **评估基准的局限**：单机本地 aWeb（loopback + 本地 Docker），未测公网/TLS/慢服务端/高并发；心跳测的是
  事件循环停顿而非 CPU 利用率；异步方案的性能上限（吞吐/背压）需 P9 落地后压测。基准脚本会向本地 Bob 工作区
  投递少量无害纯文本邮件，未纳入 `npm test`，也不在 npm 包 `files` 内。
- **P9 之前不要切换生产默认**：同步 `AwebAdapter`、`AgentLinkNode`、`PollingRunner` 现有行为与 118 项测试
  保持不变；恢复点即当前 v0.7.0。
- **仍存 TS 缺口**：legacy 裸 base64 `app_signature` 向量、`did:web` 证书 pinning、Collect 的 `--since`
  时间窗/验证包原子写（见 P7 报告）。

后续建议：按 §2.4 实施 P9（`AsyncTransportAdapter` + `AsyncAwebAdapter` + `AsyncAgentLinkNode`，复用管线并
验收心跳停顿门槛）→ 视需要补 legacy 签名向量与 `did:web` 证书 pinning。
