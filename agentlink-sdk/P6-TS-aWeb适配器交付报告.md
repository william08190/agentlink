# P6 TS aWeb 传输适配器交付报告

> 日期：2026-12-16 · 包：`agentlink-ts-sdk/`（`@agentlink/sdk` v0.5.0）· 零运行时第三方依赖

## 1. 交付范围

为 TypeScript SDK 搭建与 Python `adapters/aweb.py` 对等的真实传输适配器：
`AwebAdapter`（`src/adapters/aweb.ts`，独立子路径 `@agentlink/sdk/adapters/aweb`），
通过 `aw` CLI 接入 aWeb 邮件传输，使 TS `AgentLinkNode` 可在真实 aWeb 栈上收发企业消息，
并用单元测试（假 `aw`）+ 真实栈集成测试覆盖。

| 能力 | 实现 |
| --- | --- |
| 适配器模块 | `src/adapters/aweb.ts`：`AwebAdapter implements TransportAdapter`、`AwebAdapterError`、`AwebAdapterOptions`、`DEFAULT_AWEB_REGISTRY_URL`（`http://localhost:8010`）、`DEFAULT_AWEB_TIMEOUT_MS`（60000）；唯一接触 `node:child_process` 与 `aw` 的模块 |
| 分层/导出 | 独立子路径导出 `package.json` `exports["./adapters/aweb"]`（`types`/`import` → `dist/src/adapters/aweb.*`）；**不**从核心 `src/index.ts` 重导出，保持核心包零传输依赖（实测 `"AwebAdapter" in core === false`，子路径 `import` 可用） |
| `send` | body 写入 `mkdtemp` 临时目录下的 `body.json`（0600），`finally` 递归删除；同步 `spawnSync(awBin, ["mail","send","--to",to,"--subject",subject,"--body-file",bodyPath,"--json"], {cwd: workspaceDir, env, encoding:"utf8", timeout: timeoutMs, maxBuffer: 16MB})`；`nativeE2ee` 时追加 `--e2ee`（失败关闭）；解析 `message_id/status/conversation_id/recipient_did/delivered_at` 为 `SendReceipt{ok, transportMessageId, status, error, transportMeta}`；`transportMeta` 额外带 `agentlink_message_id`（来自 `SendOptions.agentlinkMessageId`）及任意 `agentlink_*` 选项 |
| `send` 失败语义 | 非零退出 / 非法 JSON / 超时（`ETIMEDOUT`）/ spawn 错误 / 参数非法 → 返回 `{ok:false, error}`（≤500 字符，不抛出）；超时文案 `aw mail send timed out after <ms>ms`；临时目录在失败与超时路径同样清理 |
| `receive` | 同步运行 `aw mail inbox --json --limit N [--show-all]`（默认 `limit=50, onlyUnread=true`，limit 归一化 `max(1, trunc)`）；映射 `body`、`verification_status.toLowerCase()==="verified"` → `transportVerified`，`transportMeta{message_id, conversation_id, from_alias, from_did, subject, created_at}`（缺失为 `null`）；跳过非对象项 |
| `receive` 失败语义 | 非零退出 / spawn 错误 / 超时 / 非法 JSON / 非对象 JSON → 抛 `AwebAdapterError`（携带 `exitCode`、`timedOut`） |
| 环境 | `process.env` → 覆盖 `AWID_REGISTRY_URL = registryUrl` → 再叠加 `options.env`（显式 `env.AWID_REGISTRY_URL` 优先，与 Python `self.env.update(env)` 一致）；子进程 `cwd = workspaceDir` |
| 其他接口 | `identity()` 返回 `agentId`；`capabilities()` 与 Python 字段一致（`transport:"aweb"`, `durable_delivery`, `transport_signature`, `identity_verification`, `e2ee:true`, `native_e2ee_enabled`, `chat:true`, `max_body_note`） |
| 构造校验 | `awBin` 非空且存在（`aw executable not found`）、`workspaceDir` 非空且为目录（`workspace dir not found`）、`agentId` 非空白、`timeoutMs > 0`、`registryUrl` 非空 |
| 单元测试 | `tests/aweb-adapter.test.ts` 6 项，假 `aw` 脚本（可执行 `.cjs`）记录 `args/env/cwd/body` 并模拟成功/失败/坏 JSON/挂起超时/inbox 各种 `verification_status` |
| 集成测试 | `tests/aweb-integration.test.ts` 2 项：本机 Docker aWeb 栈（`http://localhost:8000/health` + 真实 `aw` + `alice`/`bob` 工作区），离线/缺 `aw` 时自动 skip；明文往返与 E2EE+身份链往返（发送侧叠加 `nativeE2ee: true`） |

## 2. 关键设计决策

- **同步适配器对齐同步接口**：TS `TransportAdapter` 为同步接口（`InMemoryTransport` 同步），
  `AwebAdapter` 用 `spawnSync` 而非异步 `execFile`，因此 TS `AgentLinkNode.sendText/receiveAndProcess`
  无需改造即可直接挂到真实 aWeb 上；代价是调用期间阻塞事件循环，由 `timeoutMs` 封顶（默认 60s）。
- **临时 body 文件安全**：每次 `send` 新建独立 `mkdtemp` 目录（POSIX 0700）与 0600 的 `body.json`，
  `finally { rmSync(dir, {recursive:true, force:true}) }` 覆盖成功、非零退出、超时路径；不落用户工作目录。
- **错误分层**：发送失败用 `SendReceipt{ok:false}` 表达（与 Python 一致，节点可把回执直接返回调用方）；
  拉取失败无法用回执表达，抛 `AwebAdapterError`（附 `exitCode`/`timedOut` 便于上层区分网络/超时/协议错误）。
- **环境变量顺序严格镜像 Python**：默认 `process.env`，再写 `AWID_REGISTRY_URL`，最后 `options.env`
  覆盖（显式 `AWID_REGISTRY_URL` 覆盖 `registryUrl`，测试已断言）。
- **核心零传输依赖**：`AwebAdapter` 仅以子路径 entry 暴露，核心 `index.ts` 不导入 `child_process`/`fs` 之外的
  子进程能力；测试断言核心命名空间不含 `AwebAdapter`。
- **集成测试自动跳过**：模块顶层检测 `aw` 二进制、`alice`/`bob` 工作区与 aWeb `/health`，任一缺失即 skip；
  消息匹配用 aWeb `message_id`（避免 UUIDv7 同毫秒 subject 撞名，与 Python 集成测试同一经验）。
- **真实栈覆盖双层 E2EE**：E2EE 集成测试里 Alice 的适配器启用 `nativeE2ee: true`，在应用层
  `al-e2ee-v1` 之上叠加 aWeb 原生 `--e2ee`；Bob 用普通适配器经 `aw` 解密后由 TS 节点解开应用层密文并验证
  应用签名、身份链 epoch。`receiveAndProcess` 产出 `agentlink_crypto.app_signature_verified === true`、
  `agentlink_identity.epoch === 0`，状态机走完 `Accepted..Replied`。

## 3. 验证结果

| 检查项 | 结果 |
| --- | --- |
| `npm test`（`tsc -p .` + `node --test dist/tests/*.test.js`） | **88 passed / 0 failed**（原 80 + 适配器单元 6 + 真实栈集成 2） |
| `npm run typecheck`（strict，`--noEmit`） | **exit 0** |
| 子路径导入 | `import("@agentlink/sdk/adapters/aweb")` → `AwebAdapter` 为 function；核心 `@agentlink/sdk` 不含 `AwebAdapter` |
| 适配器单元测试（假 `aw`） | 6 项通过：构造校验/`identity`/`capabilities`、`send` 参数+env+cwd+body+收据+临时文件清理、`--e2ee` 与 env 覆盖 `registryUrl`、失败/坏 JSON/超时回执与参数校验、`receive` 映射与 `--limit/--show-all`、`receive` 三类异常（退出码/坏 JSON/超时） |
| 真实 aWeb 集成测试 | 2 项通过：明文往返（`transportVerified=true`、状态机 `Accepted..Replied`、信封字段一致）；E2EE+身份链往返（`isCryptoEnvelope(body)=true`、`app_signature_verified=true`、epoch=0、`nativeE2ee` 叠加） |
| Python 全量回归 | **166 passed**（未改 Python 源码，基线不变）；`agentlink-protocol/validate.py` → **PASS** |

真实栈集成流程（`aw` + 本机 Docker `server-aweb-1`/`server-awid-1`/`postgres`/`redis`）：
Alice TS 节点 `sendText` → `AwebAdapter` 写入临时 body → `aw mail send --json` 投递；
Bob TS 节点轮询 `receiveAndProcess` → `aw mail inbox --json` → 解密（如适用）→ 身份链校验 → 网关管线。

## 4. 变更文件

- `agentlink-ts-sdk/src/adapters/aweb.ts`：新增 `AwebAdapter`、`AwebAdapterError`、`AwebAdapterOptions`、默认常量。
- `agentlink-ts-sdk/tests/aweb-adapter.test.ts`：新增 6 项单元测试（假 `aw` 脚本）。
- `agentlink-ts-sdk/tests/aweb-integration.test.ts`：新增 2 项真实 aWeb 栈集成测试（自动 skip）。
- `agentlink-ts-sdk/package.json` / `package-lock.json`：版本 `0.5.0`；新增 `exports["./adapters/aweb"]`。
- `agentlink-ts-sdk/README.md`：v0.5.0、模块表、aWeb 适配器章节、边界与测试计数（88 tests）。
- `agentlink-sdk/README.md`：TS SDK 进展与交付报告列表更新（P6）。

## 5. 已知边界与后续

- **同步阻塞**：`spawnSync` 在 `aw` 运行期间阻塞 Node 事件循环（默认上限 60s）；无持久连接/推送，
  集成模型为定时轮询 `receive()`；服务端并发高时需将适配器挪到 worker 或引入异步 `TransportAdapter` 变体。
- **依赖 `aw` 可执行文件与工作区**：构造时要求 `awBin` 存在且 `workspaceDir` 为目录；不负责 `aw` 安装、
  登录、团队加入或工作区初始化；不支持 Windows `.cmd` shim。
- **依赖 `aw` 输出结构**：`mail send` JSON 的 `message_id/status/conversation_id/recipient_did/delivered_at`
  与 `mail inbox` JSON 的 `messages[].body/verification_status/...` 字段按当前 `aw` 版本解析；`aw` 升级改字段
  需同步适配器（缺失字段降级为 `null`/空串，不抛错）。
- **inbox 语义继承 aWeb**：默认 `onlyUnread=true` 会依赖 `aw mail inbox` 的已读标记（拉取即标记已读）；
  需要重读历史用 `receive(limit, false)`（`--show-all`）。
- **输出上限/错误截断**：`aw` 输出缓冲上限 16MB（超限 `ENOBUFS` 按失败处理）；错误文本截断至 500 字符。
- **集成测试会真实投递并标记已读**：依赖本机 Docker aWeb 栈与已有 `alice`/`bob` 工作区；栈未启动时自动跳过，
  不会失败；测试消息会留存于 aWeb 数据库（与 Python 集成测试相同），每次运行使用随机 idempotency key。
- **`nativeE2ee` 仅透传 `--e2ee`**：加密/解密由 aWeb 完成，TS 侧不实现原生 `encrypted_v2`；该标志作为叠加防御，
  应用层 `al-e2ee-v1` 不依赖它。
- **其余 TS 缺口**：控制台、验证包从 aWeb/状态目录自动采集、legacy 裸 base64 `app_signature` 向量、
  `did:web` 证书 pinning、手写 schema 子集等仍未移植（见 README）。

后续建议：TS 控制台（或多用户鉴权的最小只读面板）→ 用 `AwebAdapter` + 状态目录实现验证包自动采集
→ TS 侧调度/轮询助手（`pollOnce`/退避）与异步传输接口评估。
