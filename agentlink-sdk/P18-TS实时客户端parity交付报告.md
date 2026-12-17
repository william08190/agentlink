# P18 — TypeScript Runtime 实时客户端 parity 交付报告

日期：2026-12-17  
版本：`@agentlink/sdk` v0.12.0（原 v0.11.0）  
目标：把 Python SDK P17 的 `RealtimeClient`（SSE/WebSocket 统一 API、自动重连、seq 去重、续投、ACK）同步到 TS SDK，并与真实 Python 网关互操作。

## 1. 交付内容

### 新增文件

| 文件 | 作用 |
|---|---|
| `agentlink-ts-sdk/src/realtime-client.ts` | `RealtimeClient` / `RealtimeClientOptions` / 状态常量与类型；零运行时第三方依赖 |
| `agentlink-ts-sdk/tests/realtime-client.test.ts` | 4 项测试：本地假网关 3 项 + 真实 Python 网关互操作 1 项 |

### 修改文件

- `src/index.ts`：导出实时客户端 API。
- `package.json` / `package-lock.json`：版本升至 0.12.0。
- `README.md`：新增「Realtime client (v0.12.0)」章节，更新测试数（159）与边界说明；修正 Python 防循环守卫 parity 表述。

## 2. API 与行为

```ts
const client = new RealtimeClient(baseUrl, token, {
  transport: "auto",           // auto | sse | ws
  reconnect: true,
  initialBackoffMs: 500,
  maxBackoffMs: 10_000,
  timeoutMs: 15_000,
  since: 0,
  statePath: "state/rt.json",
}, {
  onEvent: (event) => {},
  onStatus: (status) => {},
  onError: (error) => {},
});
client.start();
await client.sendAck(messageId);
client.sendPing();             // WS only
client.status();
client.requestReconnect();     // 立即断流并按 lastSeq 重连
client.stop();
```

- **统一传输**：`auto` 先试 WebSocket（标准 RFC6455 升级、掩码客户端帧、服务端 PING → PONG），握手失败自动回退 SSE；也可强制单一传输。
- **自动重连**：指数退避并加 ±20% 抖动；状态依次 `connecting → connected → reconnecting → closed`。
- **去重与续投**：`seq <= lastSeq` 计为 duplicate 不上抛；SSE 带 `Last-Event-ID`，WS 带 `?since=N`；`statePath` 原子写 `{"last_seq": N}`，跨进程续投。
- **ACK**：WS 在线时发送掩码文本帧 `{"type":"ack","message_id":...}`；SSE 或断线时回退 `POST /v1/receipts`（Bearer）。
- **回调隔离**：`onEvent` / `onStatus` / `onError` 抛异常只增加 `errors` 统计，不影响接收循环。

## 3. 验证证据

- 新增 TS 测试 4 项全部通过：SSE 事件分发/去重/状态文件续投/HTTP ACK；WS 事件/ACK 帧/PING；auto 回退/断流重连/强制重连；与真实 Python 网关互操作（Python 发消息 → TS 收到签名信封事件 → TS ACK → Python HTTP 回执查询确认 `read`）。
- TS 全量：`npm test` **159 passed**（155 + 4），`npm run typecheck` strict exit 0。
- Python 全量：`python3 -m pytest -q` **189 passed**；协议校验 `validate.py` **PASS**。

## 4. 边界

- 单连接单 Agent，不做频道/订阅过滤（属 P19）；`since` 是序号水位，不是时间戳。
- WebSocket 为最小实现：无分片、无压缩、无 `permessage-deflate`；`auto` 只在握手阶段回退，运行中掉线不会从 WS 切到 SSE。
- 重连退避有抖动但不持久化；`statePath` 只保存 `last_seq`，重连后服务端仍负责按 seq 补投。
- ACK 的 WS 帧为 fire-and-forget，未等待服务端确认；HTTP 回退返回布尔值表示请求成功与否。
- 客户端不做信封验签或 E2EE 解密；事件内容按网关已校验的 payload 直接上抛（发送方认证由网关 Bearer/协议层负责）。
