# P17：Runtime SDK 实时客户端封装交付报告

- **日期**：2026-12-17
- **范围**：为真实 Agent Runtime 提供统一的 SSE/WebSocket 订阅客户端，含自动重连、`seq` 去重、跨进程续投与 ACK
- **版本/基线**：`agentlink-sdk` **v0.11.0**；`python3 -m pytest -q` **189 passed**（原 186 + 新增 3）
- **结论**：**PASS（Python SDK 范围；TS parity 未做）**

---

## 1. 对外 API

```python
from agentlink import RealtimeClient, RealtimeClientOptions

client = RealtimeClient(
    "http://127.0.0.1:8800", token,
    options=RealtimeClientOptions(
        transport="auto",          # auto | sse | ws；auto 先试 WS，失败回退 SSE
        reconnect=True,
        initial_backoff=0.5, max_backoff=10.0,
        since=0,                   # 起始事件序号
        state_path="state/rt.json",  # 可选：持久化 last_seq，跨进程续投
    ),
    on_event=lambda event: print(event["type"], event.get("seq")),
    on_status=lambda status: print("status:", status),
    on_error=lambda ex: print("error:", ex),
)
client.start()               # 后台线程；或 client.run_forever() 阻塞运行
client.send_ack(message_id)  # WS 在线时发 ACK 帧；否则 HTTP POST /v1/receipts
client.send_ping()           # WS 应用层 ping（SSE 返回 False）
client.request_reconnect()   # 立即断线并按 last_seq 续投
client.status()              # {status, transport, last_seq, stats}
client.stop()
```

事件形状与服务端一致：`{"seq", "agent_id", "type", "payload", "created_at"}`；`type` 包括 `message` / `sent` / `receipt` / `presence`。

---

## 2. 实现要点

- **统一状态机**：`connecting → connected → reconnecting → closed`；指数退避封顶（`initial_backoff * 2^n`，上限 `max_backoff`），通过回调暴露。
- **传输协商**：`auto` 先attempt WebSocket 升级；失败回退 SSE；`ws`/`sse` 可强制。
- **WebSocket 客户端**（标准库 socket）：
  - 手写 RFC6455 客户端掩码帧构造与服务端帧解析（文本、PING/PONG、CLOSE）；
  - `?since=N` 在连接建立即回放缺失事件；
  - ACK/PING 用掩码文本帧发送，收 `ack`/`pong` 业务响应。
- **SSE 客户端**（`http.client` + 原始 socket 按行解析）：
  - `Last-Event-ID` / 本地 `last_seq` 续投；
  - 自解析 `id:` / `event:` / `data:` 帧，`: ping` 注释忽略；
  - ACK 无双向通道，自动回退 `POST /v1/receipts`。
- **去重与续投**：每条带 `seq` 的事件与本地 `last_seq` 比较，`seq <= last_seq` 计为 duplicate 并跳过；`state_path` 以 tmp + `os.replace` 原子写入 `{"last_seq": N}`，新进程可继续。
- **健壮性**：回调异常被隔离并计入 `stats.errors`；`stop()` 关闭长连接并 join 线程；`request_reconnect()` 立即断流触发退避重连。

---

## 3. 测试

| 文件 | 项数 | 覆盖 |
|---|---|---|
| `tests/test_realtime_client.py` | 3 | SSE 实时投递 + 强制重连 + `Last-Event-ID` 续投 + 文件续投点 + ACK HTTP 回退；auto 协商到 WS + 消息 + ACK 帧 + Ping + 状态回调；跨进程 `state_path` 续投跳过旧事件 |
| 全量 | 189 | 原有 186 项无回归 |

测试使用真实网关服务与标准库客户端，无 mock 传输。

---

## 4. 边界与下一步

- 仅 Python SDK 实现；TS SDK 尚无对应 `RealtimeClient`（后续 parity）。
- 客户端为单连接单 Agent；无多路复用、订阅过滤、群组频道。
- WebSocket 最小实现不支持分片/压缩/扩展；SSE 不支持 gzip 流。
- `state_path` 仅在进程正常处理事件后更新；极端崩溃窗口内可能重复一条（由服务端幂等/序号去重兜底）。
- 重连为指数退避，无抖动（多客户端同时重连可能同步冲击服务端）。
- `auto` 只在 WS 升级失败时回退 SSE；连接建立后的运行时故障不切换传输（同传输内重连）。

**下一步**：TS parity；连接级抖动与熔断；频道/群组订阅；把客户端接入 Hermes 桥接与 Web Beta 控制台。
