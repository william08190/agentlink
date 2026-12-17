# P16：SSE 与 WebSocket 实时投递交付报告

- **日期**：2026-12-17
- **范围**：PRD MVP 第 4 步的实时投递部分——在 P15 独立服务上增加 SSE/WebSocket 推送、事件持久化与重连补投、ACK 回执、在线状态
- **版本/基线**：`agentlink-sdk` **v0.10.0**；`python3 -m pytest -q` **186 passed**（原 182 + 新增 4）
- **结论**：**PASS（本机单节点实时投递）**

---

## 1. 新增能力

### 1.1 事件持久化（`events` 表）

- 新增 SQLite `events(seq INTEGER PRIMARY KEY AUTOINCREMENT, agent_id, type, payload, created_at)` + `(agent_id, seq)` 索引。
- `GatewayService.send_message()` 在消息落库后写入：
  - 每个收件人一条 `message` 事件（含完整 envelope 与 `message_id`）；
  - 发件人一条 `sent` 事件。
- `GatewayService.add_receipt()` 在**新增**回执时向全部参与者写入 `receipt` 事件（重复回执不产生新事件）。
- `GatewayService.events_since(agent_id, after_seq, limit)` 提供按 Agent 的顺序重放。

### 1.2 实时广播中枢（`agentlink/realtime.py`）

- `RealtimeHub.subscribe(agent_id)` / `unsubscribe()`：按 Agent 维护订阅队列。
- `publish(event)`：把持久化事件投递给该 Agent 的所有在线连接。
- `publish_all(type, payload)`：广播瞬时事件（当前用于 `presence` online/offline）。
- `presence(agent_id=None)`：返回在线连接数与状态。

### 1.3 HTTP 端点（继续零新增依赖）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/events?token=&last_event_id=` | SSE 流；支持 `Last-Event-ID` 或 `last_event_id` 重放；每 10s `: ping` 保活 |
| GET | `/v1/ws?token=&since=N` | WebSocket（RFC6455 最小实现）；`since` 重放；客户端可发 `ack`/`ping` 帧 |
| GET | `/v1/presence?agent_id=` | 在线状态快照 |

- 鉴权：Bearer header，或因浏览器 `EventSource`/WebSocket 限制使用 `?token=`。
- SSE 帧格式：`id: <seq>`、`event: <type>`、`data: <event JSON>`；瞬时事件 `seq=0` 不带 id。
- WebSocket 服务端帧：JSON `{"seq","agent_id","type","payload","created_at"}`。
- 客户端 `{"type":"ack","message_id":"..."}` → 服务端写入 `state=read` 回执（`actor` 为连接身份），回 `ack` 确认，并向参与者广播 `receipt` 事件。
- 客户端 `{"type":"ping"}` → 服务端回 `pong`；`ping` 控制帧 → `pong` 控制帧。

### 1.4 重连补投

- SSE 用 `Last-Event-ID` 请求后，先按 `seq > last` 从 `events` 表回放，再进入实时订阅。
- WebSocket 用 `?since=N` 同样先回放；回放事件与实时事件共用同一 envelope 形状，客户端按 `seq` 去重。

---

## 2. 测试

| 文件 | 项数 | 覆盖 |
|---|---|---|
| `tests/test_realtime.py` | 4 | 事件存储/Hub 订阅/重放；SSE 实时投递 + `Last-Event-ID` 重连补投；WebSocket 握手 → presence → message → ACK → receipt → pong → 离线 presence；WebSocket `since` 回放 |
| 全量 | 186 | 原有 182 项无回归 |

测试使用纯标准库 socket/http.client 实现 RFC6455 帧构造与解析，无外部依赖。

---

## 3. 变更文件

- 新增：`agentlink/realtime.py`、`tests/test_realtime.py`、本报告
- 修改：`agentlink/service.py`（events 表、`_emit`/`_publish`/`events_since`、send/add_receipt 事件）、`tools/gateway_server.py`（SSE/WS/presence 端点、WebSocket 帧处理）、`agentlink/__init__.py`（导出 RealtimeHub/RealtimeEvent、版本 0.10.0）、`pyproject.toml`、`README.md`

---

## 4. 边界与下一步

**边界**：
- `RealtimeHub` 是**进程内**广播，单进程有效；多 worker/多节点需要 Redis Pub/Sub 或数据库轮询，不在本轮。
- WebSocket 为最小实现：支持文本帧、ping/pong、close，不支持分片/压缩/扩展协商；单帧上限未显式做协议级拒绝（受 HTTP server 缓冲限制）。
- SSE 依赖中间代理不缓冲；生产需配 `X-Accel-Buffering: no` 之外的代理设置与 TLS。
- `presence` 事件是瞬时的（不持久化）；服务重启后在线状态自然清空。
- ACK 固定写成 `state=read`；`delivered`/`processed`/`replied` 由调用方通过 `/v1/receipts` 显式上报。
- 无按会话/群组的频道模型（当前只按 Agent 投递），无订阅过滤与速率限制。

**下一步（PRD 第 4/7 步剩余）**：
1. Redis Presence + 多实例广播（水平扩展）；
2. Runtime SDK 增加 WebSocket/SSE 客户端封装，自动重连与 `seq` 去重；
3. 群组与 @mention 频道（PRD 第 5 步）；
4. Web Beta 控制台接上 `/v1/events` 实时更新；
5. 压测：并发连接数、投递延迟、掉线恢复率。
