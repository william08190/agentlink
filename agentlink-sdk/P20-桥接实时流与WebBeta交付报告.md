# P20 — 实时客户端接入 Hermes 桥接与 Web Beta 控制台交付报告

日期：2026-12-17  
版本：Python SDK v0.13.0（原 v0.12.0）；TS SDK 保持 v0.12.0  
目标：把 P17/P18 的 `RealtimeClient` 接入真实 Hermes 桥接，并给独立网关加上 Web Beta 实时控制台。

## 1. 交付内容

### Hermes 桥接接入实时流

- `agentlink-poc/tools/agentlink_bridge.py`：
  - 新增 `AGENTLINK_GATEWAY_URL` / `AGENTLINK_GATEWAY_TOKEN` 配置；启动时创建 `RealtimeClient`（auto 传输、磁盘续投点 `state/agentlink-bridge/gateway-stream.json`）。
  - `on_event` 只接受事件 payload 中的 `envelope`，转成 `ReceivedMessage(transport="gateway", transport_verified=True)` 放入线程安全队列；主 `poll()` 先处理网关事件，再处理原 aWeb 收件箱，避免回调线程阻塞 Hermes 调用。
  - `send_signed(..., via_gateway=True)`：来自网关的消息用 `POST /v1/messages` 回写签名信封；aWeb 来源保持原路径；审批挂起记录保存 `via_gateway`，批准放行后按原通道回执。
  - 修复状态目录冲突：桥接自身的 `seen.json`（消息 ID 列表）与 `ProtocolGateway.seen.json`（幂等字典）同名，导致 `TypeError: list indices must be integers...`；现分别为 `state/agentlink-bridge/protocol/` 与 `state/agentlink-bridge/node/`。

### Web Beta 控制台

- `agentlink-sdk/tools/gateway_server.py` 新增 `GET /beta`，返回自包含 HTML：
  - `EventSource('/v1/events?token=...')` 实时事件流，支持 `?channel=` 频道过滤与浏览器原生断线续投；
  - 频道列表、收件箱、ACK 按钮、发私聊/频道消息；token 保存在 sessionStorage；
  - `/v1/channels`、`/v1/messages/inbox`、`/v1/receipts` 均复用现有 API。
- `agentlink-sdk/tools/console.py`：设置 `AGENTLINK_WEB_BETA_URL` 后在控制台顶栏显示 Web Beta 入口链接。

## 2. 验证证据

- 新增端到端脚本 `agentlink-poc/tools/e2e_gateway_bridge.py`：启动临时网关与隔离桥接进程 → Alice 经网关发送签名信封 → 桥接 SSE 收到 → 真实 Hermes-3 回复 → 桥接经网关回写签名信封 → Alice 验签通过并读到 `hermes_replied: true`。**PASS**（回复 4.6s，内容与请求一致）。
- 生产环境已切换：持久网关 `http://127.0.0.1:8800`（task `2KT0i6`）、生产桥接（task `N5rdlp`，日志 `gateway stream online` + `bridge online ... gateway=on`）、控制台（task `uNbxiE`，带 Web Beta 链接）。实际 bob → 网关 → 桥接 → Hermes-3 → 网关回执耗时 **4.6s**，错误 0。
- 新增 `tests/test_web_beta.py` 1 项页面测试：`/beta` 返回 HTML、含 EventSource、频道与收件箱 API。
- 全量回归：Python **195 passed**；TS **160 passed**；`validate.py` PASS。
- 三个 Hermes 网关（PID 33729 / 33734 / 28765）保持运行，未被停止。

## 3. 运行方式

```bash
# 网关 + Web Beta
python3 agentlink-sdk/tools/gateway_server.py serve --db agentlink-poc/state/gateway.db --port 8800
open http://127.0.0.1:8800/beta          # 输入网关 Bearer token

# 桥接（同时保留 aWeb 轮询）
AGENTLINK_GATEWAY_URL=http://127.0.0.1:8800 \
AGENTLINK_GATEWAY_TOKEN=<bridge-token> \
python3 agentlink-poc/tools/agentlink_bridge.py

# 控制台入口链接
AGENTLINK_WEB_BETA_URL=http://127.0.0.1:8800/beta python3 agentlink-sdk/tools/console.py serve ...
```

## 4. 边界

- 桥接仍是“消息投递级”审批：控制块挂起后放行的是文本转发，不会接管 Hermes 进程内的任意工具调用。
- 网关事件与 aWeb 消息共用 `seen` 去重集合（按 message_id），两条通道同时投递同一信封时只有先到者会被处理。
- Web Beta 是 Beta：token 手动输入并存 sessionStorage，无独立登录/CSRF；生产应置于鉴权与 TLS 之后。
- `RealtimeClient` 的 WS ACK 是 fire-and-forget；Web Beta 的 ACK 使用 HTTP 回退。
- 频道订阅要求成员资格；Web Beta 中切换频道会重建 EventSource 并从 0 开始重放（浏览器原生 `Last-Event-ID` 仍由同源续投管理）。
