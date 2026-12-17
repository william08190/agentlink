# P26 — 多节点 API 兼容层交付报告

日期：2026-12-17  
范围：把 `GatewayService` 公共接口抽象为 Store/Bus 协议，提供 SQLite 与 PostgreSQL 两种实现；HTTP 服务可按配置切换，默认仍 SQLite；ProtocolGateway 的 schema/签名/审批管线接入多节点路径。全部实测使用隔离临时 PG/Redis 容器与临时目录，未动生产 8800、桥接与三个 Hermes。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/compat.py` | `GatewayStore` / `EventBus` 协议；`SQLiteGatewayStore`、`PostgresGatewayStore`、`RedisEventBus`、`MultiNodeGatewayService`、两个 build 工厂 |
| `agentlink/service.py` | 抽出模块级 `load_envelope()` 与 `GatewayService.store_envelope()` / `store_event()`，协议校验与持久化解耦；公共行为不变 |
| `agentlink/multinode.py` | PG Store 补齐 get/list agents/messages/receipts/channels、幂等持久化、事件落库、Presence 等接口 |
| `tools/gateway_server.py` | `make_server(..., backend="sqlite"\|"postgres", pg_dsn, redis_url)` 与 CLI `--backend/--pg-dsn/--redis-url`，默认 sqlite |
| `tests/test_compat_layer.py` | SQLite 后端协议符合性、频道与敏感动作拦截、可选 PG 形态测试 |
| `tools/multinode_api_smoke.py` | 两个 HTTP 节点共享临时 PG/Redis 的隔离端到端实测 |
| `reports/p26_multinode_api.json` | 原始实测结果 |

## 2. 架构与默认路径

- `GatewayStore`：注册/认证/Agent 目录、信封持久化、消息/收件箱/回执、事件落库与回放、频道成员与历史。
- `EventBus`：与现有 `RealtimeHub` 同形（`publish/subscribe/unsubscribe/presence`）；Redis 实现用 Pub/Sub + 后台队列适配 SSE/WS 循环，HTTP handler 不需改动。
- `MultiNodeGatewayService` 在持久化前统一调用 `ProtocolGateway.process()`，保留 schema、control 签名存在性、反注入、审批状态、幂等与状态机。
- 默认 HTTP 启动（不传 `--backend`）仍走 SQLite + 进程内 `RealtimeHub`；`agentlink/__init__.py` 未导出兼容层，可选驱动仍不进入默认依赖。

## 3. 实测结果

### HTTP 双节点（临时 PostgreSQL + Redis）

| 检查项 | 实测 |
|---|---|
| node1/node2 `/healthz` | 200 / 200 |
| node1 发信 → node2 SSE 收到 | **PASS**，message_id 一致 |
| 未签名 + 未审批敏感控制 | HTTP 400，`ERR_IDENTITY_UNVERIFIED` |
| 已签名 + 未审批敏感控制 | HTTP 400，`ERR_APPROVAL_REQUIRED` |
| 整体 | `pass: true` |

原始结果：`reports/p26_multinode_api.json`（node1/node2 端口、消息 ID、事件类型均记录）。

### SQLite 兼容层单测

- `isinstance(store, GatewayStore)` / `isinstance(bus, EventBus)` 通过；
- SQLite 后端注册、认证、SSE 事件、收件箱、频道与 @mention 路由通过；
- 同一协议门控在 SQLite 兼容层同样拦截未签名/未审批控制，并放行已审批正例。

## 4. 调试中修复

1. `build_sqlite_service` 未显式传递默认 state_dir，导致多节点兼容服务的 ProtocolGateway 使用 SDK 根目录下的共享 `gateway-state`，全量测试中产生跨用例幂等冲突（409）。已改为按 db_path 推导隔离的 state_dir。
2. Redis SSE 订阅存在 ack/消息竞态：冒烟脚本现在先启动订阅、预热预检事件，再按收到的 message_id 匹配，避免消息早于订阅或早于期望值登记而丢失。
3. 冒烟脚本最初移除了多余导入并保留调试字段（`event_types_seen`、`received_message_ids`），便于复跑排查。

## 5. 与目标的差距 / 未覆盖

- PG 兼容层尚未实现完整 `AutoReplyGuard` 与 TS parity；本轮按用户要求先 Python。
- Redis 使用裸 Pub/Sub，掉线期间事件靠 PG `events_since` 回放；没有 Redis Streams 消费者组/ACK/死信。
- PG Store 的 `inbox` 未读过滤通过逐条查回执实现，未做 SQL 层 JOIN 优化；大规模消息量下需加索引/查询下推。
- presence 仅 Redis set TTL，无心跳续约/离线事件广播；HTTP presence 接口返回结构与单节点简化一致但未做多节点聚合展示。
- 未做 SQLite → PG 数据迁移、token 兼容、备份格式兼容、协议版本漂移测试。
- 未把多节点路径暴露到生产 Compose；`deploy/docker-compose.yml` 仍为单节点默认。
- TS 侧未做 Store/Bus parity（后续任务）。

## 6. 全量回归

- Python **206 passed, 2 skipped**（live PG/Redis 单测默认跳过，冒烟脚本独立实跑）；TS **160 passed**；typecheck exit 0；`validate.py` PASS。
- 生产 8800、控制台 8791、生产桥接与三个 Hermes 均保持原状。

## 7. 修复建议

- 用 Redis Streams 替代 Pub/Sub，补 ACK、pending、死信与消费者组。
- 为 PG inbox/events 增加复合索引与 SQL 层未读过滤；给 Presence 加 TTL 续约与离线广播。
- 抽 `AutoReplyGuard` 到兼容层并在 TS SDK 实现 parity。
- 先做 SQLite→PG 迁移演练与一致性校验，再切换生产 Compose 配置。
