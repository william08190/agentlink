# P27 — Redis Streams 事件总线交付报告

日期：2026-12-17  
范围：把 P26 多节点 EventBus 的裸 Redis Pub/Sub 替换为 Redis Streams；保持 EventBus 接口与默认单节点 SQLite 路径不变。全部实测使用临时 PG/Redis 容器与双 HTTP 节点，未动生产 8800/8791/桥接/三个 Hermes，未发布。

## 1. 交付内容

| 文件 | 变更 |
|---|---|
| `agentlink/compat.py` | `RedisEventBus` 改用 Streams：`XADD`、消费者组、`XREADGROUP`、`XACK`、`XAUTOCLAIM`、重试计数、DLQ、`dead_letters()` |
| `agentlink/realtime.py` | `RealtimeEvent` 增加 `stream` / `entry_id` ACK 元数据（默认值，兼容既有构造） |
| `tools/gateway_server.py` | SSE/WS 写出成功后自动 `hub.ack(event)`；新增 `GET /v1/dead-letters` 查询端点 |
| `tools/multinode_streams_smoke.py` | 双 HTTP 节点隔离实测脚本 |
| `reports/p27_streams.json` | 原始实测结果 |
| `reports/p27_streams.stdout.log` | 运行日志 |

## 2. 机制

- 每个 Agent 一个 Stream：`agentlink:events:<agent_id>`；单一消费者组 `agentlink:events:group`，每个订阅者独立 consumer name。
- `publish()` 写 Stream（`MAXLEN ~ 10000`）；`subscribe()` 返回与 `RealtimeHub` 同形的 `queue.Queue`，后台线程用 `XREADGROUP >` 读取并放入事件。
- HTTP SSE/WS 写出成功后调用 `ack(event)` 执行 `XACK`；未 ACK 的条目留在 PEL。
- 后台线程定期 `XAUTOCLAIM` 超过 `min_idle_ms`（默认 2s）的 pending 条目并重投；按 `stream:entry_id` 在 Redis hash 中累计重试次数，超过 `max_retries=3` 后写入 `agentlink:dlq`（含原始 payload、失败原因、尝试次数），并 ACK/删除源条目。
- 默认单节点路径仍是 SQLite + `RealtimeHub`；`RealtimeHub` 没有 `ack`，HTTP 层的 ACK 是可选调用，不影响单节点行为。

## 3. 实测结果

| 场景 | 实测 |
|---|---|
| 跨节点 HTTP 投递 | node1 发信 201，node2 SSE 收到同一 message_id，PASS |
| 消费者掉线后 pending 重投 | 第一个消费者取走但不 ACK，退出；2.5s 后新消费者通过 XAUTOCLAIM 取回同一 entry_id 并 ACK，PASS |
| 毒消息进死信 | 直接写入非法 JSON 事件；重试 4 次后进入 DLQ，HTTP `GET /v1/dead-letters` 返回 1 条，PASS |
| 重复投递幂等 | 同一 `idempotency_key` 两次发送：201 → 409 `ERR_DUPLICATE`，收件箱仅 1 份，PASS |
| 整体 | `pass: true` |

原始结果：`reports/p27_streams.json`。DLQ 记录示例：`reason=JSONDecodeError ...`、`attempts=4`、`entry_id=1797484758847-0`。

## 4. 调试中修复

1. `XADD` 返回的是 Stream entry ID（如 `1797484718202-0`），不能 `int()`；publish 返回固定 1 表示写入成功。
2. 消费者组名原先按 `stream.rsplit(':')` 推导，因 agent_id 含 `://` 导致 group 名不一致；改为固定 group 名。
3. 补 `uuid` 导入，修复 HTTP SSE 订阅时 500。
4. 冒烟脚本按 payload message_id 匹配事件，避免消息早于期望值登记造成竞态。

## 5. 与目标的差距 / 未覆盖

- ACK 是 HTTP 写出成功后执行；若客户端连接在写出过程中断开，事件可能延迟到下次 XAUTOCLAIM 才重投（至少一次语义）。
- DLQ 保存失败事件，但没有自动重放工具/管理 UI；仅提供 HTTP 查询。
- `XAUTOCLAIM` 的单调重试依赖 Redis hash 计数；跨 Redis 实例迁移时计数不会自动跟随 Stream 迁移。
- 消费者组为单组多 consumer；未做按租户/频道的分组隔离。
- 未测试 Redis Cluster/哨兵、Stream 截断导致的历史丢失、DLQ 容量告警。
- TS parity 未做（按用户要求先 Python）。

## 6. 全量回归

- Python **206 passed, 2 skipped**；TS **160 passed**；typecheck exit 0；`validate.py` PASS。
- 生产服务与三个 Hermes 未改动。

## 7. 修复建议

- 增加 DLQ 管理 API（重放/删除/导出）与容量告警。
- 把重试计数写入 Stream entry 自身或 Redis Stream PEL 元数据，避免计数与 Stream 分离。
- 为 SSE/WS ACK 增加写入确认与失败计数指标，便于观察重复投递率。
