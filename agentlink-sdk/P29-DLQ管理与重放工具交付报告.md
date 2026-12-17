# P29 — DLQ 管理与重放工具交付报告

日期：2026-12-17  
范围：在 P27 Redis Streams 死信队列之上补齐管理 API、CLI、重放与容量告警；全部隔离临时 Redis/网关实测，未动生产服务。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/compat.py` | `RedisEventBus` 增加 DLQ `dlq_id`、重放（单条/批量 + payload patch）、删除、导出、重放幂等标记、`metrics()` 与超阈值告警日志 |
| `tools/gateway_server.py` | `GET /v1/dead-letters/export`、`POST /v1/dead-letters/replay`、`DELETE /v1/dead-letters/{id}`、`GET /v1/metrics` |
| `tools/dlq_cli.py` | 离线 CLI：`list` / `export` / `replay` / `delete` |
| `tools/dlq_smoke.py` | 隔离端到端脚本；原始结果 `reports/p29_dlq.json` |

## 2. 机制

- DLQ 条目记录原始 stream、entry_id、失败原因、尝试次数，并新增 Redis 分配的 `dlq_id` 用于管理。
- 重放：`replay_dlq(ids, patch)` 从 DLQ 读取记录，将 patch 深度合并进事件（可修复 payload/type/agent_id），重新 `publish()` 到原 Agent Stream，写入重放标记并从 DLQ 删除。重复重放同一 `dlq_id` 返回 `already`，不再投递。
- 导出：HTTP 与 CLI 均返回全部 DLQ 条目 JSON。
- 删除：按 `dlq_id` `XDEL`，同时清理重放标记。
- 容量告警：`warn_threshold` 可由 `AGENTLINK_DLQ_WARN_THRESHOLD` 配置；入队时若深度 ≥ 阈值打印 `ALERT dlq_depth=...`，`GET /v1/metrics` 返回 `dlq_depth / dlq_warn_threshold / dlq_alert / dlq_replayed`。默认单节点路径无这些方法，API 返回空值或 `ERR_UNSUPPORTED_BACKEND`。

## 3. 实测结果

| 场景 | 实测 |
|---|---|
| 毒消息进 DLQ | `reason=JSONDecodeError ...`，`dlq_id=1797485330434-0` |
| 导出 | `GET /v1/dead-letters/export` 200，count=1 |
| 告警 | `GET /v1/metrics` 200，depth=1、threshold=1、`dlq_alert=true` |
| 修复 payload 后重放 | 200，重放 1 条；SSE 收到 **1** 次修复后的 message_id |
| 重复重放 | 200，`already=[同一 dlq_id]`，SSE 仍只有 1 次，无重复 |
| 删除 | `DELETE /v1/dead-letters/{id}` 200，`deleted=true`，列表剩余 0 |
| CLI | `dlq_cli.py list` exit 0，输出 `[]` |
| 整体 | `pass: true` |

原始结果：`reports/p29_dlq.json`、`reports/p29_dlq.stdout.log`。

## 4. 与目标的差距 / 未覆盖

- 重放幂等依赖 Redis 重放标记；若 Redis 数据丢失而 PG 中仍有消息，重复投递需靠协议层 idempotency_key 兜底。
- patch 只做一层字典合并，不支持 JSON Path 级细粒度修改。
- 批量重放没有事务性：部分成功时返回 `replayed/already/missing` 明细，不做回滚。
- 告警仅为日志与指标布尔值，未接邮件/Webhook；没有 DLQ 自动清理/归档。
- 未做 TS parity（按要求先 Python）；未测 Redis Cluster 与 ACL 权限边界。

## 5. 全量回归

- Python **207 passed, 3 skipped**；TS **160 passed**；typecheck exit 0；`validate.py` PASS。
- 生产 8800/8791/桥接/三个 Hermes 未改动。

## 6. 修复建议

- 接入告警通道（邮件/Webhook/Prometheus Alertmanager），并给 DLQ 深度设分级阈值。
- 把重放标记写入 PG 或事件表，避免 Redis 丢失后幂等失效。
- 增加批量重放的 dry-run 与部分失败重试报告。
