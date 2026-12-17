# P38 — Redis 不可用时告警降级策略交付报告

日期：2026-12-17  
范围：claim/持久化失败不静默丢告警，提供可配置 fail-open/fail-closed（默认 fail-open，理由见下）、失败计数与 metrics、恢复后重试队列继续排空；overlimit 记录加 TTL 与清理工具。隔离实测 Redis 断连与恢复，未动生产 8800/8791/桥接/三个 Hermes。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/alerting.py` | 新增 `FAIL_OPEN`/`FAIL_CLOSED`；`_claim_event()`/`_persist()` 捕获 Redis 异常并记 `degrade_failures`；fail-open 时照常发送（可能重复但不丢告警，标记 `degraded`）；fail-closed 时把告警放入本地 `_deferred` 队列，恢复后由 `drain_retries()` 回放（`deferred_replayed`）；`_prune_overlimit()` 按 TTL 清理；state 暴露降级/延迟/清理状态。 |
| `agentlink/compat.py` | `RedisAlertStateStore.purge_overlimit(max_age_ms)`；`RedisEventBus` 透传 `webhook_degrade_mode`（默认 fail-open）、`webhook_overlimit_ttl_ms`；metrics 增补 `dlq_webhook_degrade_mode/failures/degraded_alerts/deferred_pending/overlimit_ttl_ms`；`purge_webhook_overlimit()`。 |
| `tools/gateway_server.py` | `POST /v1/dlq/alerts/purge?max_age_ms=` 清理端点；`--dlq-webhook-degrade {fail-open,fail-closed}`、`--dlq-webhook-overlimit-ttl-ms` 及环境变量。 |
| `tests/test_webhook_lock_degrade.py`（新增） | fail-open 照发并记失败、fail-closed 延迟+恢复回放、overlimit TTL 清理、非法策略拒绝。 |
| `tools/webhook_lock_degrade_smoke.py`（新增） | 真实/死端口 Redis 断连恢复实测。 |
| `reports/p37_p38_lock_degrade.json` | 原始实测结果。 |

## 2. 默认策略与理由

**默认 `fail-open`**：Redis（用于跨节点去重/持久化）不可用时仍发送告警。理由——这是 DLQ 告警通道，漏报告警比重复告警后果更严重；失败会记入 `degrade_failures` 与 `degraded_alerts` 并在 metrics 暴露，可观测；接收端 P36 的 event-id 去重能吸收重复告警。选择 `fail-closed` 时，未去重的告警进入本地 `_deferred` 队列而非丢弃，Redis 恢复后下一次 drain 自动回放，同样“不静默丢告警”。

## 3. 隔离实测结果

schema `agentlink-p37-p38-v1`，`pass: true`：

| 场景 | 实测 |
|---|---|
| fail-open | 指向死端口 Redis（连接拒绝），claim 失败被记录（degrade_failures.claim≥1），告警照常投递 1 次，degraded_alerts=1 |
| fail-closed + 恢复 | claim 路径故障时 `send=false`、告警进入 deferred（=1）、未投递；换回健康 Redis 后 drain 回放 deferred_replayed=1，投递 1 次 |
| overlimit 清理 | 两条记录（旧 10s 前、新当前），`purge_overlimit(5000)` 删除 1 条，剩 `new` |
| 整体 | `pass: true` |

原始结果：`reports/p37_p38_lock_degrade.json`、`reports/p37_p38_lock_degrade.stdout.log`。

## 4. 未覆盖 / 边界（如实）

- fail-closed 的 `_deferred` 队列为**进程内存态**：进程在 Redis 恢复前重启会丢失延迟告警（fail-open 无此问题，始终投递）；未持久化 deferred。
- 降级计数为进程内累计，未持久化/跨节点聚合；Redis 恢复后不自动清零（便于审计）。
- fail-open 下的重复告警依赖接收端 event-id 去重（P36 `WebhookVerifier` 是工具，需接收端集成）；本 SDK 不保证下游幂等。
- `purge_overlimit` 按 `exhausted_at` 过滤；无 `exhausted_at` 的旧记录视为 0 被清理。`overlimit_ttl_ms=0`（默认）表示不自动清理，需手动调 purge 端点。
- 未测 Redis Cluster/Sentinel 故障切换；死端口模拟的是连接拒绝，未覆盖「Redis 响应但超时/协议错」的全部错误形态。
- TS parity 未做（服务端专属，见 P33 §1.2）；未接真实外部地址、未发真实通知、未发布、未推 registry、未申请证书、架构未变。

## 5. 全量回归

| 项目 | 结果 |
|---|---|
| Python pytest | **237 passed, 3 skipped** |
| TS `npm test` | **167 passed, 0 fail** |
| TS `npm run typecheck` | strict exit 0 |
| 协议 `validate.py` | **RESULT: PASS** |
| 生产服务 | 8800 / 8791 原 PID 未变，桥接 / 三个 Hermes 未改动 |
