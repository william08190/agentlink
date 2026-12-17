# P35 — Webhook 重试队列持久化与内部调度交付报告

日期：2026-12-17  
范围：把 webhook 重试队列与 overlimit 记录持久化到 Redis（进程重启可恢复），网关内增加可开关/可调间隔的定时 drain，默认不影响现有单节点行为。隔离 Redis + 本地 mock webhook 实测，未动生产 8800/8791/桥接/三个 Hermes。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/alerting.py` | 新增 `AlertStateStore` 协议；`WebhookAlerter` 接受 `state_store`，构造时加载重试/超限记录，入队/排空后持久化（body base64 编码）；新增 `cross_node_dedup` / `nonce_store` 开关（P36 用）。 |
| `agentlink/compat.py` | 新增 `RedisAlertStateStore`（Redis 持久重试/超限 + `claim()` SET NX）；`RedisEventBus` 透传 `webhook_persist` / `webhook_drain_enabled` / `webhook_drain_interval_ms`，内部守护线程定时 drain，`stop_webhook_drain()` 优雅停止；metrics 增补持久化/调度状态。 |
| `tools/gateway_server.py` | CLI 新增 `--dlq-webhook-no-persist`、`--dlq-webhook-drain`、`--dlq-webhook-drain-interval-ms`、`--dlq-webhook-no-dedup`（及同名环境变量）。 |
| `tests/test_webhook_persistence.py`（新增） | 重试/超限跨实例恢复、base64 body 往返、状态存储形状等单测。 |
| `tools/webhook_persistence_smoke.py`（新增） | 真实 Redis：入队→实例重启→内部定时 drain 重试成功；超限记录重启可查。 |
| `reports/p35_p36_persistence.json` / `.stdout.log` | 原始实测结果（含 P36）。 |

## 2. 机制

- **持久化**：`RedisAlertStateStore` 用两个 Redis key（`<prefix>webhook:retries`、`:overlimit`）保存 JSON；重试记录 body 以 base64 编码避免字节序列化问题。新 `WebhookAlerter` 构造时 `load_retries()/load_overlimit()` 恢复状态，每次 `_enqueue`/`drain_retries` 变更后 `save_*`。重试的 `next_at` 一并持久化，重启后到期语义保持。
- **内部调度**：`RedisEventBus(webhook_drain_enabled=True, webhook_drain_interval_ms=N)` 启动守护线程，每 N ms 调用 `drain_webhook_retries()`；异常只记录不抛出；`stop_webhook_drain()` 供关闭。**默认 `AGENTLINK_DLQ_WEBHOOK_DRAIN=0`（关闭）**，未配置 webhook 时不启动线程，单节点 SQLite 路径完全不变。
- **可观测**：`/v1/metrics` 增补 `dlq_webhook_persisted`、`dlq_webhook_drain_enabled`、`dlq_webhook_drain_interval_ms`；手动排空仍走 `POST /v1/dlq/alerts/drain`。

## 3. 隔离实测结果

临时 Redis 容器 + loopback mock webhook（首投失败），schema `agentlink-p35-p36-v1`，`pass: true`：

| 场景 | 实测 |
|---|---|
| 入队→重启→到期重试 | 实例 A 首投失败入队（retry_pending=1）→ 销毁；实例 B 同 Redis 恢复（recovered=1），开启 200ms 内部 drain，无需手动调用即重试成功（calls 1→2），pending 归零 |
| 超限记录重启可查 | 死端口 `127.0.0.1:1` + max_retries=2，排空至 attempt=3 写入 overlimit；新建实例读回 overlimit=1 条、attempt=3 |
| 整体 | `pass: true` |

原始结果：`reports/p35_p36_persistence.json`。

## 4. 未覆盖 / 边界（如实）

- 持久化用整表 JSON 覆盖写（非原子多节点并发排空）：单写入者/调度器场景安全；多节点同时 drain 需外部分布式锁，未实现。
- drain 守护线程按固定间隔轮询，无 jitter；`stop_webhook_drain()` 需显式调用，未接入进程退出钩子。
- overlimit 记录不自动重试；恢复后仍保留在 Redis（未设 TTL），需人工清理（`Flush` 通过 Redis 直接操作）。
- TS parity 未做（服务端出站能力，见 P33 §1.2）；未接真实外部地址、未发真实通知、未发布、未推 registry、未申请真实证书。

## 5. 全量回归

| 项目 | 结果 |
|---|---|
| Python pytest | **230 passed, 3 skipped**（P34 后 223，P35+P36 +7） |
| TS `npm test` | **167 passed, 0 fail** |
| TS `npm run typecheck` | strict exit 0 |
| 协议 `validate.py` | **RESULT: PASS** |
| 生产服务 | 8800 / 8791 原 PID 未变，桥接 / 三个 Hermes 未改动 |
