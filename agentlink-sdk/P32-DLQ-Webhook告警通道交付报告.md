# P32 — DLQ 告警接 Webhook 通道交付报告

日期：2026-12-17  
范围：给 `RedisEventBus` 的 DLQ 增加分级阈值告警，经 Webhook 通道投递；用本地 mock webhook 实测告警触发、去重与节流。不接真实外部地址、不发真实通知，未动生产 8800/8791/桥接/三个 Hermes。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/alerting.py`（新增） | `WebhookAlerter`：分级阈值（warning/critical）、同层去重/节流（throttle_ms）、跨层升级立即触发、投递失败只记录不抛出；纯标准库、可注入时钟。 |
| `agentlink/compat.py` | `RedisEventBus` 新增 `webhook_urls` / `critical_threshold` / `alert_throttle_ms` / `alerter` 配置；`_move_to_dlq` 达到阈值后触发 webhook；`metrics()` 增补 `dlq_critical_threshold`、`dlq_webhook_enabled`、`dlq_alert_tier`、`dlq_alert_sent`。修复 `sys` 未导入的既有隐患。 |
| `tools/gateway_server.py` | 新增 `GET /v1/dlq/alerts` 告警状态查询；CLI 新增 `--dlq-webhook-url`（可重复）、`--dlq-warn-threshold`、`--dlq-critical-threshold`、`--dlq-alert-throttle-ms`（也支持同名环境变量）。 |
| `tests/test_dlq_alert.py`（新增） | 5 项单测：阈值分层、真实 loopback HTTP 投递、去重/节流/升级、低于阈值与无 URL no-op、投递失败不抛出、非法阈值拒绝。 |
| `tools/dlq_webhook_smoke.py`（新增） | 临时 Redis + loopback mock webhook，走真实 `_move_to_dlq → alerter → POST` 链路实测。 |
| `reports/p32_dlq_webhook.json` / `.stdout.log` | 原始实测结果。 |

## 2. 机制

- **分级阈值**：`warning` 在 `dlq_depth >= warn_threshold` 触发（默认 10），`critical` 在 `>= critical_threshold` 触发（默认 50）。层次由 `tier_for(depth)` 决定。
- **去重/节流**：同一层重复采样在 `throttle_ms`（默认 60000ms）窗口内被抑制（reason 含 `dedup`）；跨层升级（warning→critical）不受节流限制立即触发；窗口过后同层可再次触发（reason 含 `throttle window elapsed`）。
- **投递**：alerts 以 JSON `POST` 到每个配置的 URL，含 `type/tier/depth/reason/thresholds/occurred_at`；仅 `http/https` 允许；失败记录到 `delivery.failed`，从不向上抛出。未配置 URL 时 `alerter=None`，行为与 P31 之前完全一致（仅 stderr 打印阈值告警）。
- **可观测**：`/v1/metrics` 与 `/v1/dlq/alerts` 暴露 `last_tier`、`sent_count`、历史与 URL（已脱敏，去掉 userinfo/query）。

## 3. 隔离实测结果

临时 Redis 容器 + `127.0.0.1:0` mock webhook，阈值 warn=1/critical=3、节流 60000ms、`max_retries=0`。向订阅流注入 4 条毒消息，真实落入 DLQ。

| DLQ 深度 | webhook 累计次数 | 语义 |
|---|---|---|
| 1 | 1 | warning 触发（`tier changed to warning`） |
| 2 | 1 | 同层去重，未新增 POST |
| 3 | 2 | critical 升级立即触发（`tier changed to critical`） |
| 4 | 2 | 同层去重，未新增 POST |

- 告警 tiers：`["warning", "critical"]`，depths：`[1, 3]`；所有请求 peer=`127.0.0.1`。
- metrics：`dlq_webhook_enabled=true`、`dlq_alert_tier=critical`、`dlq_alert_sent=2`。
- 整体 `pass: true`。

原始结果：`reports/p32_dlq_webhook.json`（schema `agentlink-p32-webhook-v1`）、`reports/p32_dlq_webhook.stdout.log`。

## 4. 未覆盖 / 边界

- mock webhook 使用 loopback 端口；未接真实外部地址、未发真实通知。生产启用需显式配置可信 URL。
- 未做签名/HMAC 校验与重试队列（webhook 侧），失败仅记录；如需可靠投递需后续补重试与签名。
- 告警状态存于进程内存，多节点各自持有；未做跨节点告警去重（可作为后续增强）。
- 恢复（critical→warning）会作为层次变化触发一次 warning 告警，符合“层次变化即通知”的约定。
- TS parity 未做（按要求先 Python，后续统一处理）；未发布、未推 registry、未申请真实证书。

## 5. 全量回归

| 项目 | 结果 |
|---|---|
| Python pytest | **217 passed, 3 skipped** |
| TS `npm test` | **160 passed, 0 fail** |
| TS `npm run typecheck` | exit 0 |
| 协议 `validate.py` | **RESULT: PASS** |
| 生产服务 | 8800 / 8791 / 桥接 / 三个 Hermes 未被改动 |
