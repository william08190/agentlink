# P39 — deferred 队列本地持久化与 overlimit 定时清理交付报告

日期：2026-12-17  
范围：修复 fail-closed deferred 队列内存态问题——本地 JSON 原子写持久化，进程重启后恢复并在 Redis 恢复后回放；overlimit 配置 TTL 后由内部调度线程定时自动清理（不只手动 purge 端点）。隔离实测模拟重启与定时清理，未动生产 8800/8791/桥接/三个 Hermes。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/alerting.py` | `WebhookAlerter` 新增 `deferred_state_path`；`_load_deferred()` / `_save_deferred()`（mkstemp + os.replace 原子写，与 `RealtimeClient.statePath` 一致）；构造时恢复、入队/回放后原子重写；`_replay_deferred()` 回放前重新走 claim 去重并原子清空队列，避免重启重复投递；state 增补 `deferred_persisted`。 |
| `agentlink/compat.py` | `RedisEventBus` 透传 `webhook_deferred_state_path`（含环境变量）；`_prune_overlimit_periodic()`；内部线程在「drain 开启」或「overlimit TTL>0」时启动，每 tick 定时清理；metrics 增补 `dlq_webhook_deferred_persisted`。 |
| `tools/gateway_server.py` | `--dlq-webhook-deferred-state` / `AGENTLINK_DLQ_WEBHOOK_DEFERRED_STATE_PATH`。 |
| `tests/test_webhook_lock_degrade.py`（追加） | deferred 跨实例恢复、原子 JSON 无临时残留（新增 2 项）。 |
| `tools/webhook_p39_smoke.py`（新增） | 真实 Redis：进程重启恢复回放 + overlimit TTL 定时清理实测。 |
| `reports/p39_deferred_persistence.json` / `.stdout.log` | 原始实测结果。 |

## 2. 机制

- **deferred 持久化**：fail-closed 下告警入本地 `_deferred` 队列后立即原子写 JSON（`{"deferred":[...]}`）；新进程构造时从文件恢复。回放前先原子清空队列文件、逐条重新走 `_claim_event()`（Redis 恢复后才放行），成功的不再回写，失败/claim 未通过的重新原子写回——保证「重启不丢、恢复不重复」。
- **overlimit 定时清理**：`_prune_overlimit_periodic()` 调用 `RedisAlertStateStore.purge_overlimit(ttl)` 并刷新 alerter 状态；调度线程在 `webhook_drain_enabled=True` 或 `overlimit_ttl_ms>0` 时启动（默认 TTL=0 不启动额外线程），TTL-only 模式不执行投递只做清理。
- **默认行为**：两项均为可选配置，未配置时与 P37/P38 行为一致。

## 3. 隔离实测结果

schema `agentlink-p39-v1`，`pass: true`：

| 场景 | 实测 |
|---|---|
| deferred 重启恢复 | 进程1 claim 故障 → 告警写入 deferred.json；进程2（新实例、Redis 恢复、同路径）恢复 pending=1 → drain 回放 1 次、投递 1 次、队列清空；三次重启不再复活已投递告警 |
| overlimit 定时清理 | Redis 中写入 2 条（旧 10s 前、新当前），配置 TTL=5000ms + 100ms 调度、drain 关闭；未调 purge 端点，定时线程自动删旧留新 |
| 整体 | `pass: true` |

原始结果：`reports/p39_deferred_persistence.json`、`reports/p39_deferred_persistence.stdout.log`。

## 4. 未覆盖 / 边界（如实）

- deferred JSON 为单文件、无文件锁：多进程共享同一 path 且同时写会互相覆盖；本设计假设每个网关实例一个独立 path（默认未配置即内存态，无此问题）。
- 回放时若 `send()` 部分成功（多 URL 中一个失败），该条视为 replayed 不再回写，失败 URL 由正常重试队列接管。
- overlimit 定时清理依赖调度线程存活；进程崩溃期间过期记录不会清理，重启后首个 tick 补清。
- TTL-only 模式仍启动调度线程（每 interval 一次 Redis 读），有轻微开销；未做 jitter。
- TS parity 未做（服务端专属，见 P33 §1.2）；未接真实外部地址、未发真实通知、未发布/推 registry、未申请证书、架构未变。

## 5. 全量回归

| 项目 | 结果 |
|---|---|
| Python pytest | **239 passed, 3 skipped**（P37/P38 后 237，+2） |
| TS `npm test` | 167 passed（本阶段未改 TS，见 P40 汇总） |
| TS `npm run typecheck` | strict exit 0 |
| 协议 `validate.py` | RESULT: PASS |
| 生产服务 | 8800 / 8791 原 PID 未变，桥接 / 三个 Hermes 未改动 |
