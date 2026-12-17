# P42 — Redis 故障期间计数本地暂存与恢复回填交付报告

日期：2026-12-17  
范围：Redis 故障时共享计数 `incr` 失败不再静默忽略，改为本地暂存（可落盘），恢复后回填聚合到 Redis，不丢不重。隔离实测断开-恢复计数不丢不重。未动生产 8800/8791/桥接/三个 Hermes。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/alerting.py` | `_incr_shared()` 失败时把计数暂存到 `_pending_metrics`（可选落盘 `<path>.metrics`，与 deferred 共用文件锁）；`flush_pending_metrics()` 在 Redis 恢复后按 metric 回填、成功才从暂存移除；drain 与 `state()` 自动触发回填；`state()` 把暂存值合并进可见视图（故障期间不隐藏计数）；metrics 增补 `pending_metrics`。 |
| `agentlink/compat.py` | `RedisEventBus.metrics()` 增补 `dlq_webhook_pending_metrics`。 |
| `tests/test_webhook_lock_degrade.py`（追加） | 故障暂存→恢复回填且重复 flush 不双计、暂存跨重启恢复（新增 2 项，累计 15）。 |
| `tools/webhook_p42_smoke.py`（新增） | 真实 Redis：断连暂存→恢复回填实测。 |
| `reports/p42_counter_backfill.json` / `.stdout.log` | 原始实测结果。 |

## 2. 机制

- **暂存**：`_incr_shared(metric, amount)` 优先 `store.incr()`；Redis 不可用时把增量累加到 `_pending_metrics[metric]`，若配置了 `deferred_state_path` 则原子写 `<path>.metrics`（与 deferred 文件共用 fcntl 锁，跨进程安全），进程重启也能恢复。
- **回填**：`flush_pending_metrics()` 对每个暂存 metric 调用 `store.incr()`；仅成功的条目从暂存移除并回写文件，因此：
  - 不丢——失败条目保留在暂存，下次继续尝试；
  - 不重——成功条目已移除，重复 flush 返回空、不再累加。
- **触发**：`drain_retries()` 开头与 `state()` 读取时自动尝试回填；调用方也可显式调用。`state()` 在回填前先把暂存值并入可见视图，故障期间 `/v1/metrics` 仍能看见降级计数。

## 3. 隔离实测结果

schema `agentlink-p42-v1`，`pass: true`：

| 场景 | 实测 |
|---|---|
| 断连暂存 | 指向死端口 Redis，暂存 `drain_lock_skipped=5`、`degrade:claim=3`、`degraded_alerts=2`，Redis 中为空，state 可见暂存值 |
| 恢复回填 | 新实例指向活 Redis + 同暂存文件：state 自动回填，`redis_metrics` 恰为 `{5,3,2}`；显式 flush 1/2 均返回空（不双计），暂存清空 |
| 整体 | `pass: true` |

原始结果：`reports/p42_counter_backfill.json`、`reports/p42_counter_backfill.stdout.log`。

## 4. 未覆盖 / 边界（如实）

- 回填用 Redis `HINCRBY`：成功累加后进程在「移除本地暂存」前崩溃，重启会重复累加一次（at-least-once 的固有窗口）；未引入幂等键/事务号去重。
- 未配置 `deferred_state_path` 时暂存仅内存态，进程重启会丢暂存计数（默认未配置即此模式，如实记录）。
- 多进程共享同一暂存文件时靠 fcntl 锁串行化读-改-写；回填本身未持 Redis 分布式锁，两个进程同时回填同一暂存文件可能各成功一次（依赖文件锁版本检查，未实测该极端场景）。
- 故障期间 `state()` 合并了暂存值到 `cross_node_metrics`，但该合并值不写回 Redis（仅查询视图），恢复后以 Redis 为准。
- TS parity 未做（服务端专属，见 P33 §1.2）；未接真实外部地址、未发真实通知、未发布/推 registry、未申请证书、架构未变。

## 5. 全量回归

| 项目 | 结果 |
|---|---|
| Python pytest | **245 passed, 3 skipped**（P41 后 243，+2） |
| TS `npm test` | **167 passed, 0 fail** |
| TS `npm run typecheck` | strict exit 0 |
| 协议 `validate.py` | **RESULT: PASS** |
| 生产服务 | 8800（PID 63041）/ 8791（PID 64947）原样监听，桥接 / 三个 Hermes 未改动 |
