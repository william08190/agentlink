# P44 — deferred 回放窗口到期自动 drain 与锁文件清理交付报告

日期：2026-12-17  
范围：同 tier/window 被去重抑制而留在 deferred 队列的条目，窗口到期后由内部调度自动再 drain 投递（无需人工触发）；清理无用 `.lock` 文件的安全策略（确认无持锁才删，删不掉不报错）。隔离实测多条同 tier 分窗口全部投递无重复。未动生产 8800/8791/桥接/三个 Hermes。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/alerting.py` | `_replay_deferred()` 改为按**当前窗口**做 dedup claim（原用告警原始 `_at`，导致同 bucket 永久被抑制、窗口推进后仍无法投递）；新增 `pending_deferred()`（查询待回放数）与 `cleanup_lock_files()`（非阻塞 flock 探测，无持锁才删，失败静默）。 |
| `agentlink/compat.py` | `RedisEventBus` 新增 `webhook_auto_replay`（fail-closed + 持久化 deferred 时开启）；内部调度线程每 tick 检测待回放条目并自动 drain；每 60s 做一次安全锁文件清理；metrics 增补 `dlq_webhook_auto_replay` / `dlq_webhook_deferred_pending`。 |
| `tests/test_webhook_lock_degrade.py`（追加） | 多窗口分投递无重复、锁文件持锁不删/释放后删（新增 2 项，累计 19）。 |
| `tools/webhook_p44_smoke.py`（新增） | 真实 Redis + 本地 mock：内部调度自动跨窗口回放 5 条同 tier deferred，锁清理实测。 |
| `reports/p44_auto_replay.json` / `.stdout.log` | 原始实测结果。 |

## 2. 机制

- **窗口推进回放**：deferred 条目因跨节点 dedup（`webhook:alert:<tier>:<window>`）被抑制时重新入队；此前用原始告警时间 `_at` 重新 claim，永远落在同一已被占用的 bucket。改为用当前 `now` claim：每个新窗口 bucket 放行一条，逐窗口把同 tier 的全部条目投递完，且不会在同一窗口重复投递。
- **内部自动调度**：`RedisEventBus` 在 `webhook_degrade_mode=fail-closed` 且配置 `webhook_deferred_state_path` 时启动调度线程（即使 `webhook_drain_enabled=False`），每 tick 检查 `pending_deferred()>0` 即调 drain 回放；无需人工触发或外部 cron。
- **安全锁清理**：`cleanup_lock_files()` 对 `<path>.lock` 与 `<path>.metrics.lock` 尝试 `LOCK_EX|LOCK_NB`——拿到说明无持锁者，删除；拿不到（他人持锁）跳过；删除失败静默。每 60s 由调度线程调用一次。

## 3. 隔离实测结果

schema `agentlink-p44-v1`，`pass: true`：

| 场景 | 实测 |
|---|---|
| 跨窗口自动回放 | 预置 5 条同 tier deferred，drain 关闭、auto_replay 开启、dedup 窗口 100ms；测试按 tick 推进时钟，内部调度逐窗口自动回放 → 5 条全部投递、5 个唯一 event_id、无重复、队列清空 |
| 锁文件清理 | 无持锁的 `.lock` 被安全删除；持锁时不删（单测覆盖），重复调用幂等无报错 |
| 整体 | `pass: true` |

原始结果：`reports/p44_auto_replay.json`、`reports/p44_auto_replay.stdout.log`。

## 4. 未覆盖 / 边界（如实）

- 自动回放按 tier/window 每窗口放行一条（受 cross-node dedup 语义约束）；同一窗口内多条同 tier 不会全部立即投递，需等窗口推进——这是去重设计而非缺陷，但极端大量同 tier 条目投递完成时间随窗口数线性增长。
- auto_replay 仅在 fail-closed + 持久化 path 配置时开启；fail-open 或非持久化场景不留 deferred 队列，无需自动回放。
- 调度间隔默认 5000ms（可由 `webhook_drain_interval_ms` 调）；窗口推进快于调度间隔时可能一个 tick 只回放一条，实测用 100ms 间隔加速。
- 锁清理为尽力而为：非阻塞 flock 在极短竞态窗口内可能与另一进程的获取交错；删不掉不报错但也不重试（下个 60s tick 再处理）。
- TS parity 未做（服务端专属，见 P33 §1.2）；未接真实外部地址、未发真实通知、未发布/推 registry、未申请证书、架构未变。

## 5. 全量回归

| 项目 | 结果 |
|---|---|
| Python pytest | **249 passed, 3 skipped**（P43 后 247，+2） |
| TS `npm test` | **167 passed, 0 fail** |
| TS `npm run typecheck` | strict exit 0 |
| 协议 `validate.py` | **RESULT: PASS** |
| 生产服务 | 8800（PID 63041）/ 8791（PID 64947）原样监听，桥接 / 三个 Hermes 未改动 |
