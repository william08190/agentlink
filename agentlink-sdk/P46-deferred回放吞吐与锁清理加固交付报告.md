# P46 — deferred 回放吞吐优化与锁清理加固交付报告

日期：2026-12-17  
范围：可配置的窗口内批量放行额度（默认保持现去重语义）提升大量同 tier deferred 回放吞吐；锁文件清理竞态加固与失败重试。隔离实测大量同 tier 投递无重复、持锁不误删。未动生产 8800/8791/桥接/三个 Hermes。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/compat.py` | `RedisAlertStateStore.claim_many(key, ttl, quota)`（Lua INCR + 首次 PEXPIRE，最多允许 quota 次）；`RedisEventBus` 透传 `webhook_replay_batch_quota`（默认 1），metrics 增补 `dlq_webhook_replay_batch_quota`。 |
| `agentlink/alerting.py` | `WebhookAlerter.replay_batch_quota`（默认 1）；`_claim_event(quota=...)` 幂等 store 用 `claim_many`、内存回退用计数字典（`_dedup_counts`）；`_replay_deferred` 以该额度放行；`cleanup_lock_files(retries=3)` 竞态加固（dev+inode 前后校验 + 失败退避重试）；state 增补 `replay_batch_quota`。 |
| `tools/gateway_server.py` | `--dlq-webhook-replay-batch-quota` / `AGENTLINK_DLQ_WEBHOOK_REPLAY_BATCH_QUOTA`。 |
| `tests/test_webhook_lock_degrade.py`（追加） | 额度批量放行 vs 默认单条、持锁文件重试也不删（新增 2 项，累计 24）。 |
| `tools/webhook_p46_smoke.py`（新增） | 真实 Redis：30 条同 tier 分 3 窗口批量放行 + 持锁不误删实测。 |
| `reports/p46_throughput_lock.json` / `.stdout.log` | 原始实测结果。 |

## 2. 机制

- **批量放行**：默认 `replay_batch_quota=1` 完全保持 P44 的去重语义（每窗口每 tier 1 条）；调大后 `_replay_deferred` 用 `claim_many`（Redis Lua INCR + 首次 EXPIRE）在**同一窗口内放行最多 quota 条**同 tier deferred，吞吐随额度线性提升，且 INCR 计数保证不重复投递（超出额度的条目留队等下一窗口）。
- **锁清理加固**：拿到非阻塞 flock 后 sleep 10ms 并比对 dev+inode——若期间文件被替换（另一进程重建）则放弃删除（避免删掉别人的新锁）；unlink 失败按 20/40ms 退避重试最多 3 次，仍失败静默留待下个清理 tick；持锁文件直接跳过。

## 3. 隔离实测结果

schema `agentlink-p46-v1`，`pass: true`：

| 场景 | 实测 |
|---|---|
| 批量放行吞吐 | 30 条同 tier deferred、quota=10、窗口 100ms → 3 个窗口各放行 10 条，累计投递 30 条、30 个唯一 event_id、队列清空、无重复 |
| 锁竞态加固 | 持锁状态下 `cleanup_lock_files(retries=3)` 未删除、文件仍存在 |
| 整体 | `pass: true` |

原始结果：`reports/p46_throughput_lock.json`、`reports/p46_throughput_lock.stdout.log`。

## 4. 未覆盖 / 边界（如实）

- 批量放行额度为全局单值（每 tier 相同），未按 tier 区分；极端突发下同 tier 仍可能需多窗口（额度×窗口数 决定吞吐）。
- `claim_many` 用 INCR 计数而非 SET NX，窗口内计数对重试不幂等：相同 decision 若在同窗口被回放两次会各占一个额度（但 decision 已因首次成功从队列移除，正常不会重复）。
- 内存回退（无 Redis）的 `_dedup_counts` 为进程内计数，不跨节点；多进程无 Redis 场景批量额度不共享（该场景本就无跨节点去重）。
- 锁清理的 inode 校验有 10ms settle 开销，且无法覆盖「校验后、unlink 前」的极小竞态窗口；失败重试上限 3 次，之后留待下个 60s tick。
- TS parity 未做（服务端专属，见 P33 §1.2）；未接真实外部地址、未发真实通知、未发布/推 registry、未申请证书、架构未变。

## 5. 全量回归

| 项目 | 结果 |
|---|---|
| Python pytest | **254 passed, 3 skipped**（P45 后 252，+2） |
| TS `npm test` | **167 passed, 0 fail** |
| TS `npm run typecheck` | strict exit 0 |
| 协议 `validate.py` | **RESULT: PASS** |
| 生产服务 | 8800（PID 63041）/ 8791（PID 64947）原样监听，桥接 / 三个 Hermes 未改动 |
