# P37 — 多节点并发 drain 分布式锁交付报告

日期：2026-12-17  
范围：基于 Redis 实现带租约与持有者标识的 drain 锁，多节点同时排空同一重试队列时只有一个真正执行，其余跳过并记 metrics；持锁节点异常退出后租约过期可被接管。隔离双节点实测，未动生产 8800/8791/桥接/三个 Hermes。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/alerting.py` | 新增 `DrainLock` 协议与 `InMemoryDrainLock`（测试/单节点用）；`WebhookAlerter.drain_retries()` 在持锁下才排空，逐条 `renew()` 续租，`finally` 中 `release()`（只删自己的锁）；持锁期间 `_reload_from_store()` 刷新共享状态避免旧副本重复投递；`drain_lock_skipped` 计数。 |
| `agentlink/compat.py` | 新增 `RedisDrainLock`：`acquire`=SET key token NX PX ttl，`renew`/`release`=Lua compare-and-delete（仅当值匹配持有者），Redis PX 过期保证异常退出自动释放；`RedisEventBus` 透传 `webhook_drain_lock`（默认开）、`drain_owner=node_id`。 |
| `tools/gateway_server.py` | `--dlq-webhook-no-drain-lock` / `AGENTLINK_DLQ_WEBHOOK_DRAIN_LOCK`，metrics 增补 `dlq_webhook_drain_lock(_skipped)`。 |
| `tests/test_webhook_lock_degrade.py`（新增，P37/P38 共用） | 锁互斥/安全释放/过期接管/双 alerter 并发只一个排空。 |
| `tools/webhook_lock_degrade_smoke.py`（新增） | 真实 Redis 锁并发与过期接管实测。 |
| `reports/p37_p38_lock_degrade.json` / `.stdout.log` | 原始实测结果（含 P38）。 |

## 2. 机制

- **获取**：`SET <key> <owner-token> NX PX <ttl>`，原子，只有一个节点拿到；ttl 即租期（默认 30s，可配）。
- **续租**：排空每条记录前 `renew()` = Lua `GET==token → PEXPIRE`，长队列不因租期到期失锁。
- **安全释放**：`release()` = Lua `GET==token → DEL`，租约已过期的旧持有者无法删除新持有者的锁（避免误删）。
- **过期自动释放**：不调用 release 时 Redis PX 到期自动删键；持锁进程崩溃后新节点可立即接管。
- **跳过计数**：未拿到锁的节点 `drain_retries()` 返回 `skipped=True, reason='lock busy'`，`drain_lock_skipped += 1`，不触碰共享队列，`/v1/metrics` 可见。
- **默认行为**：多节点 Redis 后端默认启用（`AGENTLINK_DLQ_WEBHOOK_DRAIN_LOCK=1`）；单节点 SQLite 路径无 RedisEventBus、无 alerter，不受影响。

## 3. 隔离实测结果

schema `agentlink-p37-p38-v1`，`pass: true`：

| 场景 | 实测 |
|---|---|
| 锁互斥 | node-a 持锁成功、node-b 获取被拒（busy）；node-b 释放被拒（非持有者） |
| 过期接管 | 租期 400ms，sleep 0.5s 后 node-b 接管成功；旧持有者 node-a 释放返回 False（无法删新锁） |
| 并发排空无重复 | 两个 alerter 共享 Redis 队列，node-b 持锁时 node-a 排空被跳过（skipped=lock busy、metric=1）；释放后 node-a 排空投递 1 次，其余节点未投递 |
| 整体 | `pass: true` |

原始结果：`reports/p37_p38_lock_degrade.json`。

## 4. 未覆盖 / 边界（如实）

- 锁基于单实例 Redis；Redis Cluster/Sentinel 下 Lua CAS 需按 hash slot 路由（同 key 保证同 slot，理论可用但未实测）。
- 租期到期与续租竞争窗口内，极端网络分区可能出现双持有者（标准租约锁的固有边界）；未引入 fencing token 到 webhook 接收端。
- `drain_lock_skipped` 为进程内计数，未持久化/跨节点聚合。
- `_reload_from_store()` 用整表覆盖，若两节点在锁外各自 `_enqueue` 仍可能短暂竞争（入队未加锁）；已在持锁排空时以共享状态为准。
- TS parity 未做（服务端专属，见 P33 §1.2）；未接真实外部地址、未发真实通知、未发布、未推 registry、未申请证书、架构未变。

## 5. 全量回归

| 项目 | 结果 |
|---|---|
| Python pytest | **237 passed, 3 skipped**（P35/P36 后 230，P37+P38 +7） |
| TS `npm test` | **167 passed, 0 fail** |
| TS `npm run typecheck` | strict exit 0 |
| 协议 `validate.py` | **RESULT: PASS** |
| 生产服务 | 8800（PID 63041）/ 8791（PID 64947）原样监听，桥接 / 三个 Hermes 未改动 |
