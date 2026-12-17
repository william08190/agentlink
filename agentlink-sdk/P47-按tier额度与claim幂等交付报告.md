# P47 — 按 tier 配置回放额度与 claim 幂等交付报告

日期：2026-12-17  
范围：批量放行额度按 tier 分别配置（默认每 tier 1 条不变，配置/环境变量/CLI/metrics 同步）；`claim_many` 升级为事件 ID 幂等三态（allow/duplicate/deny），同 decision 同窗口重复回放不占额度、不重复投递。隔离实测不同 tier 额度互不影响、重复回放不占额度不重复投递。未动生产 8800/8791/桥接/三个 Hermes。

> 说明：按威廉定版指令，功能冻结于 P47；P48（墓碑自动 purge/TTL）已取消，不再自动接续。P47 后转入 1.0.0 收口流程。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/compat.py` | 新增 `RedisAlertStateStore.claim_event(key, ttl, quota, event_id)`：Lua 三态——事件标记已存在→2（duplicate，不占额度），否则 INCR 计数≤quota→1（allow，写事件标记）、超额度→0（deny）；计数与标记共享窗口 TTL。`RedisEventBus` 解析 `webhook_replay_batch_quota`（int / JSON dict / `tier:n,tier:n`），metrics 暴露 per-tier 字典。 |
| `agentlink/alerting.py` | `WebhookAlerter.replay_batch_quota` 支持 `int | dict`：`quota_for_tier()` 按 tier 取额度、默认 1；新增 `_claim_replay()` 三态（有 `claim_event` 用 Redis 幂等，内存回退用事件标记+计数）；`_replay_deferred()` 中 duplicate 直接丢弃（不投递/不留队）、deny 留队；state 暴露 `replay_batch_quota` 字典（含 default）。 |
| `tools/gateway_server.py` | `--dlq-webhook-replay-batch-quota` 改为字符串，支持全局 int / JSON / `tier:n,tier:n`（默认 1）。 |
| `tests/test_webhook_lock_degrade.py`（追加） | 每 tier 额度独立+默认 1、重复回放不占额度不重投（新增 2 项，累计 26）。 |
| `tools/webhook_p47_smoke.py`（新增） | 真实 Redis + 本地 mock：不同 tier 额度独立、重复回放幂等实测。 |
| `reports/p47_tier_quota.json` / `.stdout.log` | 原始实测结果。 |

## 2. 机制

- **按 tier 额度**：`{"warning":3,"critical":2}` 使 warning 每窗口放行 3 条、critical 2 条；未配置的 tier 回落默认 1（保持 P44 去重语义）；int 配置仍表示所有 tier 同额度（向后兼容 P46）。
- **事件幂等**：`claim_event` 在 Redis Lua 内先查 `<window>:events` hash 中该 `event_id` 标记——存在返回 duplicate（不 INCR、不占额度）；否则 INCR 计数并在额度内写标记返回 allow。标记与计数同窗口 TTL，窗口推进后容量重置。
- **duplicate 处理**：`_replay_deferred` 收到 duplicate 表示该事件本窗口已投递过，直接从队列丢弃（不重投也不留队）；deny 则留队等下一窗口。

## 3. 隔离实测结果

schema `agentlink-p47-v1`，`pass: true`：

| 场景 | 实测 |
|---|---|
| 不同 tier 额度独立 | warning=3 / critical=2 / 默认=1；预置 warning 3 条 + critical 2 条同窗口一次 drain → 5 条全部投递（3+2），队列清空，额度互不影响 |
| 重复回放幂等 | 重复追加已投递的 `warning-0` 再 drain → webhook 调用数不变（5→5）；同窗口新增 `warning-extra`（额度已满）→ deny 留队（pending=1）、不投递 |
| 整体 | `pass: true` |

原始结果：`reports/p47_tier_quota.json`、`reports/p47_tier_quota.stdout.log`。

## 4. 未覆盖 / 边界（如实）

- 事件标记 hash 与计数 key 使用同一窗口 TTL；窗口边界（时钟漂移/跨 tick）可能导致同一事件在相邻窗口被当作新事件（P36 去重窗口语义的固有边界）。
- 内存回退（无 Redis `claim_event`）的事件标记为进程内，不跨节点；该场景本就无跨节点去重。
- 环境变量解析 IllegalArgumentException（非法 JSON/格式）静默回落默认 int=1，未做显式告警日志。
- 额度按 tier 精确匹配（大小写敏感），未做别名/通配。
- TS parity 未做（服务端专属，见 P33 §1.2）；未接真实外部地址、未发真实通知、未发布/推 registry、未申请证书、架构未变。

## 5. 全量回归

| 项目 | 结果 |
|---|---|
| Python pytest | **256 passed, 3 skipped**（P46 后 254，+2） |
| TS `npm test` | **167 passed, 0 fail** |
| TS `npm run typecheck` | strict exit 0 |
| 协议 `validate.py` | **RESULT: PASS** |
| 生产服务 | 8800 / 8791 原 PID 未变，桥接 / 三个 Hermes 未改动 |
