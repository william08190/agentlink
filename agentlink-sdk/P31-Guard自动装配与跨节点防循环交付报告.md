# P31 — SharedAutoReplyGuard 自动装配与跨节点防循环交付报告

日期：2026-12-17  
范围：把 P30 交付的 `SharedAutoReplyGuard` 自动装配进 `MultiNodeGatewayService` 收件管线，默认关闭不影响单节点 SQLite 路径。使用隔离临时 Redis + 两个临时 HTTP 网关实测跨节点防循环，未动生产 8800/8791/桥接/三个 Hermes。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/compat.py` | `MultiNodeGatewayService` 增加 `enable_loop_guard` / `auto_reply_guard` / `guard_config` 三项配置；收件管线自动调用 `observe_inbound`（消息持久化成功后）与 `reserve_reply`（`metadata.auto_reply=true` 的发送）；拒绝时 `429 ERR_RATE_LIMIT`。 Builder 透传配置。 |
| `tools/gateway_server.py` | `make_server(...)` 透传 guard 配置；CLI 新增 `--loop-guard`、`--loop-max-hops`、`--loop-max-replies`、`--loop-window-ms`、`--guard-namespace`。 |
| `tests/test_compat_layer.py` | 新增 6 项测试：默认关闭响应体不变、自动装配为内存守卫、预算拦截、no_reply/hop 拦截、显式 guard 注入。 |
| `tools/multinode_guard_smoke.py` | 双节点隔离实测脚本（每节点独立 SQLite/state，共享 Redis guard namespace）。 |
| `reports/p31_guard.json` / `.stdout.log` | 原始实测结果。 |

## 2. 设计要点

- **自动装配**：`enable_loop_guard=True` 时，若注入的 bus 带 `redis_url`（即 `RedisEventBus`），自动构造 `SharedAutoReplyGuard`（跨节点共享状态）；否则构造单进程 `AutoReplyGuard`。也支持通过 `auto_reply_guard=` 直接注入任意实现相同接口的实例。
- **默认不破坏单节点**：`enable_loop_guard` 默认 `False`，`loop_guard=None`，`send_message` 响应体不增加任何字段；`build_sqlite_service` 默认路径与 P30 完全一致。仅当 guard 启用时才在响应中附加 `loop_guard.reserve/observe` 决策，便于观测。
- **调用顺序**：协议校验通过 → `reserve_reply`（如 auto_reply，失败立即拒绝、不落库不广播）→ 持久化并广播 → `observe_inbound`（登记本条消息为可回复槽）。这样既不会让非法消息占用预算，也不会因为 observe 自己刚发的消息而误放行下一跳。
- **拦截语义**：与 `AutoReplyGuard` 完全一致——`reply_policy=no_reply` / `no_reply=true`、`hop >= max_hop`、窗口内回复数超预算三类均返回 `429 ERR_RATE_LIMIT`，detail 携带守卫原因。

## 3. 隔离实测结果

两个临时网关（各自 SQLite DB + state 目录）共享一个临时 Redis 容器，guard namespace `p31-guard-<suffix>`，预算 1 条/600s、max_hop=4。

| 场景 | 实测 |
|---|---|
| 双节点 guard 类型 | 两节点 `srv.service.loop_guard` 均为 `SharedAutoReplyGuard` |
| 跨节点待回复槽 + 预算共享 | node-1 observe(allow=true) → node-2 reserve(allow=true) → node-1 再次 auto_reply 被 `429 ERR_RATE_LIMIT / budget exhausted` 拦截 |
| no_reply 拦截 | node-1 observe `reply_policy=no_reply`(allow=false) → node-2 auto_reply 被 `429`，detail 含 `no_reply` |
| hop 超限拦截 | node-1 observe `hop=4`(allow=false, hop limit) → node-2 auto_reply 被 `429`，detail 含 `hop limit` |
| 反向跨节点 | node-2 observe → node-1 reserve 成功（`allow=true`） |
| 整体 | `pass: true` |

原始结果：`reports/p31_guard.json`（schema `agentlink-p31-guard-v1`）、`reports/p31_guard.stdout.log`。

## 4. 未覆盖 / 边界

- TS parity 未做（按要求先 Python，TS parity 后续统一处理）。
- 共享守卫依赖 Redis 单实例；Cluster/Sentinel 与 ACL 仍未纳入。
- 时钟漂移窗口边界沿用 P30 结论（生产建议 NTP / Redis 服务端时间）。
- `SharedAutoReplyGuard` 的 pending 槽是“每会话一个”，多 recipient 场景由会话维度共享；若需按 (会话,接收者) 细分需后续扩展。
- 未接真实 Webhook / 外部通知；未申请真实证书；未发布、未推 registry。

## 5. 全量回归

| 项目 | 结果 |
|---|---|
| Python pytest | **212 passed, 3 skipped** |
| TS `npm test` | **160 passed, 0 fail** |
| TS `npm run typecheck` | exit 0 |
| 协议 `validate.py` | **RESULT: PASS** |
| 生产服务 | 8800 / 8791 / 桥接 / 三个 Hermes 未被改动 |

## 6. 下一步（P32）

DLQ 告警接 Webhook 通道：分级阈值、本地 mock webhook 实测告警触发与去重/节流；不接真实外部地址、不发真实通知。写 P32 报告并全量回归。
