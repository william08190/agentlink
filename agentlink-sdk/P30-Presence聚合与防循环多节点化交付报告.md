# P30 — Presence 聚合与 AutoReplyGuard 多节点化交付报告

日期：2026-12-17  
范围：补齐 P26 报告列出的两个未覆盖项；只改多节点 EventBus/兼容层与新增工具，默认单节点 SQLite 路径不变。隔离临时 Redis 与两个临时 HTTP 节点实测，未动生产服务。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/compat.py` | `RedisEventBus`：Redis ZSET heartbeat/leave/presence 聚合；`SharedAutoReplyGuard`：Redis 共享 hop/预算/待回复槽 |
| `tools/gateway_server.py` | `make_server(..., hub=...)` 可注入自定义 EventBus，单节点默认仍 `RealtimeHub` |
| `tools/presence_guard_smoke.py` | 双节点 Presence 一致性与跨节点防循环实测 |
| `reports/p30_presence_guard.json` | 原始实测结果 |

## 2. 机制

- **Presence**：每个 Agent 一个 Redis ZSET `agentlink:events:presence:<agent_id>`，成员为 node_id，score 为心跳时间戳；订阅线程定期写入，退出时 leave；查询时移除超过 TTL 的成员，返回 `nodes`/`connections`/`online`。两个节点看到同一份聚合状态。
- **AutoReplyGuard**：`SharedAutoReplyGuard` 与单节点 `AutoReplyGuard` 同 API，但状态放在 Redis：
  - 回复计数：Redis ZSET `...:replies:<conversation_id>`，按滑动窗口移除旧时间戳；
  - 待回复槽：Redis hash `...:pending:<conversation_id>`，任意节点 observe 后任意节点 reserve 均可消费；
  - hop 限制与 `reply_policy=no_reply` 语义与单节点实现一致。

## 3. 实测结果

| 场景 | 实测 |
|---|---|
| 双节点在线状态一致 | node1/node2 `/v1/presence?agent_id=bob` 均返回 `nodes=["node-1","node-2"]`、`connections=2`、`online=true` |
| 跨节点预算共享 | guard1 observe → reserve 成功；guard2 observe 同一会话被判 budget exhausted，PASS |
| 跨节点 pending 槽 | 任一节点 observe 后，另一节点可 reserve；同一槽不能重复消费，PASS |
| 整体 | `pass: true` |

原始结果：`reports/p30_presence_guard.json`、`reports/p30_presence_guard.stdout.log`。

## 4. 与目标的差距 / 未覆盖

- `SharedAutoReplyGuard` 尚未自动装配到 `MultiNodeGatewayService.send_message()`；当前为可复用组件，需由调用方在收件管线中 observe/reserve。单节点 `AgentLinkNode` 仍是内存守卫。
- Presence 依赖各节点时钟写入 score；节点时钟漂移可能影响 TTL 判定，生产需 NTP。
- 没有 WebSocket 心跳状态与 Runtime 心跳状态分离的完整语义（PRD §2.6 区分 Online/Idle/Busy 等），目前只有连接在线/离线。
- Redis 未配置 Cluster/Sentinel 与 ACL；未测节点崩溃后的 stale member 自动回收时长边界。
- TS parity 未做（按要求先 Python）。

## 5. 全量回归

- Python **207 passed, 3 skipped**；TS **160 passed**；typecheck exit 0；`validate.py` PASS。
- 生产 8800/8791/桥接/三个 Hermes 保持运行且未被修改。

## 6. 修复建议

- 把 `SharedAutoReplyGuard` 接到 `MultiNodeGatewayService` 的 inbound 管线，并加配置项启用。
- 用服务端 Redis 时间生成心跳/回复时间戳，降低时钟漂移影响。
- 扩展 Presence 状态机（online/idle/busy/awaiting_approval）与 WebSocket 心跳分离。
- 在 TS SDK 实现对应 Redis 客户端 parity（后续任务）。
