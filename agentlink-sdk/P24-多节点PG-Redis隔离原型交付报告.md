# P24 — 多节点 PostgreSQL/Redis 适配层隔离原型交付报告

日期：2026-12-17  
范围：本地容器 + 临时库的可运行原型；**不改现有单节点 SQLite 默认路径，不动生产网关/控制台/桥接，不停 Hermes，不对外发布**。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/multinode.py` | 可选适配层：`PostgresMessageStore`、`RedisBroadcaster`、`MultiNodeGateway` / `MultiNodeConfig` |
| `tools/multinode_prototype.py` | 拉起临时 Postgres/Redis 容器、跑双节点场景、保存原始 JSON 的脚本 |
| `tests/test_multinode.py` | 默认路径隔离测试 + 可选真实连接测试（需环境变量才运行） |
| `reports/p24_multinode_prototype.json` | 本轮原始实测结果 |
| `reports/p24_multinode_prototype.stdout.log` | 运行日志 |

**隔离性**：`agentlink/multinode.py` 未被 `agentlink/__init__.py` 导出，psycopg2/redis 仅在方法内懒加载；测试验证导入 `agentlink` 不会加载这两个驱动，`GatewayService` 与 `tools/gateway_server.py` 的默认 SQLite 路径完全未改。

## 2. 实测条件

| 项 | 值 |
|---|---|
| PostgreSQL | 本地容器 `postgres:16-alpine`，临时 DB，随机宿主端口 63491 |
| Redis | 本地容器 `redis:7-alpine`，随机宿主端口 63494 |
| 客户端 | `psycopg2-binary 2.9.13`、`redis 8.2.1`（本地安装） |
| 逻辑节点 | node-1、node-2，共享同一 PG/Redis，不同 node_id |
| 网络 | Docker 随机宿主端口，loopback；容器运行结束即删除 |
| 复跑 | `python3 tools/multinode_prototype.py --out reports/p24_multinode_prototype.json` |

## 3. 实测结果（原始 JSON 数字）

| 场景 | 实测 | 结论 |
|---|---|---|
| Agent 注册跨节点可见 | node-1 写入，node-2 用 token_hash 认证成功 3/3 | PASS |
| 跨节点在线投递 | node-1 发信，node-2 经 Redis Pub/Sub 收到 `message` 事件，端到端 **30.5ms** | PASS |
| 离线恢复 | 无订阅时发信，之后 `events_since(after_seq=1)` 回放 **1/1** | PASS |
| 20 人以内群聊原型 | 3 成员频道，3 条带 @mention 消息；各成员频道事件数 6/5/5 | PASS |
| 幂等 | 重复 `idempotency_key` 被 PG 唯一约束拒绝，`ERR_DUPLICATE` | PASS |
| 回执 | 首次 `read` 写入成功，重复写入返回 False（不重复） | PASS |
| Presence | 两个节点分别标记 Bob 在线，Redis set 返回 `['node-1','node-2']` | PASS |

原始结果：`{"pass": true}`（所有场景通过）。

## 4. 与单节点默认路径的关系

- 默认 `GatewayService` 仍使用 SQLite WAL + 进程内 `RealtimeHub`；本轮没有修改其代码、表结构或启动命令。
- 适配层是**可选模块**：未加入 `__all__`，未改变 `pip install .` 的依赖集合（psycopg2/redis 未加入 pyproject）。
- 生产 8800 网关仍为单节点；本轮容器仅本地临时运行并删除。

## 5. 未覆盖项 / 差距

1. **未接入 HTTP 服务**：适配层未替换 `tools/gateway_server.py`，没有完整 API 兼容层。
2. **协议校验未复用**：原型只持久化 envelope JSON，未跑 `ProtocolGateway` 的 schema/签名/审批管线。
3. **没有故障切换**：未测 PG 主从、Redis Sentinel/Cluster、网络分区与脑裂。
4. **没有迁移脚本**：SQLite → PG 的数据迁移、token 兼容、审计连续性和备份格式未实现。
5. **没有 E2EE/身份链适配**：原型未复用 keystore、did:web、验证包等现有安全能力。
6. **没有资源治理**：连接池大小、Pub/Sub 背压、慢消费者、死信队列、限流都未实现。
7. **测试依赖本地容器**：live 测试默认 skip，需要显式提供 `AGENTLINK_P24_PG_DSN` / `AGENTLINK_P24_REDIS_URL`。

## 6. 修复 / 演进建议

- 先做 API 兼容层：把 `GatewayService` 接口抽象为 Store/Bus 协议，提供 SQLite 与 PG 两种实现，再让 HTTP 服务通过配置切换。
- PG 侧加连接与事务治理（连接池、隔离级别、幂等冲突转 ServiceError），Redis 侧加消费者组/Stream 替代裸 Pub/Sub 以支持可靠重放。
- 将 `ProtocolGateway` 与 `AutoReplyGuard` 前置到多节点路径，避免绕过安全门控。
- 引入迁移与一致性校验工具：SQLite 导出 → PG 导入 → 校验消息/回执/事件行数与哈希。
- 上生产前补故障注入测试（PG/Redis 重启、网络抖动、重复投递）。

## 7. 全量回归

- Python **203 passed, 1 skipped**（live 集成测试默认跳过）；TS **160 passed**；typecheck exit 0；`validate.py` PASS。
- 原型脚本独立运行 PASS，原始结果已落盘。
