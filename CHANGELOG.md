# Changelog

本项目遵循语义化版本。1.0.0 为功能冻结后的首个生产就绪定版；变更按阶段汇总，详细证据见 `agentlink-sdk/P*-*.md` 交付报告与各 `reports/*.json`。

## 1.0.0 — 2026-12-17（生产级收口）

功能冻结于 P47；P48 及后续新功能取消。Python SDK / TypeScript SDK 同步升至 1.0.0。

### 核心能力（P0–P17）
- AgentLink v1 协议：canonical JSON、Ed25519 签名、E2EE、身份链与 did:web 信任锚、离线验证包。
- 策略引擎（Team 细粒度权限）、AntiInjection（仅签名+审批 control 可执行）、审批队列、防循环守卫。
- 独立 HTTP 网关（SQLite WAL、Bearer token、幂等、回执、SSE/WebSocket、Presence、频道/@mention、Web Beta）、Runtime 客户端（SSE/WS 统一 API、自动重连、seq 去重、磁盘续投、ACK）。

### 可靠性与多节点（P18–P30）
- TS Runtime parity、频道订阅过滤、Hermes 桥接实时流。
- 压测验收（1000 并发 SSE、P50 1.66ms/P95 2.49ms、幂等/拦截/离线恢复全达标）。
- Docker Compose 部署、TLS 反代模板、healthcheck/日志轮转/GPG 备份。
- PostgreSQL/Redis 可选后端、Redis Streams（消费者组/XACK/XAUTOCLAIM/DLQ）、迁移演练、DLQ 管理、Presence 聚合与共享防循环守卫。

### Webhook 告警可靠性（P31–P47）
- Guard 自动装配入收件管线；DLQ 告警 Webhook（分级阈值、去重/节流）。
- HMAC 签名、失败重试队列（指数退避/超限记录）、Redis 持久化 + 内部定时 drain。
- 防重放（时间戳新鲜度 + 事件 ID 去重）、跨节点告警去重。
- 分布式 drain 锁（租约/持有者/安全释放/过期接管）、队列持久化、入队原子化、跨节点计数聚合。
- 计数回填幂等化（批次标识 + Lua 原子 + 永久墓碑）、Redis 故障降级（fail-open/fail-closed）、本地暂存回填、deferred 队列跨进程文件锁与自动窗口回放。
- 按 tier 可配置回放额度 + 事件 ID 幂等 claim（重复回放不占额度、不重复投递）。

### 1.0 收口
- (2) 一键验证 `tools/release_check.py`：Python 257 passed/TS 167/typecheck/协议校验/关键路径冒烟全绿。
- (3) 安全自查：修复 Web Beta XSS（补全 HTML 转义），新增回归测试；鉴权/SQL/敏感拦截/依赖审计通过。
- (4) README 增加 1.0 快速上手/部署/API 参考。
- (5) 版本定版 1.0.0、本变更日志、Docker 基础镜像按 digest 锁定（可复现构建）。
- (6) 隔离环境完整部署冒烟（见 `1.0收口-6-*.md`）。

### 已知边界（非阻塞）
- 服务端专属能力（多节点 Store/Bus、Guard 装配、Webhook 投递/幂等/清理）不做 TS parity。
- Redis 单实例锁/墓碑清理/降级计数等边界见各阶段报告「未覆盖」章节。
- 真实域名/TLS 证书、对外发布、切换生产网关由项目方拍板，未在本次收口执行。

## 0.23.0 — 2026-12-17
P30：Presence 聚合与 AutoReplyGuard 多节点化（Redis ZSET 心跳、共享预算/待回复槽）。

## 0.22.0
P29：DLQ 管理与重放工具（批量重放+patch、删除、导出、容量告警）。

## 0.13.0（TS SDK）
P18：RealtimeClient parity（auto/SSE/WS、指数退避、seq 去重、续投、ACK）。
