# P14：Python SDK 防循环守卫与审批队列交付报告

- **日期**：2026-12-17
- **范围**：把 TS SDK v0.11.0 的 `AutoReplyGuard` 对齐到 Python SDK；新增文件原子审批队列与控制台审批 API，为真实 Hermes 接入 AgentLink 协议网关提供基础件
- **版本/基线**：`agentlink-sdk` **v0.8.0**；`python3 -m pytest -q` **178 passed**（原 166 + 新增 12）；协议 `validate.py` PASS（SPEC §4.1 仅为元数据约定文档）
- **结论**：**PASS**

---

## 1. 新增能力

### 1.1 `agentlink/loopguard.py`（TS parity）

- `AutoReplyGuard(max_replies_per_window=4, window_ms=600000, max_hop=4, now=None)`；构造期严格校验参数。
- `observe_inbound(envelope) -> AutoReplyDecision`：解析 `conversation_id` 与 `payload.metadata`；`hop` 为非负整数，缺失/非法时 `auto_reply:true` 按 1、否则 0；按 `reply_policy=no_reply|none` / `no_reply:true` → `hop >= maxHop` → 窗口预算顺序判定；per-conversation 保存 pending。
- `reserve_reply(conversation_id)`：消费 pending 与一个窗口槽；无 pending、拒绝态、hop 超限、预算耗尽均返回 `allow=False` 且不消耗预算；成功写入时间戳。
- `reset(conversation_id=None)`：清空单会话或全部。
- `AutoReplyDecision.to_dict()` 用于 transport diagnostics。

### 1.2 `AgentLinkNode` 集成

- 新选项 `auto_reply_guard`；`send_text(..., auto_reply=True, metadata=...)`：
  - 无 guard → `ERR_FORBIDDEN`；缺 `conversation_id` → `ERR_INVALID_ENVELOPE`；guard 拒绝 → `ERR_RATE_LIMIT` + `transport_meta.{detail, loop_guard}`，**不调用 transport**；
  - 允许 → 写入 `payload.metadata = {..., auto_reply: True, hop: next_hop}`（覆盖调用方伪造值），消耗预算。
- `receive_and_process` 在 `verdict.ok` 且 guard 存在时，把 `observe_inbound` 的 decision 写入 `msg.transport_meta["agentlink_auto_reply"]`。
- `build_envelope(..., metadata=...)` 支持浅拷贝写入 `payload.metadata`（与 TS 一致）。

### 1.3 `agentlink/approval.py`（审批队列）

- `ApprovalStore(path)`：读时容 corrupt JSON（降级为空队列），写时 `mkstemp + fsync + os.replace` 原子落盘；线程锁 + 每次重读文件，跨进程（桥接服务与控制台）安全。
- `create(message_id, sender, target, action, risk, text, conversation_id, envelope)` → pending 记录（uuid7 id、创建时间、原始信封）；`get` / `list(status=...)` / `pending_for_message` / `decide(id, approve|deny, actor, note)`；状态只能 pending → approved/denied，非法状态抛错。

### 1.4 `tools/console.py` 审批 API

- `serve --approvals approvals.json`（不配置时路由返回 404）。
- `GET /api/approvals`（JSON）与 `GET /approvals`（HTML 队列页），**admin** 角色。
- `POST /api/approvals/<id>/approve|deny`：admin + CSRF（HTTP header 或表单 `csrf_token`），JSON/表单 body `note`；状态变更写入 audit.jsonl（`approval.approve` / `approval.deny`）。
- 控制台首页 admin 顶栏显示 Approvals 链接；CSRF helper 支持表单 token。

---

## 2. 测试

| 文件 | 项数 | 覆盖 |
|---|---|---|
| `tests/test_loopguard.py` | 5 | 参数校验/默认预算；每会话隔离 + 滑动窗口 + reset；hop 上限 + no_reply + pending 槽；节点 auto_reply 门控/元数据覆盖/失败回执；双节点确认循环在 hop 处停止（3 条后终止） |
| `tests/test_approval.py` | 4 | 创建/查询/过滤；批准状态与审计字段 + 原子文件；非法决策/重复决策/不存在 id；corrupt 文件降级 |
| `tests/test_console_approvals.py` | 2 | admin 审批全链路（列表/HTML/approve/重复拒绝/viewer 403/审计记录）；CSRF 缺失拒绝 + 未配置队列 404 |

全量：`python3 -m pytest -q` → **178 passed in 10.28s**。

---

## 3. 边界

- `AutoReplyGuard` 是单进程内存态：重启清零，per-conversation 仅一个 pending 槽（最近入站生效）；元数据键为协作约定，对端可省略 `hop`/`auto_reply`，本地预算仍是兜底，绕过 SDK 直发 transport 不受限。
- 审批队列是**本地文件 + 控制台管理员决策**，不是协议内签名的 `grant_permission` 回执；桥接服务信任同一主机上的 ApprovalStore 文件（边界见阶段 4 报告）。
- 控制台审批页面无独立前端框架，使用现有内联 HTML/CSS；所有状态变更均受 admin + CSRF + 审计约束。
- 无新增协议错误码，guard 拒绝统一映射 `ERR_RATE_LIMIT`。

---

## 4. 变更文件

- 新增：`agentlink/loopguard.py`、`agentlink/approval.py`、`tests/test_loopguard.py`、`tests/test_approval.py`、`tests/test_console_approvals.py`
- 修改：`agentlink/__init__.py`（导出 + 版本 0.8.0）、`agentlink/envelope.py`（metadata）、`agentlink/node.py`（guard 集成）、`tools/console.py`（审批 API + CLI `--approvals` + CSRF 表单支持）、`pyproject.toml`（0.8.0）、`README.md`（v0.8.0/178 项/结构/P14 摘要）
