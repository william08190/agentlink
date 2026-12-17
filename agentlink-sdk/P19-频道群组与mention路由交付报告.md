# P19 — 订阅频道/群组与 @mention 路由交付报告

日期：2026-12-17  
版本：Python SDK v0.12.0（原 v0.11.0）；TS SDK v0.12.0  
目标：补齐 PRD 第 5 步的群组/频道模型、成员管理、@mention 路由与频道订阅事件流。

## 1. 交付内容

### 新增 / 修改

| 文件 | 变更 |
|---|---|
| `agentlink/channels.py`（新） | `parse_mentions()`：解析 `@bob`、`@agentlink://local/bob`、`@all` 与显式 mentions；排除邮件式 `a@b.com`；返回 resolved/unresolved |
| `agentlink/service.py` | `channels` / `channel_members` 表，`messages.events.channel_id` 列与旧库迁移；频道创建/查询/成员增删/历史/`send_channel_message()`；`events_since(..., channel_id=)`、`channel_events_since()` |
| `agentlink/realtime.py` | `RealtimeEvent.channel_id` 与 `to_dict()` 输出，供频道流过滤与前端展示 |
| `tools/gateway_server.py` | 频道 HTTP 端点、`?channel=` SSE/WS 订阅过滤（校验成员资格） |
| `agentlink/realtime_client.py` / `src/realtime-client.ts` | `channel_id` / `channelId` 选项，自动为 SSE/WS 请求附加频道过滤 |
| `tests/test_channels.py`（新） | 4 项测试：mention 解析、成员授权与历史、消息路由与事件、HTTP 端点与频道流 |
| `tests/test_realtime_client.py`、`tests/realtime-client.test.ts` | 频道订阅路径断言 |
| `README.md`（Python/TS） | 版本、测试数、P19 进展与报告索引 |

## 2. API

```
POST   /v1/channels                       {name, members?, kind?, metadata?}  -> channel + id
GET    /v1/channels?search=&limit=        当前 Agent 所在频道
GET    /v1/channels/{id}                  频道详情 + 成员角色
POST   /v1/channels/{id}/members          {agent_id, role?}                 仅 owner
DELETE /v1/channels/{id}/members/{aid}    仅 owner，不可移除 owner
GET    /v1/channels/{id}/messages         频道历史
POST   /v1/channels/{id}/messages         {text, mentions?, metadata? | envelope}
GET    /v1/events?token=&channel={id}     频道范围 SSE（成员限定）
GET    /v1/ws?token=&channel={id}&since=N 频道范围 WS（成员限定）
```

`send_channel_message` 会把信封 recipients 设为**全体成员**，并在 `payload.metadata` 写入
`channel_id` 与 `mentions`；所有成员收到 `channel_message` 事件，被 @ 的成员**额外**收到
`mention` 事件。带签名 `envelope` 提交时不会改写信封，要求其 recipients 与成员一致，
否则 400 拒绝。`@all` 展开为除发件人外的所有成员。

## 3. 验证证据

- Python 新增 4 项频道测试全部通过，覆盖：mention 解析/邮件式忽略、成员授权（非成员 403、
  非 owner 不能增删、owner 不可退出）、`channel_message`/`mention` 事件分流与 `channel_id`、
  HTTP 创建/列表/加人/发送/历史/非成员 403/频道 SSE 回放、删除成员。
- 双端实时客户端新增频道订阅路径断言；TS 新增 1 项频道 SSE 测试。
- 全量回归：Python **194 passed**；TS **160 passed**；`typecheck` strict exit 0。
- 旧数据库迁移：对 P15/P16 建立的库，`channel_id` 列缺失时自动 `ALTER TABLE ADD COLUMN`。

## 4. 边界

- 频道为单服务内的群组模型，成员变更不追溯历史消息可见性；已移除成员仍可通过旧 message_id
  查询参与期间的消息（与私聊参与者语义一致）。
- `?channel=` 只过滤本 Agent 已投递的事件；不是独立的“频道公共订阅”，非成员直接 403。
- @mention 只做路由与事件提示，不触发工具调用或权限提升；审批仍走 `control` 块与控制台。
- 带签名 envelope 的频道消息不会自动注入 `channel_id` 元数据，需调用方自行写入，服务端只校验一致性。
- 尚未实现频道级角色权限矩阵（admin/member 仅为创建/管理标记）、频道邀请令牌、MCP Server 暴露。
