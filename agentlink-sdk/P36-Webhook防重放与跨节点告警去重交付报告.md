# P36 — Webhook 防重放与跨节点告警去重交付报告

日期：2026-12-17  
范围：签名校验增加时间戳新鲜度窗口与事件 ID（nonce）去重；多节点下同一 DLQ 告警只发一次。本地 mock webhook 实测过期/重放被拒，隔离双节点实测告警去重。未动生产 8800/8791/桥接/三个 Hermes。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/alerting.py` | 新增 `EVENT_ID_HEADER`、`WebhookVerifier`（HMAC + 新鲜度窗口 + 事件 ID 去重）、`InMemoryNonceStore`、`NonceStore` 协议；`WebhookAlerter` 每个告警生成 `event_id` 写入 body 与 `X-AgentLink-Event-Id` 头；`cross_node_dedup` 通过 `state_store.claim()` SET NX 按 tier/时间窗只允许一个节点发送。 |
| `agentlink/compat.py` | `RedisAlertStateStore.claim()`（SET NX PX）兼顾跨节点告警去重与 nonce 去重；`RedisEventBus` 透传 `webhook_dedup_enabled`（默认开）。 |
| `tools/gateway_server.py` | CLI `--dlq-webhook-no-dedup` / 环境变量 `AGENTLINK_DLQ_WEBHOOK_DEDUP`。 |
| `tests/test_webhook_persistence.py`（新增，P35/P36 共用） | 新鲜度/签名/nonce/缺 ID/畸形时间戳校验、内存 nonce 单次、跨节点去重单节点发送、端到端签名载荷被 verifier 接受且重放/过期被拒。 |
| `tools/webhook_persistence_smoke.py` | 隔离实测含跨节点去重（两 alerter 共享 Redis store，同一告警只发一次）。 |
| `reports/p35_p36_persistence.json` | 原始实测结果。 |

## 2. 机制

- **签名载荷**：告警 body 增加 `event_id`（uuid4），签名仍为 `HMAC-SHA256(secret, "<ts>.<body>")`，body 含 event_id 故被签名覆盖；请求头附 `X-AgentLink-Timestamp`、`X-AgentLink-Signature`、`X-AgentLink-Event-Id`。
- **接收端校验** `WebhookVerifier.verify(headers, body, now=?)`：
  1. 时间戳缺失/非整数 → 拒绝；
  2. `abs(now - ts) > max_age_ms`（默认 300000ms=5min）→ 拒绝 `stale timestamp`；
  3. HMAC 常量时间校验失败 → 拒绝 `invalid signature`；
  4. 事件 ID 经 `nonce_store.claim(key, ttl)`，重复 → 拒绝 `replayed event id`；
  5. 全部通过 → `{"ok": True}`。时钟可注入，测试无需 sleep。
- **跨节点告警去重**：`cross_node_dedup=True` 时，`on_depth` 发送前以 `webhook:alert:<tier>:<window>` 为键调用共享 store 的 `claim()`（SET NX PX=dedup_ttl_ms）；抢到的节点发送，其余节点标记 `send=False / cross_node_dedup`，不再投递。层次升级（tier 变化）使用不同键，仍会触发。

## 3. 隔离实测结果

schema `agentlink-p35-p36-v1`，`pass: true`：

| 场景 | 实测 |
|---|---|
| 过期被拒 | 注入时钟 +5000ms（window=1000ms）→ verifier 返回 `stale` |
| 重放被拒 | 同一 `event_id` 二次校验 → `replayed event id`；错密钥/篡改签名 → `invalid signature` |
| 端到端 | 真实签名告警经 loopback mock 被 verifier 接受（ok），随后重放/过期请求被拒 |
| 跨节点只发一次 | 两个 alerter 共享 Redis dedup store，node1 `send=true`、node2 `send=false`，webhook 实际只增加 1 次调用 |
| 整体 | `pass: true` |

原始结果：`reports/p35_p36_persistence.json`、`reports/p35_p36_persistence.stdout.log`。

## 4. 未覆盖 / 边界（如实）

- `WebhookVerifier` 是本机校验工具（供接收方集成或测试），未内置到 webhook 服务端；真实接收端需自行接线并保管 secret。
- 新鲜度用 `abs(now-ts)`（允许轻微时钟偏移），未做 nonce 持久化队列（Redis claim 键设置 TTL 后自动过期，超窗口的重复事件视为新事件）。
- 跨节点去重按 tier/时间窗，非按 depth 精确去重；同一窗口内同 tier 的不同 depth 只发一次（符合“告警节流”语义）。
- nonce/去重 Redis 不可用时 `claim()` 抛错会被 `on_depth` 上层捕获记录，但可能导致该次告警被跳过（fail-closed 倾向），未做降级放行。
- TS parity 未做（服务端/接收端出站校验能力，见 P33 §1.2）；未接真实外部地址、未发真实通知、未发布、未推 registry、未申请真实证书。

## 5. 全量回归

| 项目 | 结果 |
|---|---|
| Python pytest | **230 passed, 3 skipped** |
| TS `npm test` | **167 passed, 0 fail** |
| TS `npm run typecheck` | strict exit 0 |
| 协议 `validate.py` | **RESULT: PASS** |
| 生产服务 | 8800 / 8791 原 PID 未变，桥接 / 三个 Hermes 未改动 |
