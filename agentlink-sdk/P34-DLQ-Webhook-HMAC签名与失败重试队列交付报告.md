# P34 — DLQ Webhook HMAC 签名与失败重试队列交付报告

日期：2026-12-17  
范围：给 P32 的 WebhookAlerter 增加 HMAC-SHA256 签名、失败重试队列（指数退避）与超限（overlimit）记录；本地 mock webhook 实测验签、重试退避与超限。不接真实外部地址、不发真实通知，未动生产 8800/8791/桥接/三个 Hermes。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/alerting.py` | 新增 `sign_webhook()` / `verify_webhook_signature()` / `signature_payload()`；`WebhookAlerter` 增加 `signing_secret`、`max_retries`、`retry_base_ms`、`retry_max_ms` 与 `drain_retries()`、`overlimit` 记录 |
| `agentlink/compat.py` | `RedisEventBus` 透传签名/重试配置（含同名环境变量）；`metrics()` 增补 `dlq_webhook_signed`/`dlq_webhook_retry_pending`/`dlq_webhook_overlimit`；新增 `drain_webhook_retries()` |
| `tools/gateway_server.py` | 新增 `POST /v1/dlq/alerts/drain` 手动排空重试队列；CLI 新增 `--dlq-webhook-secret` / `--dlq-webhook-max-retries` / `--dlq-webhook-retry-base-ms` / `--dlq-webhook-retry-max-ms` |
| `tests/test_dlq_webhook_security.py`（新增） | 6 项单测：签名存在且可验证/错密钥与篡改被拒、无密钥不签名、指数退避后重试成功、超限记录、零重试不入队、非法配置拒绝 |
| `tools/dlq_webhook_security_smoke.py`（新增） | 真实 Redis DLQ 注入 + loopback mock webhook 实测签名/重试/超限 |
| `reports/p34_webhook_security.json` / `.stdout.log` | 原始实测结果 |

## 2. 机制

- **签名**：配置 `signing_secret` 后，每次 POST 附加 `X-AgentLink-Timestamp`（毫秒）与 `X-AgentLink-Signature: sha256=<hex>`，签名为 `HMAC-SHA256(secret, "<ts>.<raw body>")`，用 `hmac.compare_digest` 常量时间校验。未配置密钥时不附加头，P32 行为不变。
- **重试队列**：投递失败（网络异常或非 2xx）时按 URL 入队，首条记录 attempt=1、`next_at = now + base`；`drain_retries()` 只处理到期记录，失败则 `attempt+1` 且 `next_at = now + min(base*2^(attempt-1), max)`；当 `attempt > max_retries` 时移出队列、写入 `overlimit`（含 body/错误/tier/depth/attempt）。默认 base=500ms、max=30s、max_retries=3；`max_retries=0` 禁用排队。
- **可观测**：`state()` 暴露 `signing_enabled`、`retry_pending`、`retry_queue`、`overlimit`；`/v1/metrics` 增补对应计数；`POST /v1/dlq/alerts/drain` 供手动排空（生产可由 cron/定时器调用，本项目未接入真实调度）。

## 3. 隔离实测结果

临时 Redis 容器 + `127.0.0.1:0` mock webhook（可配置失败次数），`webhook_secret=p34-isolated-secret`、max_retries=2、base=100ms、max=400ms。真实毒消息落入 DLQ 触发 `_move_to_dlq → alerter`。

| 场景 | 实测 |
|---|---|
| HMAC 签名 | 告警 POST 携带签名头与时间戳；用正确密钥验签通过，错密钥/篡改 body 被拒 |
| 重试退避 | 第二次告警首投失败入队；t=100 第 2 次尝试（+200ms 后排下一次）仍失败，t=300 第 3 次投递成功；累计 3 次请求，队列清空 |
| 超限记录 | 指向死端口 `127.0.0.1:1`、永远失败；2 次重试后第 3 次 attempt=3 > max_retries=2，写入 `overlimit` 1 条、pending=0 |
| metrics | `dlq_webhook_signed=true`、`dlq_webhook_retry_pending=0`、`dlq_webhook_overlimit=0`（实例） |
| 整体 | `pass: true` |

原始结果：`reports/p34_webhook_security.json`（schema `agentlink-p34-webhook-security-v1`）、`reports/p34_webhook_security.stdout.log`。

## 4. 未覆盖 / 边界（如实）

- 重试未接真实调度器/定时器；`drain_retries()` 需外部调用（HTTP 端点或 CLI），进程重启后队列丢失（内存态，未持久化到 Redis）。
- 签名仅覆盖 raw body + 时间戳，无 webhook 侧 nonce/防重放窗口；生产需接收方自行校验时间戳新鲜度。
- 超限记录仅保存在进程内存与 `/v1/dlq/alerts`（未写入 Redis DLQ），重启后丢失。
- 未做 TLS 客户端证书/mTLS；mock 为 loopback HTTP。
- `overlimit` 记录本身不重试、不告警（避免递归）；需人工或后续增强处理。
- TS parity 不做（签名/重试为服务端出站能力，见 P33 §1.2 服务端专属说明）；未发布、未推 registry、未申请真实证书。

## 5. 全量回归

| 项目 | 结果 |
|---|---|
| Python pytest | **223 passed, 3 skipped**（217 → +6） |
| TS `npm test` | **167 passed, 0 fail** |
| TS `npm run typecheck` | strict exit 0 |
| 协议 `validate.py` | **RESULT: PASS** |
| 生产服务 | 8800 / 8791 / 桥接 / 三个 Hermes 未被改动 |
