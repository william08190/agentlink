# P25 — Hermes 桥接最小镜像与隔离冒烟交付报告

日期：2026-12-17  
范围：按 P23 草案构建最小镜像并在本地隔离冒烟。未替换生产桥接、未动生产网关 8800、未停止三个 Hermes、未对外发布、未推 registry。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `deploy/hermes-bridge.Dockerfile` | 由 P23 草案落地：Python 3.13 + Node/npm + `@awebai/aw` + AgentLink SDK/协议 schema + 桥接脚本 |
| `tools/bridge_health.py` | 容器健康探针：检查心跳文件新鲜度与 PID 存活，退出码 0/2 |
| `tools/smoke_bridge_image.py` | 隔离网关 + mock `aw` CLI + 随机端口容器冒烟脚本 |
| `tests/test_bridge_health.py` | 心跳健康探针退出码测试 |
| `agentlink-poc/tools/agentlink_bridge.py` | 增加 `AGENTLINK_SDK_ROOT` 环境变量与定期心跳（镜像内路径修复/容器探活） |
| `reports/p25_bridge_container.json` | 本轮原始冒烟结果 |

## 2. 实测条件

| 项 | 值 |
|---|---|
| 镜像 | `agentlink-bridge:local`，本地构建，manifest sha256 `d532d7875171db71d45e4cb595b76940afbc1ad6e2be2388267e01f25093eea2` |
| 网关 | 临时 `make_server` 随机端口 + 临时 SQLite DB |
| 容器网络 | `--add-host host.docker.internal:host-gateway`，宿主端口不映射，不对外暴露 |
| 桥接状态/工作区/mock | 全部为临时目录挂载：`/state/bridge`、`/state/workspace`、`/state/mock` |
| Hermes 模拟 | **mock `aw` CLI** 生成 `MOCK-HERMES-ACK` 回复；未接触真实 Hermes/aWeb |
| 生产影响 | 无；现有桥接进程与三个 Hermes 均未重启/停止 |

## 3. 实测结果

| 检查项 | 结果 |
|---|---|
| 镜像构建 | PASS（npm ci 安装 2 个包，0 vulnerabilities） |
| 容器启动 | PASS（`container_started: true`） |
| 健康检查 | `OK: pid=1 age=0.0s agent=agentlink://local/agentlink-bridge gateway=True` |
| 一条隔离往返 | Alice 经临时网关发签名信封 → 容器桥接收 → mock Hermes 回复 → 网关回写签名回执；端到端 **0.62s** |
| 回执验签 | `reply_signature_ok: true`（按 bridge keystore 公钥 + kid 正确验签） |
| 回执内容 | `MOCK-HERMES-ACK: 来自 AgentLink 消息 ...` |
| 整体 | `pass: true` |

原始证据：`reports/p25_bridge_container.json`、`reports/p25_bridge_container.stdout.log`。

## 4. 构建/调试中修复的问题

1. 容器内 `agentlink_bridge.py` 原先按目录推导 SDK 路径得到 `/agentlink-sdk`，导致使用 site-packages 中的 SDK 而找不到 schema。新增 `AGENTLINK_SDK_ROOT=/app` 并让脚本优先读取该环境变量。
2. 初次镜像缺少桥接心跳文件，健康检查无法工作；已在桥接 `poll()` 中写入 `heartbeat.json`，并新增 `bridge_health.py`。
3. 冒烟脚本最初把验签 API 的 `(bool, detail)` 元组当布尔值使用；已改为正确解包并按公钥/key_id 验签。同步修正了 P20 的 `e2e_gateway_bridge.py` 同类问题并复跑真实 Hermes 端到端 PASS。

## 5. 与目标的差距 / 未覆盖

- 本轮是 **mock aWeb/Hermes** 的隔离往返，未在容器内驱动真实 Hermes-3；真实路径仍由宿主机生产桥接承担。
- 容器没有连真实 aWeb registry（8000/8010 仍绑 127.0.0.1）；P23 评估中的网络暴露问题未解决。
- 未用 Docker Compose 管理桥接容器；未推 registry；未做多副本/重启恢复测试。
- 心跳由轮询循环写入，若 Python 进程卡死在单个 Hermes 回复等待（最长 45s），心跳会停止，属于可接受的保守告警。
- 桥接审批仍是本地文件；容器化多副本会分裂审批状态。

## 6. 全量回归

- Python **204 passed, 1 skipped**；TS **160 passed**；typecheck exit 0；`validate.py` PASS。
- 旧真实 Hermes 端到端脚本修正验签后复跑 PASS（未动生产服务和三个 Hermes）。

## 7. 修复建议

- 在预发布环境把 aWeb 暴露到容器网络后，用真实 Hermes 复跑同一脚本（替换 mock `aw`）。
- 将桥接心跳提升为轻量 HTTP `/healthz`，便于 Compose/K8s 原生探活。
- 审批状态迁到共享 PG/Redis 后再做桥接多副本。
