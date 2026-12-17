# Hermes 桥接容器化可行性评估（P23）

结论：**技术上可行，但当前环境不建议立即容器化现有桥接**。主要阻塞不是 Python 代码，而是 aWeb CLI 与本地 aWeb 服务的网络边界，以及 Hermes HOME/工作区状态的卷映射。本轮只写评估与最小 Dockerfile 草案，**未构建、未启动、未停止现有三个 Hermes，也未改生产网关 8800**。

## 1. 桥接当前依赖

| 依赖 | 当前位置 / 方式 | 容器化影响 |
|---|---|---|
| Python SDK | `agentlink-sdk/` | 可直接复制进镜像 |
| 桥接脚本 | `agentlink-poc/tools/agentlink_bridge.py` | 可直接复制 |
| aWeb CLI (`aw`) | `agentlink-poc/tools/node_modules/.bin/aw`（npm 包 `@awebai/aw`） | 镜像需 Node + npm 安装，版本要锁定 |
| aWeb registry / 服务 | `http://localhost:8010` / `http://localhost:8000`，当前仅绑 127.0.0.1 | 容器内 `localhost` 不是宿主；需 `--network host`（Linux）或把 aWeb 暴露到容器网络 / 反代 |
| aWeb 身份工作区 | `agentlink-poc/workspaces/agentlink-bridge/` | 必须作为卷挂载，含身份私钥/team 状态 |
| 桥接状态 | `agentlink-poc/state/agentlink-bridge/`（keystore、approvals、seen、gateway-stream.json） | 必须持久化卷，权限 0700/0600 |
| Hermes 目标 | aWeb 别名 `hermes-3`，Hermes 网关在宿主机 | 通过 aWeb 文本转发，不要求容器内运行 Hermes |
| 网关实时流 | `AGENTLINK_GATEWAY_URL=http://127.0.0.1:8800` | 容器需改用服务名或 host.docker.internal；生产 8800 未改 |

## 2. 最小 Dockerfile 草案

见 `deploy/hermes-bridge.Dockerfile.template`。要点：
- Python 3.13-slim + Node 20（同一镜像）+ `@awebai/aw` 固定版本；
- 复制 `agentlink-sdk`、`agentlink-protocol/schema`、`agentlink-poc/tools/agentlink_bridge.py`；
- 环境变量由 Compose/secret 注入：`AGENTLINK_GATEWAY_URL`、`AGENTLINK_GATEWAY_TOKEN`、`AWID_REGISTRY_URL`、`AWEB_URL`、`AGENTLINK_BRIDGE_HERMES`；
- 卷：`/state/bridge`（身份/审批/keystore）、`/state/workspace`（aWeb 工作区）。

草案**未构建**，因为需要先把 aWeb 服务端从 127.0.0.1 暴露给容器网络，属于架构/网络变更，不在本轮授权范围。

## 3. 推荐容器化顺序（后续）

1. Linux 主机可先用 `--network host` 做 PoC：`aw` 与 aWeb 仍在宿主网络，最容易验证。
2. macOS Docker Desktop 下需要把 aWeb 的 8000/8010 绑定到 `0.0.0.0` 或加内部反代，然后使用 `host.docker.internal:8000/8010`；这属于网络暴露面变更，需要明确批准。
3. 把 Hermes 网关与桥接置于同一个 Compose network，改用服务名互指。
4. 为 `aw` 工作区与桥接状态加只读/读写分离卷，密钥用 Docker secret 或外部 secret manager。
5. 给桥接增加 `/healthz` 或定期 heartbeat 行，便于容器 healthcheck（目前靠日志新鲜度探活）。

## 4. 风险与未覆盖

- 容器化后 aWeb 身份私钥落到卷中，备份与权限策略需同步调整。
- `aw mail inbox` 轮询与 Hermes 回复等待在同一个进程内，容器重启可能造成消息重新处理；现有 `seen.json`/`forwarded.json` 可缓解，但需验证跨重启幂等。
- 审批决定目前是本地文件；多副本桥接会分裂审批状态，容器化前应迁到共享 DB/Redis。
- 未测 OpenRouter/Hermes 凭证注入方式；免费模型 key 共享时存在额度竞争。
