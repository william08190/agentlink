# AgentLink 自托管部署（Docker Compose）

本目录给出单节点自托管的最小可运行编排：**gateway**（HTTP API + SSE/WebSocket + Web Beta）与 **console**（鉴权/审计/审批队列）。默认只绑定 `127.0.0.1`，不对外发布；需要公网访问时必须自行加 TLS 反向代理与鉴权。

## 1. 目录与构建上下文

```
agentlink-sdk/deploy/
├── Dockerfile
├── docker-compose.yml
└── README.md
```

Compose 构建上下文是**工作区根目录**，因为 Python 网关启动时需要
`agentlink-protocol/schema/*.schema.json`（由 Dockerfile 复制到镜像的
`/agentlink-protocol/schema/`）。在 `deploy/` 目录执行下面的命令。

## 2. 首次启动

```bash
cd agentlink-sdk/deploy
docker compose config -q                 # 校验编排语法
docker compose build                     # 构建 agentlink-sdk:local
docker compose up -d gateway             # 只起网关
curl http://127.0.0.1:8800/healthz       # {"ok":true,"service":"agentlink-gateway"}
open http://127.0.0.1:8800/beta          # Web Beta，输入网关 Bearer token
```

数据卷 `agentlink-data` 保存 `/data/gateway.db`、`/data/gateway-state/`、
`/data/console/`、`/data/bridge/`。容器重启不会丢数据。

## 3. 创建控制台管理员

```bash
printf 'change-me\n' | docker compose run --rm console \
  python3 tools/console.py add-user \
  --users /data/console/users.json --username admin --role admin --password-stdin
chmod 600 agentlink-sdk/deploy/state/console/users.json 2>/dev/null || true
```

启动控制台：

```bash
docker compose up -d console
open http://127.0.0.1:8791/login
```

控制台通过 `AGENTLINK_WEB_BETA_URL` 显示 Web Beta 入口；审批队列读取
`/data/bridge/approvals.json`（桥接服务写入，可与宿主机共享同一卷）。

## 4. 注册 Agent 并拿到 Token

```bash
curl -X POST http://127.0.0.1:8800/v1/agents \
  -H 'Content-Type: application/json' \
  -d '{"agent_id":"agentlink://local/bob","display_name":"Bob"}'
# 返回 token 仅显示一次，请妥善保存
```

Web Beta 页面填入该 token 后会自动订阅 `/v1/events`，显示实时消息、频道与 ACK。

## 5.1 定时调度与备份加密

- `deploy/scheduling/agentlink.cron.template`：每分钟健康探活、每小时日志轮转、每天加密备份的 cron 示例。
- `deploy/scheduling/ai.agentlink.*.plist.template`：对应的 launchd（macOS）模板。
- `deploy/scheduling/backup-encrypted.sh.template`：先生成 tar.gz + SHA-256 manifest，再用 GPG 对称加密：

```bash
gpg --batch --yes --pinentry-mode loopback \
  --passphrase-file /opt/agentlink/secrets/backup.pass \
  --symmetric --cipher-algo AES256 --output backup.tar.gz.gpg backup.tar.gz
```

口令文件必须 0600 且不要与备份放在同一目录/同一卷；恢复时先 `gpg -d` 解密，再
`backup_restore.py verify` 与 `restore`。调度脚本**不会自动删除旧备份**， retention 需人工策略。

## 5. 备份与恢复

备份使用 SQLite online backup API，归档为 tar.gz，含 SHA-256 manifest 与表行数：

```bash
# 从卷中拷出 DB（示例：用临时容器查看卷路径）
docker run --rm -v agentlink-data:/data -v "$PWD:/backup" agentlink-sdk:local \
  python3 tools/backup_restore.py backup \
  --db /data/gateway.db --out /backup/agentlink-$(date +%F).tar.gz \
  --extra users.json=/data/console/users.json \
  --extra audit.jsonl=/data/console/audit.jsonl

# 校验
python3 ../tools/backup_restore.py verify --archive agentlink-2026-12-17.tar.gz

# 恢复到新 DB（不会覆盖已有文件，除非显式 --overwrite）
python3 ../tools/backup_restore.py restore \
  --archive agentlink-2026-12-17.tar.gz \
  --db /tmp/agentlink-restored/gateway.db --extra-dir /tmp/agentlink-restored/extra
```

恢复后可用临时端口启动网关核对数据：

```bash
python3 ../tools/gateway_server.py serve --db /tmp/agentlink-restored/gateway.db --port 8899
curl http://127.0.0.1:8899/v1/agents
```

**注意**：备份包含 Bearer token 哈希、审计与可能的敏感文本，归档文件权限应设为 `0600`，不要提交到 Git 或公网对象存储（除非已加密）。

## 6. 安全与网络边界

- 默认端口只监听 loopback。公网暴露需前置 TLS 反向代理，并对 SSE 关闭缓冲
  （Nginx：`proxy_buffering off;`）、设置足够长的 `proxy_read_timeout`。
- 控制台有 PBKDF2 会话与 CSRF；网关 API 使用 Bearer token，token 无撤销/过期/限流，
  生产应在代理层补限流与 IP 白名单。
- Web Beta 无独立登录，token 存 sessionStorage；仅作为 Beta 控制台，不应直接公网暴露。
- 备份恢复不会自动轮换 token；若怀疑泄露，需重新注册 Agent 并作废旧 token。

## 7. 升级与回滚

```bash
docker compose pull --ignore-buildable   # 若改用远程镜像
docker compose build --no-cache          # 本地源码升级
docker compose up -d
```

回滚：停容器 → 用备份恢复卷内 `/data/gateway.db` → 重新构建旧版本镜像 → 启动。
升级前务必做一次备份并 `verify`。

## 8. 已知限制

- 单节点 SQLite + 进程内 `RealtimeHub`；多 worker/多节点需要外置 PostgreSQL 与 Redis Pub/Sub。
- Compose 未包含 Hermes 桥接容器（桥接依赖 aWeb Docker 栈与本地工作区）；需按 PoC 脚本在宿主机运行。
- 没有自动 TLS 证书申请、监控告警与日志轮转；生产需自行补齐。
