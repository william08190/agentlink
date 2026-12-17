# P28 — SQLite → PostgreSQL 迁移演练交付报告

日期：2026-12-17  
范围：隔离副本演练；未使用生产数据，未动生产 8800/8791/生产桥接/三个 Hermes，未对外发布。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `tools/migrate_sqlite_to_pg.py` | SQLite → PG 迁移与校验：7 张表、行数、规范化 SHA-256 校验和、事件 seq/setval 保留 |
| `tools/migration_drill.py` | 完整演练：临时 PG 容器 + 两个临时库、源库造数、备份/恢复、双路迁移、token 兼容、回滚 |
| `tests/test_migration.py` | 快照/校验和确定性单测 + 可选 live PG 校验 |
| `agentlink/multinode.py` | PG schema 与 SQLite 对齐（`capabilities`、`transport_address`、`public_key`、`detail`、`kind`、`metadata`、`joined_at`） |
| `reports/p28_migration.json` | 原始演练结果 |

## 2. 实测条件与步骤

1. 临时 `postgres:16-alpine` 容器（随机宿主端口），创建 `postgres` 与 `agentlink_restore_<suffix>` 两个临时库。
2. 临时 HTTP 网关（默认 SQLite 后端）注册 Alice/Bob、创建频道、发频道消息与私聊、写 `read` 回执。
3. 对源 SQLite DB 执行 `backup_restore.py backup` → `verify` → `restore` 到新路径。
4. 分别把源库与备份恢复库迁移到两个 PG 库，逐表比对行数与校验和。
5. 用**原始明文 token**访问 PG 后端网关，验证身份与数据可见性。
6. 用默认 SQLite 后端加载备份恢复库作为“回滚”，验证 token 与数据仍可用。

## 3. 实测结果

| 检查项 | 实测 |
|---|---|
| 备份 | PASS，counts：agents 2 / messages 2 / recipients 3 / receipts 3 / channels 1 / members 2 / events 12 |
| 备份 verify | PASS（manifest SHA-256 与表行数匹配） |
| 恢复到新路径 | PASS，行数一致 |
| 源库 → PG | `ok: true`，7 张表行数与 SHA-256 **全部一致** |
| 备份恢复库 → PG（第二库） | `ok: true`，7 张表行数与 SHA-256 **全部一致** |
| token 兼容 | PG 后端用原 token 认证：agents 200/2、inbox 200/2、频道历史 1，PASS |
| 回滚路径 | 默认 SQLite 后端加载恢复库：agents 200/2、inbox 200/2，PASS |
| 整体 | `pass: true` |

原始结果：`reports/p28_migration.json`、`reports/p28_migration.stdout.log`。

## 4. 关键实现点

- 迁移前用 `PostgresMessageStore.init_schema()` 建表，PG 表结构与 SQLite 对齐。
- 事件表显式插入原 `seq` 后用 `setval(pg_get_serial_sequence('events','seq'), max_seq, true)` 保持序号连续。
- JSON 字段（`capabilities`、`envelope`、`payload`、`metadata`）统一解析后再做 canonical JSON SHA-256，避免 SQLite 文本与 PG JSONB 表示差异造成假阳性。
- token 在两端都只存 SHA-256，因此原明文 token 可直接用于迁移后认证；演练中实跑验证。

## 5. 与目标的差距 / 未覆盖

- 只做全量离线迁移，未做增量/双写/在线 cutover 与并发写入一致性。
- 未迁移 `RealtimeHub` 瞬时 presence 或 Redis Streams 状态；迁移后事件历史来自 PG，实时状态需重新建立。
- 未覆盖密钥轮换、撤销 token、签名密钥/keystore 文件迁移；演练只验证 token_hash 兼容。
- 备份格式兼容仅验证 P22 的明文 tar.gz；未验证 GPG 加密归档直接迁移路径。
- schema 版本演进未形式化；新增字段时仍需人工对齐两端。
- TS parity 未做（按用户要求先 Python）。

## 6. 全量回归

- Python **207 passed, 3 skipped**；TS **160 passed**；typecheck exit 0；`validate.py` PASS。
- 生产服务与三个 Hermes 未改动。

## 7. 修复建议

- 增加 `--since` 增量迁移与切换期双写，降低停机窗口。
- 为 PG schema 加版本表与迁移脚本编号，避免手工对齐字段。
- 把校验和输出接入 CI：每次 schema 改动都跑 SQLite→PG 往返与 checksum 对比。
- 补充加密备份解密后迁移、keystore/身份链一起迁移的演练。
