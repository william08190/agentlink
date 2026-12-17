# P41 — deferred JSON 跨进程文件锁与 fail-closed 计数修复交付报告

日期：2026-12-17  
范围：给 deferred JSON 持久化加跨进程文件锁（fcntl flock），多进程共享同一 path 并发写不互相覆盖；修 fail-closed 延迟入队未计入 `degraded_alerts`。隔离实测并发入队/回放无丢失无重复。未动生产 8800/8791/桥接/三个 Hermes。

## 1. 交付内容

| 文件 | 作用 |
|---|---|
| `agentlink/alerting.py` | 新增 `_deferred_lock()`（stdlib `fcntl.flock` on `<path>.lock`，Windows 降级为进程内锁）、`_read_deferred_file` / `_write_deferred_file`、`_append_deferred`（锁内 read-modify-write）、`_claim_all_deferred`（锁内原子取走整队）、`_readd_deferred`（锁内合并回写）；`_replay_deferred`/`on_depth` 改用这些原子方法；fail-closed 延迟入队计入 `degraded_alerts` 并 `_incr_shared`。 |
| `tests/test_webhook_lock_degrade.py`（追加） | 共享 path 并发追加、fail-closed 延迟计数（新增 2 项，累计 13）。 |
| `tools/webhook_p41_smoke.py`（新增） | 两个 OS 进程并发写同一 deferred 文件 + 恢复回放实测。 |
| `reports/p41_deferred_filelock.json` / `.stdout.log` | 原始实测结果。 |

## 2. 机制

- **文件锁**：每次 deferred 文件的读/写/读-改-写都包在 `_deferred_lock()` 里，对 `<path>.lock` 取 `LOCK_EX`；写入仍用 mkstemp + `os.replace` 原子替换。因此多进程共享同一 path 时，追加不会互相覆盖（每个进程在锁内重新读取磁盘最新队列再追加）。
- **回放原子性**：`_claim_all_deferred` 在锁内取走整队并清空文件；回放失败的条目经 `_readd_deferred` 在锁内合并回写，避免回放中途另一进程的新入队被覆盖。
- **计数修复**：fail-closed 因 claim 故障而延迟告警时，除写入 deferred 队列外，也将 `degraded_alerts` +1 并计入共享计数（此前只有 fail-open 投递/持久化失败计入），结果标记 `degraded=True`。

## 3. 隔离实测结果

schema `agentlink-p41-v1`，`pass: true`：

| 场景 | 实测 |
|---|---|
| 跨进程并发追加 | 2 个 OS 进程各 8 条告警写同一 path（throttle_ms=1 避免窗口抑制）→ 文件持久化 16 条（warning 8 / critical 8）、16 个不同 event_id，两个进程均 8 次 degraded |
| 恢复回放无重复 | 新实例读回 16 条，持 Redis  healthy 回放：delivered=2（每 tier 首个，claim 去重），unique=2，无重复投递，剩余 14 条仍安全留在队列 |
| 整体 | `pass: true` |

原始结果：`reports/p41_deferred_filelock.json`、`reports/p41_deferred_filelock.stdout.log`。

## 4. 未覆盖 / 边界（如实）

- flock 在 Windows 无 `fcntl` 时降级为进程内锁（无跨进程保护）；本项目运行于 macOS/Linux，如实记录平台限制。
- 回放时 tier/window 去重会抑制同窗口内同 tier 的多条 deferred 告警（本次 16 条仅投递 2 条、其余保留队列），符合 P36 跨节点去重语义，但「全部投递」需等各自窗口到期再 drain。
- 文件锁只保护单个 path；不同 path 之间无协调（设计假设共享同一队列用一个 path）。
- 锁文件 `<path>.lock` 随队列文件保留；未做清理（无害，空文件）。
- TS parity 未做（服务端专属，见 P33 §1.2）；未接真实外部地址、未发真实通知、未发布/推 registry、未申请证书、架构未变。

## 5. 全量回归

| 项目 | 结果 |
|---|---|
| Python pytest | **243 passed, 3 skipped**（P40 后 241，+2） |
| TS `npm test` | 167 passed（P42 汇总） |
| TS `npm run typecheck` | strict exit 0 |
| 协议 `validate.py` | RESULT: PASS（P42 汇总） |
| 生产服务 | 8800 / 8791 原 PID 未变，桥接 / 三个 Hermes 未改动 |
