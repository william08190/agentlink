# P2-did:web 多类型断言绑定 交付报告

> 日期：2026-12-16 · SDK 版本 **0.5.0** · 规范：SPEC v1 §12.5

## 1. 交付范围

在 P1 的 `did_binding`（原先仅支持 `did:key`）基础上，新增 **`did:web` 解析 + 多编码验证方法 + 信任锚**，
使身份文档可绑定到域名托管的 DID，而不是只绑定自包含的 `did:key`。断言结构与线格式**完全不变**，
仅扩展 `did` 的取值与验证路径。

| 能力 | 实现 |
| --- | --- |
| did:web URL 映射 | `did:web:<host>` → `https://<host>/.well-known/did.json`；`did:web:<host>:<path...>` → `https://<host>/<path...>/did.json`；端口 `%3A`；`#fragment` 不进 URL |
| 安全抓取 | 仅 HTTPS（系统 CA 校验）、仅同源 HTTPS 重定向（拒绝降级/跨源）、超时 5s、响应 ≤256KB、UTF-8 JSON 对象；拒绝路径穿越、userinfo、查询/片段注入、控制字符、非法百分号编码 |
| DID 文档解析 | `doc.id` 必须等于基址、拒绝 `deactivated`、拒绝重复 id；`controller`/`id` 必须在基址下 |
| 多类型验证方法 | `publicKeyMultibase`（`z` base58btc / `u` base64url，须为 Ed25519 multicodec `0xed01` + 32B）、`publicKeyJwk`（`OKP`/`Ed25519`，拒绝含私钥 `d`）、旧版 `publicKeyBase58`（32B 裸公钥） |
| 选键规则 | 存在 `assertionMethod` 时只认其授权（字符串引用或内嵌对象）；带 `#fragment` 精确选键（须被授权）；否则必须恰好 1 个 Ed25519 断言公钥，多个不同公钥 → ambiguous 拒绝；P-256/secp256k1/X25519 等被忽略或拒绝 |
| 信任锚 | `require_did_host_match=True` 要求 `did:web` 主机 == `agent_id` 域名（大小写归一、端口一致、`:443` 省略）；`DidWebResolver(allowed_domains=[...])` 精确/子域白名单，**抓取前**拒绝；可叠加 `expected_did` pin |
| 缓存 | `DidWebResolver` TTL 默认 300s，可配 `ttl=0` 关闭、`invalidate(did)`、`force_refresh=True`；返回深拷贝防缓存污染；`_fetch_lock` 避免并发重复抓取 |
| 错误处理 | 解析/抓取/选键/签名失败统一返回 `(False, 原因)`，链路层归为 `ERR_DID_ASSERTION_INVALID`；`did:aw` 明确报"暂不支持" |
| 链路透传 | `resolver` 与 `require_did_host_match` 贯通 `verify_did_binding → verify_document → verify_chain → build_proof → IdentityStore.verify/migrate → IdentityRegistry.publish/verify` |

新增/扩展公共 API（`agentlink/__init__.py` 导出）：

- `DidWebResolver(fetcher=None, *, ttl=300, timeout=5, max_bytes=262144, allowed_domains=None, clock=None)`
  - `resolve_document(did)` / `resolve_public_key(did)` / `invalidate(did)` / `clear()`
- `DidResolutionError`（`ValueError` 子类）
- `did_web_url(did)`、`resolve_did_public_key(did, *, resolver=None)`
- `ed25519_public_from_did_web_document(doc, did)`、`default_did_web_resolver()`
- 既有函数新增可选参数（向后兼容）：
  - `verify_did_binding(..., resolver=None, require_did_host_match=False)`
  - `verify_document / verify_chain / build_proof / IdentityStore.verify / migrate / IdentityRegistry.publish / verify` 同名透传
  - `build_did_binding(..., did="did:web:...")` 现在支持显式 web DID（会做语法校验）

## 2. 关键设计决策

- **线格式零变更**：`did_binding = {did, payload{agent_id, epoch, signing_key, did}, signature}`；
  `did` 为 `did:web:<host>[:path...][#fragment]` 时，签名仍由对应 Ed25519 私钥对规范化 payload 产生，
  验证方通过 DID 文档解析公钥。TypeScript 的 `DidBinding` 结构不变（仅补注释与 `did:web` 样例）。
- **`expected_did` 仍不可省**：`did:web` 只把"DID 持有者"从自包含密钥换成"域名 TLS 信任根"。
  若验证方不 pin `expected_did`，攻击者仍可用自己控制的域名构造自洽文档。
  建议生产同时使用 `expected_did`（或 `allowed_domains`）+ `require_did_host_match=True`。
- **宿主绑定可选而非默认**：`agent_id` 可能指向其他域名的 DID（跨域锚定是合法场景），
  默认不强制；需要"域名即身份根"时显式开启 `require_did_host_match`。
- **默认不信任任意域名的自动抓取**：默认解析器可按任意 `did:web` 主机发起 HTTPS 请求
  （存在 SSRF/隐私面），生产验证不可信身份时应注入带 `allowed_domains` 的 resolver，
  或离线场景注入 `fetcher` 读取本地镜像。
- **缓存边界**：TTL 内不会重新抓取，DID 文档轮换/撤销最长延迟一个 TTL（默认 300s）；
  高安全场景应缩短 TTL 或按请求 `force_refresh` / `invalidate`。
- **可控测试性**：`fetcher(url, timeout, max_bytes) -> bytes | str | dict` 可注入，
  离线测试零网络；`clock` 可注入验证 TTL。

## 3. 验证结果

| 检查项 | 结果 |
| --- | --- |
| 全量 pytest | **140 passed**（原 89 + 新增 `tests/test_did_web.py` 51 项，含 6 项真实 aWeb 集成） |
| 协议 schema 校验 `agentlink-protocol/validate.py` | **PASS** |
| TypeScript 严格编译（`tsc -p agentlink-protocol/types`，strict/noEmit） | **exit 0**（新增 `didWebBinding` 正例） |
| 真实 `did:web` 样本（HTTPS 默认抓取器） | `did:web:veramo.io#root-2`（legacy base58）与 `#root-3`（multibase）解析出**同一** Ed25519 公钥 `0843a6ae105018d847341c5585c0e5f99f78b610056efc90e270933a149abb02`；`#root-1`（secp256k1）被拒；`did:web:identity.foundation`（仅 P-256）被拒 |

新增测试覆盖点（`tests/test_did_web.py`，51 项）：

1. URL 推导向量与 17 类非法/注入 DID 拒绝（`..`、编码斜杠、userinfo、非法端口、非 ASCII 等），始终 `https://`；
2. `did:web` 绑定端到端（multibase `z`、`z`+base64url `u`、JWK OKP、legacy base58、`Ed25519VerificationKey2020`）；
3. 9 类非法密钥材料拒绝（错误 multicodec、非 32B、未知 multibase、X25519 JWK、带私钥 `d`、X25519 验证方法类型等）；
4. fragment 精确选键、歧义多键拒绝、错误私钥/未知 fragment 拒绝；
5. `assertionMethod` 引用/内嵌对象授权、非授权键拒绝、混合类型（P-256 + Ed25519）取唯一 Ed25519；
6. 文档结构异常（错误 id、deactivated、无/空/重复 verificationMethod、错误 controller、空/畸形 assertionMethod）；
7. 响应畸形（非 JSON、非对象、空、JSON 数组）与缓存不可变；
8. 字段篡改（agent_id / epoch / signing_key / did / signature）与错误文档公钥拒绝；
9. `IdentityStore` 的 `did:web` 建链 → 迁移（旧 epoch 断言重放失败、新断言成功）→ `IdentityRegistry` 发布/复核；
10. `require_did_host_match`（同域通过、异域拒绝、端口与大小写归一）、`allowed_domains` 白名单（抓取前拒绝）；
11. TTL 缓存过期、`invalidate`、`force_refresh`、`ttl=0`；
12. 抓取异常转 `DidResolutionError`、超限响应拒绝、默认抓取器拒绝 `http://` / `file://`；
13. `resolve_did_public_key` 分派、`did:aw` 明确不支持、`did:web` 语法在 `build_did_binding` 阶段即校验；
14. 真实 `veramo.io` 样本在线验证（离线自动 skip）。

## 4. 变更文件

- `agentlink-sdk/agentlink/did.py`：新增 did:web URL 推导、文档解析、安全抓取器、`DidWebResolver`、`resolve_did_public_key`；`build_did_binding` / `verify_did_binding` 扩展。
- `agentlink-sdk/agentlink/identity.py`：`verify_document / build_proof / verify_chain / IdentityStore / IdentityRegistry` 透传 `resolver` 与 `require_did_host_match`。
- `agentlink-sdk/agentlink/__init__.py`：导出新 API；版本 `0.5.0`。
- `agentlink-sdk/pyproject.toml`：版本 `0.5.0`。
- `agentlink-sdk/tests/test_did_web.py`：新增 51 项测试。
- `agentlink-protocol/SPEC-v1.md`：重写 §12.5（did:web URL/抓取约束/多编码选键/信任锚/缓存与透传）。
- `agentlink-protocol/types/protocol-v1.ts`、`protocol-v1.typecheck.ts`：`DidBinding` 注释与 `did:web` 正例。
- `agentlink-sdk/README.md`：版本、目录、did:web 用法与边界、测试计数与状态。

## 5. 已知边界与后续

- **`did:aw` 仍不支持**：需要 aWeb 账本/链上解析器（或 aWeb 自身的 DID 解析 API），未纳入本次。
- **`did:web` 信任根是 DNS + TLS + 系统 CA**：未做 DNSSEC、证书固定（pinning）或 HTTP 缓存校验字段（ETag）；
  域名被攻破/CA 误签时等同于 DID 私钥泄露（属 did:web 方法固有权衡）。
- **默认解析器可访问任意外部 HTTPS 主机**：验证不可信输入前应配置 `allowed_domains` 或离线镜像 fetcher；
  控制台 `tools/console.py` 目前仍用默认 resolver，如要完全离线需注入解析器/跳过网络。
- **缓存 TTL 窗口**：文档轮换/停用最多延迟一个 TTL 生效；生产建议更短 TTL 或强制刷新。
- **未做 DID 文档的 `alsoKnownAs`/服务端点解析**：仅使用验证方法做断言绑定。

P2 余下候选：控制台多用户鉴权；TypeScript 运行时 SDK；签名的导出验证包封装。
