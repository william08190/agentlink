# AgentLink `--ca-cert` 追加系统信任库边界说明

> 适用版本：`@agentlink/sdk` **v0.10.1 及以上**（TypeScript SDK）
> 关联实现：`agentlink-ts-sdk/src/did.ts`、`src/cli.ts`、`src/bundle.ts`、`src/collect.ts`
> 关联交付报告：`P11-build信任锚与TLS证书Pinning交付报告.md`、`P12-ca-cert追加系统信任库交付报告.md`
> 覆盖内容：`--ca-cert` 追加语义、`--tls-pin` / `spkiPins` 用法、自定义 fetcher 与 didResolver 用法、
> Node 版本边界、安全与迁移、操作排查
> 日期：2026-12-16

## 0. 一句话结论

`--ca-cert` / `ca` 是**在 Node 默认 CA 根集合上追加私有 CA**，不是替换系统信任库，也不关闭任何
TLS 校验；它只影响 did:web HTTPS 抓取的内置 fetcher，不改变 pin、信任锚、验证包格式与离线验证。
**注意**：追加语义意味着公共 CA 签发的该主机证书仍然会被信任——如果安全目标要求“只信任私有 CA”，
必须叠加 `--tls-pin` 或自定义 fetcher，单靠 `--ca-cert` 达不到排他效果（见 §5.2）。

## 1. 语义定义

| 机制 | 作用 | 是否替代默认信任根 | 生效位置 |
| --- | --- | --- | --- |
| `ca` / `--ca-cert` | 追加私有/内部 CA PEM 证书 | **否**（追加） | 内置 pinned HTTPS fetcher 的 `ca` 选项 |
| `spkiPins` / `--tls-pin` | 固定服务器**叶证书** SPKI SHA-256 | 否（叠加在 CA 链校验之后） | TLS 握手 `checkServerIdentity` 回调内 |
| 不传 `ca` 和 `spkiPins` | 走 `defaultDidWebFetcher`（全局 `fetch`） | — | 原有默认路径 |
| `allowedDomains` / `--allowed-domain` | 限制可解析的 did:web 主机域 | 与 TLS 无关 | 抓取前的域名白名单 |
| `expectedDids` / `requireDidHostMatch` | 限制身份链可绑定的 DID / 主机 | 与 TLS 无关 | 抓取前的 did:web 信任锚门禁 |
| 自定义 `fetcher` / `didResolver` | 完全自行控制抓取与 TLS | 由调用方自行实现 | 与 `spkiPins`/`ca` **互斥** |

有效 TLS 判定顺序（`rejectUnauthorized: true` 固定）：

1. 证书链校验：以「Node 默认 CA 根 + 追加的自定义 CA」为信任根集合；
2. 主机名校验：`tls.checkServerIdentity(hostname, cert)`；
3. 如配置了 `spkiPins`：叶证书 SPKI SHA-256 必须命中其一；
4. 以上全部通过才发出 HTTP 请求，随后才做状态码/重定向/大小与 JSON 校验。

## 2. 数据流与合并规则

```text
options.ca / --ca-cert 文件
        │  normalizeCaOption(): 非空 + 必须含 "-----BEGIN CERTIFICATE-----"
        ▼
systemCaCertificates(): Node 默认 CA 根（见 §3）
        │  mergeCaWithSystemRoots(): [默认根..., 自定义 PEM...]，按 trim() 去重
        ▼
effectiveCa: string[]
        │  传给 https.request({ ca: effectiveCa, rejectUnauthorized: true, ... })
        ▼
TLS 握手：CA 链校验 → checkServerIdentity → SPKI pins（如有）
        ▼
HTTP GET did:web 文档（同源重定向 ≤3、5s 超时、256KB 上限、仅 HTTPS）
```

实现细节：

- **输入形态**：
  - 库：`ca` 接受 `string`（PEM）、`Buffer`（按 UTF-8 读取 PEM 文本）、或 `string | Buffer` 数组；
  - CLI：`--ca-cert <file>` 可重复，逐个文件读取并校验，最后用换行拼接交给库；
  - 单个 PEM 文件可包含多张证书；也支持同一证书以 `string`/`Buffer`/重复参数出现，合并时去重。
- **校验**：每个自定义条目必须非空且包含 `-----BEGIN CERTIFICATE-----`；空字符串、空白、非 PEM
  内容、空数组一律拒绝。**CA 仅支持 PEM，不接受 DER 二进制**（库与 CLI 一致）。
- **合并**：默认 CA 根排在前、自定义 CA 排在后；以 `pem.trim()` 作为去重键（只做首尾空白归一，
  不做 X.509 规范化或指纹去重；同一证书不同换行/注释可能重复保留，语义上无影响）。
- **无 `ca` 时**：不传 `ca` 给 `https.request`（走 Node 默认信任库）；若同时配置了 `spkiPins`，
  仍使用内置 pinned HTTPS fetcher 做 pin 校验，CA 根仍是 Node 默认集合。
- **与自定义抓取器互斥**：`DidWebResolver({ fetcher, ca | spkiPins })` 与
  `buildVerificationBundle({ didResolver, ca | spkiPins })` 直接报错，避免“配置了 CA/pin 却被
  自定义实现忽略”的伪保护。
- **导出辅助**：`systemCaCertificates()` 返回 Node 默认 CA 根；`mergeCaWithSystemRoots(ca)` 返回
  合并后的 PEM 数组；`normalizeSpkiPins`/`tlsSpkiPin` 与 CA 独立。

## 3. Node 运行时边界（最关键）

### 3.1 Node ≥ 22.15（本仓库验证环境：v22.23.4）

`systemCaCertificates()` 调用 `tls.getCACertificates("default")`，其内容 = **Node 默认 TLS 客户端
实际使用的 CA 集合**，取决于运行时配置：

- 默认包含 bundled Mozilla CA 根（`tls.rootCertificates` 同一集合）；
- 启用 `--use-system-ca` 时额外包含操作系统信任库；
- 设置 `NODE_EXTRA_CA_CERTS` 时额外包含该文件加载的证书；
- 最终集合随 Node 启动选项（`--use-system-ca`、`--use-bundled-ca`、`--use-openssl-ca` 等）与
  编译/发行版配置变化，**不是固定不变的 Mozilla 列表**。

因此“未传 `ca`”和“传了 `ca`（合并）在默认根部分等价”。

### 3.2 Node < 22.15（无 `tls.getCACertificates`）

- 代码使用命名空间导入 + 运行时 `typeof` 检测，模块可正常加载，不因缺少命名导出而报错；
- 回退为 `tls.rootCertificates`（Node 内置 bundled 根）；
- **回退路径不包含系统信任库与 `NODE_EXTRA_CA_CERTS`**：此时追加 `ca` 只能保证“bundled 根 +
  自定义 CA”，依赖系统安装的私有根或 `NODE_EXTRA_CA_CERTS` 的场景需升级 Node 或显式传 `--ca-cert`。

### 3.3 未覆盖项

- 不做 DNSSEC 验证，不做 OCSP/CRL 在线吊销检查；
- 不读取系统专有信任库格式（如 macOS Keychain 导出），完全以 Node 提供的默认集合为准；
- 不提供跳过证书校验（`rejectUnauthorized: false`）或 `insecure` 选项；
- pin 仅叶证书 SPKI：不支持中间/根证书 pin、不支持整证书 hash pin；多 pin 可并存用于轮换，
  但不自动更新。

## 4. CLI 与 API 行为边界

### 4.1 命令与选项

| 命令 | `--ca-cert` 是否生效 | 说明 |
| --- | --- | --- |
| `agentlink-verify build` | 是 | 为 did:web 快照抓取构造带合并 CA 的 resolver |
| `agentlink-verify collect` | 是 | 透传给 `buildVerificationBundle` 的快照抓取 |
| `agentlink-verify verify --live-resolve`（或带 `--allowed-domain`） | 是 | 在线复核 did:web 时使用；纯离线快照验证不触网，选项不参与 |
| `agentlink-verify verify`（离线） | 否（被忽略） | 离线只用包内 `did_documents` 快照，不会使用 `--ca-cert`/`--tls-pin` |
| `agentlink-verify pin --cert` | 不适用 | 仅读取 PEM/DER 证书并输出 `sha256/<base64>` SPKI pin |

`--ca-cert` 只能追加信任根，**不能**指定“仅信任此 CA”；需要排他信任时使用 §5.2 的组合。

### 4.2 退出码与错误文案

| 场景 | 行为 / 退出码 | 错误特征 |
| --- | --- | --- |
| `--ca-cert` 文件不存在/不可读 | CLI 用法错误，`2` | `error: cannot read --ca-cert <path>: ...` |
| `--ca-cert` 内容非 PEM（无证书标记） | CLI 用法错误，`2` | `error: --ca-cert <path> does not contain a PEM certificate` |
| 库 `ca` 为空/非 PEM | 构造期抛 `DidResolutionError` | `ca must be a non-empty PEM certificate string, Buffer or array` |
| `fetcher` + `ca`/`spkiPins` | 抛 `DidResolutionError` | `spkiPins/ca require the built-in HTTPS fetcher; a custom fetcher must enforce its own TLS policy` |
| `didResolver` + `ca`/`spkiPins` | build 抛错 | `spkiPins/ca require the built-in HTTPS did:web fetcher` / `a custom didResolver must enforce its own TLS policy` |
| 证书链不信任（自签证书未配 `--ca-cert`） | 抓取失败 → build/collect `1`；verify `live-resolve` 生成 `did_resolve` FAIL 报告 | `did:web fetch failed: ...`（如 `self-signed certificate`、`unable to get local issuer certificate`、`unable to verify the first certificate`，随 OpenSSL 版本） |
| 主机名不匹配 | 同上 | `did:web fetch failed: ...`（`Hostname/IP does not match certificate's altnames`） |
| `--tls-pin` 不匹配 | 握手失败；本地测试确认服务器收到 0 个 HTTP 请求 | `did:web fetch failed: TLS SPKI pin mismatch for <host>` |
| 非法 `--tls-pin` | CLI 用法错误，`2` | `invalid TLS SPKI pin` / `spkiPins must not be empty` |
| 非法 `--allowed-domain` | CLI 用法错误，`2` | `invalid allowed domain` |

库调用方：`DidWebResolver` / `buildVerificationBundle` / `autoCollectVerificationBundle` 中 TLS
与网络错误统一表现为 `DidResolutionError`（或 collect 的聚合失败），CLI 对应 `1`/`2` 如上。

### 4.3 与其它边界的关系

- **信任锚**：`--ca-cert` 只解决 TLS 层信任，不替代 did:web 信任锚门禁；`build`/`collect` 仍默认
  要求每条 did:web 断言被 `--expected-did` / `--allowed-domain` / `--require-did-host-match`
  覆盖，否则在抓取前失败（`DidWebTrustAnchorError`，加 `--allow-unanchored-did-web` 显式放行）。
  两者命名相近但语义不同：`--allowed-domain` 是 did:web 主机域白名单（网络层前），`--ca-cert`
  是 TLS 信任根追加（握手层）；只配 `--ca-cert` 不会让未锚定的 did:web 链条通过信任锚门禁。
- **验证包策略**：信任锚、`ca`、`spkiPins` 都是**采集/抓取侧**配置，不写入 `verification_policy`；
  验包方仍需带外 pin `expectedDids`/域名，离线 `verifyBundle` 不使用 `--ca-cert`。
- **pin 与 CA 的关系**：pin 不是 CA 的替代品；“只信任私有 CA”不能通过追加 CA 实现，因为追加后
  公共 CA 仍可为首发域名签发证书（见 §5.2）。
- **文件来源**：CLI 仅读取 `--ca-cert` 指定路径，不检查文件权限/属主；生产环境应保证 CA 文件
  可读但不可被低权限用户篡改（建议 root/服务账号可写、`0644` 或更严格）。

### 4.4 `--tls-pin` / `spkiPins` 用法

**定位**：固定服务器**叶证书**的 SubjectPublicKeyInfo（SPKI）SHA-256，叠加在 CA 链校验与主机名校验
之后。pin 不替代 CA 校验（不配 `--ca-cert` 时仍要求证书链受 Node 默认根信任），也不固定中间/根证书。

**计算 pin**：

```bash
# 方式一（推荐）：SDK CLI 直接算，输出规范化 sha256/<base64>
agentlink-verify pin --cert server-leaf.pem

# 方式二：openssl 一行命令（输出格式与 pin 输出一致）
openssl x509 -in server-leaf.pem -pubkey -noout \
  | openssl pkey -pubin -outform DER \
  | openssl dgst -sha256 -binary | openssl base64 \
  | sed 's/^/sha256\//'

# 方式三：库内计算（PEM 字符串或 DER Buffer 均可）
# tlsSpkiPin(certPemOrDer)
```

注意：应从**服务器实际提供的叶证书**（或私有 CA 签发的服务器证书文件）计算；用 CA 证书本身算出的
pin 不会匹配叶证书。`pin --cert` 读取文件字节传给 `tlsSpkiPin`，PEM / DER 均可；缺 `--cert`、
文件不可读或非证书内容退出码 `2`。

**支持格式**（`normalizeSpkiPins` 校验并归一为 `sha256/<base64>`）：

| 输入写法 | 示例 | 归一结果 |
| --- | --- | --- |
| `sha256/<base64>`（带/不带尾 `=` 的 43 字符也可） | `sha256/8/wt3O...=` | `sha256/8/wt3O...=` |
| 64 位十六进制 | `f3ff...`（64 hex） | 同上 base64 形式 |
| `sha256:<hex>` 或 `sha256/<hex>` | `sha256:f3ff...` | 同上 base64 形式 |

空数组、空字符串、长度/字符不合法的 pin 在 CLI 为用法错误（退出码 `2`，`invalid TLS SPKI pin` /
`spkiPins must not be empty`），在库为构造期 `DidResolutionError`。

**多 pin 与轮换**：`--tls-pin` 可重复，`spkiPins` 传数组；判定为 **OR**（任一命中即通过），归一后去重。

```bash
# 轮换步骤：新证书上线前同时配置 old + new pin
agentlink-verify build --chain chain.json --keystore ks.json \
    --allowed-domain example.internal --ca-cert private-ca.pem \
    --tls-pin "sha256/<old-pin>" --tls-pin "sha256/<new-pin>" \
    -o bundle.json
# 证书切换并确认后，去掉 old-pin；两者都移除前务必确认服务端已换证书
```

**生效范围**（与 `--ca-cert` 相同）：

| 入口 | 是否生效 |
| --- | --- |
| `build` / `collect`（did:web 快照抓取） | 是 |
| `verify --live-resolve`（或给了 `--allowed-domain`） | 是 |
| `verify` 离线（只用包内快照） | 否 |
| 自定义 `didResolver` + `spkiPins`/`--tls-pin` | 报错（互斥）；自定义 `fetcher` 只能用自身逻辑做 pin，或见 §4.5 包装 `createPinnedDidWebFetcher` |

```ts
import { DidWebResolver, buildVerificationBundle } from "@agentlink/sdk";

const resolver = new DidWebResolver({
  allowedDomains: ["example.internal"],
  ca: pemString,               // 追加到默认 CA 根（可省略）
  spkiPins: [pin, nextPin],    // 叶证书 SPKI；任一命中即通过
});

const bundle = await buildVerificationBundle(chain, {
  keystore,
  allowedDomains: ["example.internal"],
  ca: pemString,
  spkiPins: [pin],
});
```

**行为与失败语义**：

- 判定顺序：证书链（CA 根 + 追加 `ca`）→ 主机名 `tls.checkServerIdentity` → 叶 SPKI pin 命中 →
  才发出 HTTP 请求；pin 不匹配在 TLS 握手中失败，**不会发出 HTTP 请求**（本地实测服务器请求数 0）；
- 错误：`DidResolutionError`，文案包含
  `did:web fetch failed: TLS SPKI pin mismatch for <host> (got sha256/..., expected sha256/... or ...)`；
  CLI build/collect 退出码 `1`，verify `--live-resolve` 生成 `did_resolve` FAIL 报告（退出 `1`）；
- 主机名不匹配、证书链不受信任时在 pin 校验之前失败；pin 正确也不能绕过主机名校验；
- pin 仅覆盖叶证书公钥；中间证书/根证书轮换、服务器换证书但保留同一密钥时 pin 仍匹配；
  更换服务器密钥后必须更新 pin。

### 4.5 自定义 fetcher 与 didResolver 用法

有两个不同层次的扩展点，适用场景与信任假设不同：

| 扩展点 | 注入位置 | 接管内容 | AgentLink 仍负责 | 与 `ca`/`spkiPins` 同时使用 |
| --- | --- | --- | --- | --- |
| 自定义 `fetcher`（`DidWebFetcher`） | `new DidWebResolver({ fetcher })` | 给定 URL 的完整抓取与 TLS（含证书校验、重定向、超时、大小、pin/CA 策略） | `allowedDomains` 预检查、TTL 缓存、返回体 JSON 解析/对象克隆、部分大小上限检查、错误归一 | 禁止（构造期 `DidResolutionError`） |
| 自定义 `didResolver`（`DidSnapshotSource`） | `buildVerificationBundle` / `autoCollectVerificationBundle` 的 `didResolver` | 直接提供 did:web DID 文档（不触网） | did:web 信任锚门禁、将文档封装为带 sha256 的快照、`verifyBundle` 校验快照与身份链 | 禁止（build 抛错） |

#### 4.5.1 自定义 fetcher

接口：

```ts
type DidWebFetcher = (
  url: string,          // 已由 didWebUrl(did) 推导好的最终 HTTPS URL
  timeoutMs: number,    // resolver.timeoutMs（默认 5000）
  maxBytes: number,     // resolver.maxBytes（默认 262144）
) => Promise<unknown> | unknown;
```

- **返回值**：`Buffer`/`Uint8Array`、`ArrayBuffer`、JSON 字符串或已解析的普通对象；resolver 会对其
  做 JSON 解析/克隆。返回 `Uint8Array`/`ArrayBuffer` 时 resolver 会拒绝超过 `maxBytes` 的响应；
  返回字符串时不做该上限检查（自定义实现应自行限制）。
- **必须自行保证**（resolver 不会替自定义 fetcher 做）：仅 HTTPS、TLS 证书链校验与主机名校验、
  同源重定向限制、超时、响应大小上限、自定义 CA/pin/mTLS 策略。任何抛出都会以
  `did:web fetch failed: ...` 暴露（若抛 `DidResolutionError` 则原样上抛）。
- **仍受 resolver 约束**：`allowedDomains` 在调用 fetcher 前检查；TTL 缓存/`invalidate`/`clear`/
  `forceRefresh` 照常生效；`new DidWebResolver({ fetcher, ca | spkiPins })` 会直接报错。
- **典型用途**：只信任私有 CA（不使用系统根集合）、mTLS 客户端证书、特殊 pin 策略、代理、测试桩。

**用法 A：包装内置 pinned fetcher**（保留内置 CA 追加 + pin 逻辑，用于在构造 resolver 前自定义组合）：

```ts
import { DidWebResolver, createPinnedDidWebFetcher } from "@agentlink/sdk";

const fetcher = createPinnedDidWebFetcher({
  ca: pemString,             // 追加默认根
  spkiPins: [pin],           // 叶 SPKI 固定
});
const resolver = new DidWebResolver({
  fetcher,                   // 只传 fetcher，不要再传 ca/spkiPins（否则报错）
  allowedDomains: ["example.internal"],
});
```

**用法 B：完全自定义（例如“只信任私有 CA，不接受公共 CA”）**——这是 `--ca-cert` 追加语义做不到的
排他信任场景。自行用 `node:https` 等实现（示意，需按自身策略补齐同源重定向等）：

```ts
import { request as httpsRequest } from "node:https";
import { DidWebResolver, DidResolutionError, type DidWebFetcher } from "@agentlink/sdk";

const fetcher: DidWebFetcher = (url, timeoutMs, maxBytes) =>
  new Promise((resolve, reject) => {
    const u = new URL(url);
    if (u.protocol !== "https:") {
      reject(new DidResolutionError("did:web resolution requires an https URL"));
      return;
    }
    const req = httpsRequest({
      hostname: u.hostname,
      port: u.port || 443,
      path: `${u.pathname}${u.search}`,
      method: "GET",
      agent: false,
      ca: [privateCaPem],              // 仅信任私有 CA：替换为独立列表，不与系统根合并
      rejectUnauthorized: true,        // 不传 checkServerIdentity 时 Node 使用默认主机名校验
      signal: AbortSignal.timeout(timeoutMs),
    }, (res) => {
      if (res.statusCode !== 200) {
        res.resume();
        reject(new DidResolutionError(`did:web fetch returned HTTP ${res.statusCode}`));
        return;
      }
      const chunks: Buffer[] = [];
      let total = 0;
      res.on("data", (chunk: Buffer) => {
        total += chunk.length;
        if (total > maxBytes) {
          res.destroy();
          req.destroy();
          reject(new DidResolutionError("DID document exceeds size limit"));
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => resolve(Buffer.concat(chunks)));
      res.on("error", reject);
    });
    req.on("error", (error) => reject(
      new DidResolutionError(`did:web fetch failed: ${error.message}`)));
    req.end();
  });

const resolver = new DidWebResolver({
  fetcher,                       // 不再传 ca/spkiPins
  allowedDomains: ["example.internal"],
});
const doc = await resolver.resolveDocument("did:web:example.internal");
```

注意：示例依赖 Node `https.request` 默认的主机名校验（`tls.checkServerIdentity`）；如果要自定义
`checkServerIdentity` 追加 SPKI pin 校验，**必须先调用 `tls.checkServerIdentity(host, cert)`** 并返回其
错误（若存在），否则会关闭主机名校验。示例未实现同源重定向、响应 `content-length` 预检等，生产使用
应补齐或复用 `createPinnedDidWebFetcher` 的内部实现。

#### 4.5.2 自定义 didResolver

接口：

```ts
interface DidSnapshotSource {
  resolveDocument(did: string): Promise<Record<string, unknown>> | Record<string, unknown>;
}
```

- **接管范围**：对采集链中所有 did:web 断言以及 `expectedDids` 里的 did:web DID（base，去 `#fragment`），
  build 调用 `resolveDocument(did)` 获取文档对象；不再使用内置 HTTP/TLS fetcher，`ca`/`spkiPins`
  **不可同时传入**（build 直接报错 `spkiPins/ca require the built-in HTTPS did:web fetcher`）。
- **AgentLink 仍会做**：抓取前的 did:web 信任锚门禁（`expectedDids` / `allowedDomains` /
  `requireDidHostMatch`，除非 `requireDidWebTrust:false` 或 `--allow-unanchored-did-web`）；
  把返回文档封装成 bundle 的 `did_documents` 快照（`did`、推导的 `url`、`sha256`、`document`）；
  `collect` 的签前链验证与最终 `verifyBundle` 都会校验快照完整性 / DID 断言。
- **信任责任**：自定义 resolver 完全绕过网络与 TLS 校验，必须只返回可信来源的文档（例如预置
  离线包、内部目录、HSM/账本读取）；返回对象须为正确的 DID 文档（`id` 与 did 匹配等仍会在
  `verifyBundle` 被检查）。CLI 不提供该选项，仅库 API 可用。
- **缓存/TTL**：由自定义 resolver 自行负责；build 对同一次构建内相同 DID 只调用一次（按收集到的
  set 遍历）。`autoCollectVerificationBundle({ didResolver })` 同样把它透传给 build（信任锚门禁与
  签前链验证照常执行）。

```ts
import { buildVerificationBundle } from "@agentlink/sdk";

const localDocs: Record<string, Record<string, unknown>> = {
  "did:web:example.internal": preloadedDidDocument,
};
const didResolver = {
  resolveDocument(did: string): Record<string, unknown> {
    const doc = localDocs[did];
    if (!doc) {
      throw new Error(`no local DID document for ${did}`);
    }
    return doc;
  },
};

const bundle = await buildVerificationBundle(chain, {
  keystore,
  didResolver,
  allowedDomains: ["example.internal"], // 信任锚仍必需
  // 不要传 ca / spkiPins
});
```

#### 4.5.3 方案选择速查

| 需求 | 推荐方案 | 关键约束 |
| --- | --- | --- |
| 私有 CA + 继续信任公共 CA | `--ca-cert` | 追加语义；不排他 |
| 固定服务器密钥（防 CA 误签/换证书） | `--tls-pin` / `spkiPins` | 仅叶 SPKI；需人工轮换 |
| 私有 CA 且只信任该 CA | 自定义 `fetcher`（如用法 B） | 与 `ca`/`spkiPins` 互斥；自管全部 TLS |
| 私有 CA + 固定密钥（常用生产组合） | `--ca-cert` + `--tls-pin` | 推荐；链与叶密钥双重固定 |
| 完全离线 / 预置 DID 文档 | 自定义 `didResolver` | 不触网；信任责任在调用方；仍过信任锚门禁 |
| 离线验证验证包 | 直接 `verifyBundle` | 只用包内快照；TLS 参数不生效 |

## 5. 安全边界清单

### 5.1 设计保证

- `rejectUnauthorized: true` 固定，无任何关闭证书校验的开关；
- 自定义 CA 是**追加**到默认根，不会意外屏蔽公共站点；同时不会降低原有校验强度；
- 手工 `fetcher`/`didResolver` 与 TLS 选项互斥，避免静默绕过；
- 错误在解析/构造/握手阶段失败关闭，pin 失败不会发出 HTTP 请求；
- 默认路径未配置 `ca`/`spkiPins` 时行为与旧版一致。

### 5.2 不保证 / 需要调用方自行处理的威胁

1. **公共 CA 仍然可信**：追加语义下，`--ca-cert` 不能限制“只接受私有 CA 签发”。若威胁模型要求
   排他信任（例如防止公共 CA 误签或企业内部策略），需以下之一：
   - 使用 `--tls-pin`/`spkiPins` 固定叶证书 SPKI（pin 与 `--ca-cert` 可同时使用）；
   - 使用自定义 `fetcher`/`didResolver` 自行实现仅私有 CA 的校验（此时不得再传 `ca`/`spkiPins`）；
   - 接受“公共 CA + 域名校验 + did:web 信任锚（`expectedDids`/`allowedDomains`/host match）”的
     组合，并理解其信任假设。
2. **CA 文件可信性**：任何加入信任根集合的证书都被视为可信；应只配置受控的私有 CA PEM，并保护
   文件完整性。错误/恶意的 CA 会导致对应签发链被信任。
3. **无吊销检查**：不检查 OCSP/CRL；证书在有效期内（即使已吊销）仍可能通过校验；应结合短有效期
   与 pin 降低风险。
4. **pin 范围**：仅叶证书 SPKI SHA-256，且需人工轮换；不固定中间/根证书，不自动学习新 pin。
5. **旧 Node 回退**：< 22.15 时默认根仅 bundled，不包含系统信任库和 `NODE_EXTRA_CA_CERTS`，
   部署前需确认运行时版本或显式传入所有必要 CA。
6. **无 DNSSEC**：did:web 信任根仍依赖 DNS + PKI；DNS 劫持防护不在本机制范围内。
7. **非内置 fetcher 不受管**：自定义抓取器自行负责 TLS 策略；AgentLink 不会替它校验 `ca`/pin。

## 6. 版本变更与迁移影响（v0.10.0 → v0.10.1）

| 版本 | `ca` / `--ca-cert` 行为 | 影响 |
| --- | --- | --- |
| v0.10.0（历史） | 直接作为 `https.request` 的 `ca`，**替换**系统默认信任库 | 配了私有 CA 后，公共 CA 签发的其他 did:web 主机将验证失败 |
| v0.10.1（当前） | 与 `systemCaCertificates()` 合并后作为 `ca`，**追加** | 公共 did:web 与私有 did:web 可同时验证；依赖“替换以排他信任私有 CA”的部署不再具有排他性，需改用 pin 或自定义 fetcher（§5.2） |

迁移检查：

- 若 v0.10.0 时期因 `--ca-cert` 替换而“恰好只信任私有 CA”，升级后应增加 `--tls-pin`（或自定义
  fetcher）以恢复排他性；
- 若此前为避免影响公共站点而不敢配 `--ca-cert`，v0.10.1 起可安全追加私有 CA；
- 验证包线格式、错误码、CLI 退出码约定与已有配置无其他变化。

## 7. 操作与排查速查

```bash
# 1) 计算私有 CA 签发的服务器叶证书 SPKI pin（推荐与 --ca-cert 叠加使用）
agentlink-verify pin --cert server-leaf.pem

# 2) 构建：追加私有 CA（不替换系统信任）+ 可选 SPKI pin
agentlink-verify build --chain chain.json --keystore ks.json \
    --allowed-domain example.internal --ca-cert private-ca.pem \
    --tls-pin "sha256/..." -o bundle.json

# 3) collect 自动采集（同样支持 --ca-cert / --tls-pin）
agentlink-verify collect --keystore ks.json --identity id.json \
    --allowed-domain example.internal --ca-cert private-ca.pem -o bundle.json

# 4) 在线复核 did:web（离线 verify 不使用 --ca-cert）
agentlink-verify verify bundle.json --live-resolve \
    --allowed-domain example.internal --ca-cert private-ca.pem
```

```ts
import {
  DidWebResolver, createPinnedDidWebFetcher, mergeCaWithSystemRoots,
  systemCaCertificates, tlsSpkiPin,
} from "@agentlink/sdk";

const defaults = systemCaCertificates();          // Node 默认根（随运行时配置）
const merged = mergeCaWithSystemRoots(pemString); // 默认根 + 自定义 CA，trim 去重
const resolver = new DidWebResolver({
  allowedDomains: ["example.internal"],
  ca: pemString,                                  // 追加，不替换
  spkiPins: ["sha256/<base64>"],                  // 可选：叠加叶证书固定
  timeoutMs: 5000,
});
```

| 症状 | 可能原因 | 处理 |
| --- | --- | --- |
| 配了 `--ca-cert` 后公共 did:web 仍能访问，但想“只信任私有 CA” | 追加语义保留公共根 | 加 `--tls-pin` 或自定义 fetcher（§5.2） |
| 公共 did:web 反而验证失败 | 运行的是旧版/自定义 fetcher，或证书本身不受默认根信任 | 确认 v0.10.1；检查 `systemCaCertificates()` 内容与运行时版本/启动选项 |
| `--ca-cert <file> does not contain a PEM certificate` | 文件是 DER、空文件或不是证书 | 转为 PEM（`openssl x509 -in cert.der -inform DER -out cert.pem`） |
| 私有 CA 链校验失败 | 证书链不完整（缺中间 CA）或主机名/SAN 不匹配 | 把中间 CA 加入同一 PEM 或追加 `--ca-cert`；核对 SAN |
| 旧 Node 上 `NODE_EXTRA_CA_CERTS` 不生效 | Node < 22.15 回退仅 bundled 根 | 升级 Node 或显式传入 `--ca-cert` |
| 配了 `ca` 但错误信息称 custom fetcher | 同时注入了自定义 `fetcher`/`didResolver` | 二者互斥，选其一 |
| 错误 pin 时没有任何 HTTP 请求到达服务器 | 预期行为：握手期已失败 | 检查 pin 与叶证书 SPKI 是否匹配 |

### 7.1 `--tls-pin` 快查

```bash
PIN="$(agentlink-verify pin --cert server-leaf.pem)"      # sha256/<base64>
# 或 openssl：
# openssl x509 -in server-leaf.pem -pubkey -noout | openssl pkey -pubin -outform DER \
#   | openssl dgst -sha256 -binary | openssl base64 | sed 's/^/sha256\//'

agentlink-verify build --chain chain.json --keystore ks.json \
    --allowed-domain example.internal --ca-cert private-ca.pem \
    --tls-pin "$PIN" --tls-pin "sha256/<next-pin>" -o bundle.json
agentlink-verify verify bundle.json --live-resolve --allowed-domain example.internal \
    --ca-cert private-ca.pem --tls-pin "$PIN"
```

```ts
import { DidWebResolver } from "@agentlink/sdk";
const resolver = new DidWebResolver({
  allowedDomains: ["example.internal"],
  ca: pemString,               // 追加默认根
  spkiPins: [pin, nextPin],    // 任一命中；仅叶证书 SPKI
});
```

### 7.2 自定义 fetcher / didResolver 快查

```ts
import {
  DidWebResolver, buildVerificationBundle, createPinnedDidWebFetcher,
  type DidWebFetcher,
} from "@agentlink/sdk";

// (a) 复用内置 pinned fetcher 作为自定义 fetcher（不要再传 resolver 的 ca/spkiPins）
const wrapped = new DidWebResolver({
  fetcher: createPinnedDidWebFetcher({ ca: pemString, spkiPins: [pin] }),
  allowedDomains: ["example.internal"],
});

// (b) 完全自定义 TLS（例如只信任私有 CA，不合并系统根）：实现 DidWebFetcher
const privateOnly: DidWebFetcher = async (url, timeoutMs, maxBytes) => {
  // 必须自行实现：HTTPS-only、链/主机名校验（可只用私有 CA）、重定向、超时、大小上限、pin
  // 返回值：Buffer / Uint8Array / ArrayBuffer / JSON string / 普通对象
  throw new Error("implement your TLS policy");
};
const custom = new DidWebResolver({ fetcher: privateOnly, allowedDomains: ["example.internal"] });

// (c) 离线 did 文档源：不触网，仍过信任锚门禁与快照校验
const bundle = await buildVerificationBundle(chain, {
  keystore,
  didResolver: { resolveDocument: (did) => preloadedDocs[did] },
  allowedDomains: ["example.internal"],
});
```

## 8. 代码位置与测试证据

| 项 | 位置 |
| --- | --- |
| CA 校验/合并/默认根读取 | `agentlink-ts-sdk/src/did.ts`：`normalizeCaOption`、`systemCaCertificates`、`mergeCaWithSystemRoots`、`createPinnedDidWebFetcher`、`pinnedHttpsFetch` |
| SPKI pin 计算/校验 | `agentlink-ts-sdk/src/did.ts`：`tlsSpkiPin`、`normalizeSpkiPins`、`checkServerIdentity` 内 pin 比对 |
| CLI 参数与工具 | `agentlink-ts-sdk/src/cli.ts`：`parseTlsOptions`、`runBuild`、`runCollect`、`runVerify`、`runPin` |
| 自定义扩展点 | `src/did.ts`：`DidWebFetcher` 类型与 `DidWebResolver({fetcher})`；`src/bundle.ts`：`DidSnapshotSource` 与 `buildVerificationBundle({didResolver})`；`src/collect.ts`：`AutoCollectOptions.didResolver`（均与 `ca`/`spkiPins` 互斥） |
| 导出 | `agentlink-ts-sdk/src/index.ts` |
| 测试 | `agentlink-ts-sdk/tests/trust-tls.test.ts`（6 项，含本地真实 HTTPS 握手）；夹具 `tests/fixtures/localhost-cert.json` 仅测试用途 |
| 验收记录 | `agentlink-sdk/P11-build信任锚与TLS证书Pinning交付报告.md`、`P12-ca-cert追加系统信任库交付报告.md` |

最近一次回归（2026-12-16，v0.10.1）：`npm test` **146 passed / 0 failed**（`trust-tls.test.ts` 6 项：
pin 辅助与校验、CA 追加默认根、build 信任锚门禁、本地 HTTPS pin/CA/重定向/大小上限、collect 透传
pins/CA、CLI 信任锚与 `--tls-pin`/`--ca-cert`/`pin --cert`）；`npm run typecheck` strict exit 0；
Python 回归 166 passed；`agentlink-protocol/validate.py` PASS。

其中 CA 追加的断言包括：`mergeCaWithSystemRoots(CERT.cert)` 长度 = 去重后默认根数量 + 1；**每一个
默认根均保留**；自定义证书存在；`Buffer`/数组/重复输入结果一致；空、非 PEM、含坏条目的数组全部
被拒绝；CLI 对内容非 PEM 的 `--ca-cert` 文件返回退出码 `2`。

`--tls-pin` 相关断言：`tlsSpkiPin` 对 PEM 字符串 / DER / PEM Buffer 得出一致 pin；
`normalizeSpkiPins` 接受并归一 `sha256/<base64>`、hex、`sha256:<hex>`、无尾 `=` 形式，拒绝空/非法；
构造期拒绝 `fetcher + spkiPins`、空 pin 列表；本地 HTTPS 真实握手验证错误 pin 时
`/SPKI pin mismatch/` 且服务器收到 **0 个 HTTP 请求**、正确 pin 可完成构建与 `verifyBundle`；
CLI `pin --cert` 输出与夹具 pin 完全一致，非法 `--tls-pin` / `pin` 缺参/坏证书均退出 `2`。
自定义 `fetcher`/`didResolver` 的互斥与信任锚校验由 build 单测覆盖（`didResolver+spkiPins` 报错且
resolver 调用 0 次；未锚定 did:web 抛 `DidWebTrustAnchorError` 前 resolver 调用 0 次）。
