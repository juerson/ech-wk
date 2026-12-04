# ech-workers-rs

ech-wk 客户端的 **Rust 版核心**：本地 SOCKS5/HTTP 代理，经 WebSocket + ECH
连接 Cloudflare Worker。与 Go 版 `client-core` 行为对齐，GUI 端
（client-gui-cs / client-gui-go / client-gui-py）**不改任何代码**即可切换使用。

## 切换核心

构建产物是单个 `ech-workers.exe`（与 Go 版核心同名）：

```bash
cargo build --release
# 产物: target/release/ech-workers.exe
```

从零复现构建环境（新电脑/系统重装）的完整工具链清单与故障排查见
**[BUILD-TOOLCHAIN.md](BUILD-TOOLCHAIN.md)**。

- 把它放到 GUI 可执行文件同目录即可（client-gui-cs 按
  `core.exe → cli.exe → ech-workers.exe` 顺序查找，第一个存在的生效）；
- 想保留 Go 版核心时，把其中一个改名即可（如 Go 版改 `core.exe`、Rust 版用
  `ech-workers.exe`）；
- GUI 端 CLI 传参接口完全兼容，无需改动。

## CLI 参数（与 Go 版 client-core 完全一致）

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-l` | `127.0.0.1:30000` | 代理监听地址（支持 SOCKS5 和 HTTP） |
| `-f` | （必填） | 服务端地址 `x.x.workers.dev:443` |
| `-ip` | 空 | 优选 IP 池：字面 IP / CIDR 段 / 域名（逗号分隔，随机竞速） |
| `-token` | 空 | 身份验证令牌（Sec-WebSocket-Protocol） |
| `-dns` | `https://223.5.5.5/dns-query` | ECH 查询 DoH（建议字面 IP） |
| `-ech` | `cloudflare-ech.com` | ECH 查询域名 |
| `-use-ech` | false | 启用 ECH（**实验性**，见下文「ECH 生态现状」；失败自动降级普通 TLS） |
| `-routing` | `rule` | `rule` / `global` / `none`；`bypass_cn` 等价 `rule` |
| `-rule-config` | `rules.yaml` | 分流规则文件（相对 exe 目录） |
| `-direct-dns` | `https://223.5.5.5/dns-query` | 直连域名解析 DoH |
| `-classify-dns` | `https://dns.google/dns-query` | 分类判定/UDP 中继 DoH（经隧道出口侧解析） |
| `-fallback-system` | false | DoH 失败回退系统 DNS（有泄漏，默认关闭） |
| `-ws-pool` | 2 | WS 预建池大小（0=禁用，仅 Worker 部署启用） |
| `-log-level` | `info` | `error/warn/info/debug`（也可用 `ECH_LOG_LEVEL`） |
| `-server-mode` | `auto` | `auto/worker/do`（也可用 `ECH_SERVER_MODE`） |

CLI 参数缺省时自动读取 GUI 的 `config.json`（exe 目录优先，其次
`%APPDATA%\ECHWorkersClient\config.json`，取 `current_server_id` 对应条目）；
CLI 参数始终覆盖 config.json。

## 子命令：gen-token

```bash
ech-workers gen-token
# 生成 token 候选(任选一条,三端填同一个值):
#   socket.h3.b07d29e5dacf
#   bifrost.v2.b58b38739490
#   gateway.h2.df596f93b267
```

生成**正格 WebSocket 子协议名风格**的随机 token（词根池全部为自造通用名，
刻意不含 mqtt/wamp/graphql-ws 等真实协议名——冒充已知协议会形成"声明语义
与实际流量不符"的可探测特征）。供部署时选用：服务端 wrangler vars 的
`TOKEN` 与客户端 `-token`/config.json 填**同一个值**；命令不读写任何文件。
客户端对 token 无格式假设，任意字符串兼容（含 Go 版共享 config.json）。

## 与 GUI 共享的资源

- **config.json**：GUI 的设置存储，核心只读不回写；
- **rules.yaml**：clash 风格分流规则（与 Go 版核心完全同一份文件、同一语义），
  缺失时首跑自动生成默认规则；`rule-providers` 支持 http/file、`text` 与
  **`.mrs`（mihomo 二进制规则集，纯 Rust zstd 解码）**，按 interval 缓存 +
  每小时热更新。

## ECH 实现

stable rustls **0.23** 原生 ECH（`EchMode::Enable`），落地方式参考
zks-client-cli 已验证实现：

- 从 `-dns` 查询 `-ech` 域名的 HTTPS RR 提取 ECHConfigList（hickory 解析）；
- 后台刷新循环：TTL×0.8（下限 60s、上限 6h），空配置 30s 重试；
- **超时类握手失败 → 单次即降级**普通 TLS（同一份配置重试必然复现，不空耗
  第二次握手超时）；非超时类（配置无效/被拒）→ 刷新配置重试一次；
- 连续失败熔断（3 次），窗口**指数退避**：300s→600→1200→2400→4800→9600s
  （约 2.7h 封顶），握手成功即恢复 300s；刷新成功**不清**熔断窗口
  （配置查询走 DoH、握手走 443，两条路径，前者成功不代表后者能成功）；
- 握手后检查 `ech_status()` 并记录日志（`ECH accepted` = 外层 SNI 已隐藏）。

### ECH 生态现状（重要：不成熟、不稳定）

- rustls 0.23 的 ECH 是**实验性、仅客户端**实现（官方声明），与 Go 1.26
  crypto/tls 的成熟度差距明显。实测同网络、同服务端、同配置来源：**Go 版
  ECH 稳定可用，rustls 版间歇性握手超时**（`deadline has elapsed`，偶发成功）
  ——CF 边缘对不符合预期的 ECH ClientHello 会静默丢弃，客户端侧无法根治；
- 已内置完整降级保护，保证 **ECH 失败绝不影响普通 TLS**：超时单次降级、
  熔断窗口指数退避（长期失败时探测成本趋近零）、握手成功即恢复；
- **建议**：日常若 ECH 频繁失败，直接 `-use-ech=false`；需要稳定 ECH 的场景
  使用 Go 版核心（GUI 切换零改动，产物同名）；
- **BoringSSL 后端（`--features ech-boring`）**：ECH 切换为 BoringSSL
  （Chrome 同款实现，稳定性对标浏览器），普通 TLS 与其它功能完全不变；
  编译需要 NASM/LLVM 等工具链，完整步骤见
  [BUILD-TOOLCHAIN.md](BUILD-TOOLCHAIN.md)；编译产物拷贝到干净 Windows
  **不需要**任何工具链（BoringSSL 静态链接进 exe）；
- 升级路径：等 rustls ECH 转稳定，且 tokio-rustls / rustls-platform-verifier
  发布 rustls 0.24 兼容版（当前均锁定 `^0.23`，`0.24.0-dev` 系列不可用），
  届时升级依赖即自动受益。

## 防泄漏设计（与 Go 版一致）

- 所有解析走加密 DoH，fail-closed，绝不静默回退系统 DNS；
- 直连目标走 `-direct-dns`（国内 DoH，CDN 就近）；分类判定/UDP DNS 走
  `-classify-dns`，**经 Worker 隧道在出口侧解析**（端点不能是 Cloudflare 自家）；
- 代理目标永不本地解析（域名原样进 CONNECT 帧，由 Worker 出口解析）；
- 缓存（真实 TTL 钳制 ≤300s）+ singleflight + 失败负缓存 + 禁区守卫
  （198.18.0.0/15 视为污染）+ 端点钉住（DoH 端点域名解析一次后钉 IP）。

## 部署治理

### 拨号优化（sticky IP + 握手节流）

Worker 协议规定一条 WS 承载一条隧道（服务端收到 `CLOSE` 即关闭整条 WS，无法跨隧道复用，
Go 版同样如此）。因此握手次数 = 浏览器连接数，无法减少"次数"本身；本实现做了两层优化：

1. **胜出 IP 记忆（sticky）**：首次拨号竞速 4 候选后记住胜出 IP，后续拨号直连它
   （失败才重新竞速）——每次拨号的 ClientHello 从 4 倍降到 1 倍；
2. **握手全局限流**：并发握手 ≤6 且相邻握手启动间隔 ≥250ms（约 4 次/秒），突发
   （DNS 泄漏测试站的几十路并发连接）排队平滑——实测 80 连发全过、零失败；
   没有节流时同场景约 40 次握手后触发 CF 边缘限速，表现即"刷屏后网断"。

ECH 握手成功日志每次进程只提示一次（其余 debug）；**超时类握手失败不再作废 ECH
配置**（配置本身没问题，作废只会引发 DoH 重查风暴）。部署类型只以 `/ping` 探测
结果为准，不再用 101 响应头兜底（`Sec-WebSocket-Protocol` 对 Worker/DO 无鉴别力，
旧逻辑会把 DO 误判成 Worker 而误开预建池、烧 DO 额度）。

- **部署探测**：启动后轻量探测 `/ping`（非 WS，不进 DO），区分 Worker/DO；
- **预建池**：Worker 部署维持空闲 WS（20s ping 探活），消除每隧道握手延迟；
- **额度熔断**：识别 DO 免费额度耗尽错误，熔断至 UTC 次日 0 点；
- **多候选竞速**：`-ip` 池 / DoH 解析结果并行拨号，首个成功中断其余。

## 依赖策略

刻意保持最小依赖集，每类功能只落在一个依赖或一个手写模块（无双栈混用）：

| 功能 | 实现 |
|---|---|
| WebSocket | tokio-tungstenite 0.30 |
| TLS + ECH | rustls 0.23（唯一 TLS 栈，ECH 实验性）+ rustls-platform-verifier 0.7 |
| DNS wire | hickory-proto 0.26 |
| YAML / JSON | serde_yaml / serde_json |
| CLI | clap 4（Go flag 单横线语义经 argv 预处理适配） |
| .mrs 解压 | ruzstd（纯 Rust） |
| HTTP 出栈 | **手写最小 HTTP/1.1 客户端**（`net/httpclient.rs`，DoH 直连/隧道/规则下载/部署探测四处共用） |
| 日志 | 手写分级+限频（`log.rs`，对齐 Go log.go） |
| 其它小件 | 手写 base64url / PRNG / 时间戳（零额外依赖） |

## 项目结构

```
src/
├── main.rs / lib.rs   入口装配 / 库根
├── args.rs            Go 兼容 CLI
├── config.rs          运行时配置 + 常量
├── app_config.rs      GUI config.json 读取
├── log.rs             分级 + 限频日志
├── net/               TLS 拨号助手、最小 HTTP 客户端、PRNG、base64url
├── dns/               message / doh / tunnel_doh / resolver / ip_pool
├── ech/               ECH 管理器 + TLS 配置构建
├── tunnel/            transport（竞速拨号+WsNetConn）/ pipeline（隧道协议）/ pool / servermode / quota
├── rules/             engine（匹配）/ router（加载+热更新）/ provider / mrs
└── proxy/             监听分发 / socks5 / http / direct / relay
```

## 测试

```bash
cargo test          # 51 个单测：规则引擎语义、.mrs 解码（真实样本）、IP 池、
                    # argv 预处理、gen-token 格式、DNS wire、HTTP 解析、
                    # ECH 刷新时序、额度熔断等
cargo clippy        # 零告警
```

## 已知差异（相对 Go 版）

- ECH「拒绝」检测：rustls 无 Go 的拒绝回调，握手失败即视为拒绝并计数熔断；
- 隧道 DoH 的空闲保温：TLS 包裹后无法注入 WS ping，改为空闲阈值丢弃重连
  （Worker 90s / DO 45s），下次查询透明重拨；
- 日志时间戳：Windows 用 `GetLocalTime`（本地时间），非 Windows 为 UTC。
