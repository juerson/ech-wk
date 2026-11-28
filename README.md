# ECH Workers Client (Go GUI · Wails 版)

> **注意**:
>
> 1、本项目仅适配 Windows x64 架构（AMD64）。
>
> 2、支持外部 ech-workers.exe 与内嵌核心：同目录存在外部 ech-workers.exe 时优先使用外部模式，否则使用内嵌核心。
>
> 3、内嵌核心已由 [ech-wk](../ech-wk) 客户端整体移植（规则分流 / DNS 防泄漏 / ECH 生命周期管理），接口不变。

## ✨ 当前版本特性

- **现代 Web UI**：Wails v2 + WebView2，深色/浅色主题、卡片式布局、日志分级筛选、状态胶囊
- **ech-wk 内核**：clash 风格 rules.yaml 规则分流（含广告过滤 REJECT）、加密 DoH 防泄漏（fail-closed）、ECH 后台刷新 + 熔断降级、WebSocket 预建池、多候选 IP 竞速
- **部署类型自适应**：自动探测服务端是 Worker 还是 DO 部署——Worker 启用预建池 + 多候选竞速；DO（同一路径固定落同一实例）自动关闭预建池、竞速降为 1；可用 `ECH_SERVER_MODE=worker|do` 手动覆盖
- **系统托盘**：关闭即隐藏到托盘，托盘菜单显示/退出
- **系统代理**：一键设置/自动清理（Windows 注册表）
- **开机自启**：注册表实现，支持记住上次运行状态自动拉起
- **无需 CGO**：Windows 下 `go build` 直接编译，不再需要 MSYS2/GCC

## 目录结构

```
client-gui-go/
├── main.go              # Wails 应用入口(嵌入前端资源、托盘启动)
├── app.go               # Wails 绑定层(前端 ↔ 后端的所有接口)
├── core/                # 代理内核(ech-wk 移植版)
│   ├── ech-workers.go   #   代理服务器(SOCKS5/HTTP/UDP) + 隧道/直连 + 部署类型自适应
│   ├── ech.go           #   ECH 管理器(后台刷新/熔断降级)
│   ├── doh.go           #   DoH 客户端 + DNS 防泄漏解析器
│   ├── router.go        #   分流规则引擎(clash 风格)
│   ├── ws_pool.go       #   WebSocket 预建池
│   ├── log.go           #   内核分级日志
│   └── *_test.go        #   单元测试(规则引擎/DoH/连接池/隧道)
├── frontend/            # Web 前端(原生 HTML/CSS/JS,无构建工具)
│   ├── index.html
│   └── src/
│       ├── style.css    # 主题变量 + 全部样式(深/浅色)
│       └── main.js      # 前端逻辑(window.go.main.App 绑定调用)
├── internal/
│   ├── config/          # 配置管理(APPDATA/ECHWorkersClient/config.json)
│   ├── process/         # 运行器(内嵌 core / 外部 exe 双模式)
│   ├── sysproxy/        # 系统代理(注册表)
│   ├── autostart/       # 开机自启(注册表)
│   ├── singleinstance/  # 单实例保护
│   └── tray/            # 系统托盘(fyne.io/systray)
├── test/                # 调试/诊断辅助程序(独立 module,见 test/README.md)
├── tools/               # 测试辅助脚本
├── winres.json          # Windows 资源描述(与 app256.png 生成图标 .syso)
├── wails.json           # Wails CLI 配置(wails dev 可选)
├── build.md             # 编译流程说明
└── app.ico              # 托盘图标
```

## 构建说明

见 [build.md](build.md)。Windows 下只需要 Go，无需 CGO/GCC：

```bash
# ⚠️ 必须带 -tags desktop,production，否则运行会弹"Wails build tags"错误框
go build -tags desktop,production -buildvcs=false -ldflags="-s -w -H windowsgui" -o ECHWorkersGUI.exe .
```

## 配置文件

配置持久化在 `%APPDATA%\ECHWorkersClient\config.json`，含服务器列表、当前服务器、
系统代理/开机启动偏好与上次运行状态。

内嵌核心的分流规则在可执行文件同目录 `rules.yaml`（首次启动自动生成，clash 风格，
默认含中国大陆直连 + 广告过滤；远程规则集自动下载缓存于 `ruleset/` 并每日热更新）。

## 核心参数说明

GUI 表单字段与旧版一致（名称 / 服务地址 / 监听地址 / 身份令牌 / 优选地址 / ECH域名 /
DOH服务 / 代理模式）。代理模式取值：

| 值 | 含义 |
|----|------|
| `bypass_cn` | 规则分流（大陆直连 + 广告过滤；GUI 默认值，`rule` 的兼容别名） |
| `rule` | 规则分流（规范值，同 `bypass_cn`） |
| `global` | 全局代理 |
| `none` | 全部直连 |

其余内核参数（ECH 开关、连接池大小、直连/隧道 DoH 等）使用 `core.ProxyConfig` 默认值，
详见 `core/ech-workers.go` 的注释。优选地址支持逗号分隔多个字面 IP、IPv4/IPv6 CIDR 段或域名，
每次连接随机取 IP 并行竞速；域名优先经加密 DoH 解析（失败才回退系统 DNS）。

服务端部署类型自动探测（轻量 HTTP 请求，非 WS、不会进入 DO）：Worker 部署启用 WebSocket 预建池 +
多候选竞速；DO 部署（如 ech-doserver1 / ech-doserver2，同一路径固定落到同一 DO 实例）自动关闭预建池、
候选竞速降为 1，避免空闲池连接占用 DO 会话；探测失败走保守模式（无预建池、单候选）。
可用环境变量 `ECH_SERVER_MODE=worker|do` 手动指定，跳过探测。
