# ECH Workers Client - Windows 编译流程（Wails 版）

> 适用于 Windows x64 (AMD64) 架构
>
> **v2.0 变更**：GUI 已从 Fyne 迁移到 Wails v2（WebView2），Windows 编译
> **不再需要 CGO / MSYS2 / GCC**，只装 Go 就能编译。

## 1. 环境准备

### 安装 Go 语言

```bash
# 下载并安装 Go 1.26.0 或更高版本（go.mod 要求 go 1.26.0）
# https://golang.org/dl/ 下载 go1.26.0.windows-amd64.msi

# 安装完成后，验证安装
go version
```

### 运行时依赖：WebView2

Wails GUI 依赖 WebView2 Runtime：

- Windows 11 / 较新的 Windows 10：系统自带，无需处理
- 老系统：安装 [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/)

## 2. 获取代码并安装依赖

```bash
git clone -b client-gui-go https://github.com/juerson/ech-wk.git

go mod download
go mod tidy
```

如遇网络超时，可设置模块代理：

```bash
go env -w GOPROXY=https://goproxy.cn,direct
```

## 3. 编译程序

> ⚠️ **必须带 `-tags desktop,production`！**
> Wails 应用用不带 tags 的 `go build` 编译后运行会弹出
> "Wails applications will not build without the correct build tags" 错误框。

### 直接编译（推荐，无需 Wails CLI）

```bash
# 带图标与隐藏控制台窗口的正式版
go build -tags desktop,production -buildvcs=false -ldflags="-s -w -H windowsgui" -o ECHWorkersGUI.exe .

# 调试版（保留控制台，便于查看日志）
go build -tags desktop,production -buildvcs=false -o ECHWorkersGUI-debug.exe .
```

> `-buildvcs=false`：非完整 git 仓库状态下避免 VCS 打戳报错，可按需去掉。

### 可选：使用 Wails CLI（支持开发热重载）

```bash
# 安装 Wails CLI（需要先安装 Go，前端无 npm 依赖）
go install github.com/wailsapp/wails/v2/cmd/wails@latest

wails doctor   # 环境自检
wails dev      # 开发模式(热重载)
wails build    # 标准构建(自动附加 desktop,production tags)
```

## 4. 产物说明

编译产物为单个 `ECHWorkersGUI.exe`（约 12.6 MB），前端资源与图标已嵌入：

- **主题跟随系统**：窗口标题栏与页面 UI 默认跟随 Windows 深浅色（界面内 ☀/🌙 按钮可手动固定，双击恢复跟随）
- **图标资源**：由 [winres.json](winres.json) + `app256.png` 生成（`rsrc_windows_amd64.syso`），图标组 ID 固定为 3（Wails 窗口标题栏按 ID 3 读取）；修改图标后重新生成：

```bash
go run github.com/tc-hib/go-winres@latest make --in winres.json --out rsrc
```

> 注意：`app.ico` 必须是 PNG 编码才能被 go-winres 读取；托盘图标仍使用 `app.ico`。

首次运行会在可执行文件同目录生成：

| 文件 | 说明 |
|------|------|
| `rules.yaml` | 分流规则（clash 风格，可自行修改） |
| `ruleset/` | 远程规则集缓存（自动下载、每日热更新） |

配置持久化在 `%APPDATA%\ECHWorkersClient\config.json`。

如需使用**外部 ech-workers.exe 模式**，将旧版 `ech-workers.exe` 放在同目录即可
（存在则自动优先外部模式；旧版所需 chn_ip.txt 等文件按旧版要求放置）。

## 5. 测试

```bash
# 内核单元测试（规则引擎 / DNS 解析器 / WebSocket 连接池）
go test ./core/ -v

# 全量构建检查
go build -buildvcs=false ./...
go vet ./...
```
