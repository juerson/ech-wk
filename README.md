# ECH-Workers Client

一个基于 Tauri 开发的 ECH-Workers 代理客户端，提供图形化界面来管理和运行 ECH-Workers 代理服务。

## 功能特性

- 🌐 **多服务器配置管理** - 支持添加、编辑、删除多个服务器配置
- 🔧 **完整的代理参数配置** - 支持所有 ech-workers.exe 参数
- 🖥️ **现代化图形界面** - 基于 HTML/CSS/JavaScript 的用户友好界面
- 🔄 **系统代理集成** - 自动配置系统代理设置
- 🚀 **开机自启动** - 支持开机自动启动代理服务
- 📋 **实时日志监控** - 实时显示代理运行日志
- 🎯 **托盘图标支持** - 最小化到系统托盘
- 💾 **配置持久化** - 自动保存用户配置和状态

## 系统要求

- Windows 10/11 (主要支持平台)

## 编译构建

### 环境准备

1. 安装 Rust (推荐 1.70+)
2. 安装 Tauri CLI (必须,`cargo tauri` 子命令由它提供):
   ```bash
   cargo install tauri-cli --locked
   ```
   > 注意: `create-tauri-app` 只是创建新项目的脚手架工具,与本项目构建无关;装了它并不会获得 `cargo tauri` 命令。
3. 安装系统依赖：
   ```bash
   # Windows
   # 安装 Visual Studio Build Tools 或 Visual Studio Community
   # 另需 WebView2 (Win 11 自带,Win 10 一般也已随更新安装)

   # Linux (Tauri 2)
   sudo apt update
   sudo apt install libwebkit2gtk-4.1-dev \
       build-essential \
       curl \
       wget \
       file \
       libxdo-dev \
       libssl-dev \
       libayatana-appindicator3-dev \
       librsvg2-dev
   ```

### 构建步骤

1. 克隆项目：
   ```bash
   git clone -b client-gui-rust https://github.com/juerson/ech-wk.git
   cd ech-wk
   ```

2. 开发模式运行（首次运行自动编译 Rust 依赖,无需手动 `cargo build`）：
   ```bash
   cargo tauri dev
   ```

3. 构建发布版本：
   ```bash
   cargo tauri build
   ```

构建完成后，可执行文件位于：
- Windows: `src-tauri/target/release/ech-workers-client.exe`
- Linux: `src-tauri/target/release/ech-workers-client`
- macOS: `src-tauri/target/release/bundle/macos/ech-workers-client.app`

## 使用说明

### 首次使用

1. 启动应用程序
2. 点击"新增配置"创建服务器配置
3. 填写服务器信息：
   - **服务器地址**：必需，格式为 `your-worker.workers.dev:443`
   - **身份令牌**：可选，身份验证令牌
   - **优选地址**：必需，指定服务器 IP 绕过 DNS
   - **ECH 域名**：默认 `cloudflare-ech.com`
   - **DOH 地址**：默认 `dns.alidns.com/dns-query`
   - **监听地址**：默认 `127.0.0.1:30000`
   - **路由模式**：全局代理/绕过中国/不改变代理

### 代理控制

1. **启动代理**：点击"启动代理"按钮
2. **停止代理**：点击"停止代理"按钮
3. **系统代理**：开关控制是否启用系统代理
4. **开机启动**：开关控制是否开机自启动

### 服务器管理

- **新增配置**：创建新的服务器配置
- **保存配置**：修改当前配置后保存
- **删除配置**：删除选中的服务器配置
- **切换配置**：通过下拉框切换不同服务器

### 日志监控

- 实时显示代理运行日志
- 支持清空日志

## 配置文件

配置文件自动保存在：
- Windows: `%APPDATA%\ECHWorkersClient\config.json`
- Linux: `~/.config/ECHWorkersClient/config.json`
- macOS: `~/Library/Application Support/ECHWorkersClient/config.json`

### 配置文件格式

```json
{
  "servers": [
    {
      "id": "server_12345678",
      "name": "默认服务器",
      "server": "example.workers.dev:443",
      "listen": "127.0.0.1:30000",
      "token": "",
      "ip": "",
      "dns": "dns.alidns.com/dns-query",
      "ech": "cloudflare-ech.com",
      "routing_mode": "global"
    }
  ],
  "current_server_id": "server_12345678",
  "last_state": {
    "was_running": false,
    "system_proxy_enabled": false,
    "auto_start_checked": false,
    "preferred_mode": 0
  }
}
```

## 外部依赖

本程序需要 `ech-workers.exe` 文件位于同一目录下才能正常运行。程序会自动检测并启动该外部进程。

### ech-workers.exe 参数支持

程序支持完整的 ech-workers.exe 参数集：

- `-f` : 服务端地址（必需）
- `-l` : 本地监听地址（默认: 127.0.0.1:30000）
- `-token` : 身份验证令牌（默认: 空）
- `-ip` : 指定服务端 IP（默认: 空）
- `-dns` : ECH 查询 DoH 服务器（默认: dns.alidns.com/dns-query）
- `-ech` : ECH 查询域名（默认: cloudflare-ech.com）
- `-routing` : 分流模式（默认: global）

示例命令：
```bash
ech-workers.exe -f your-worker.workers.dev:443 -l 127.0.0.1:30000 -dns dns.alidns.com/dns-query -ech cloudflare-ech.com -routing global
```

## 开发说明

### 项目结构

```
ech-workers-client/
├── src/                   # 前端代码
│   ├── index.html         # 主界面
│   ├── assets/            # 静态资源
│   └── style.css          # 样式文件
├── src-tauri/             # Rust 后端代码
│   ├── src/
│   │   ├── main.rs        # 主程序入口
│   │   ├── config.rs      # 配置管理
│   │   ├── external_proxy.rs # 外部代理管理
│   │   ├── sysproxy.rs    # 系统代理设置
│   │   ├── autostart.rs   # 开机自启动
│   │   ├── tray.rs        # 系统托盘
│   │   └── lib.rs         # 库入口
│   ├── Cargo.toml         # Rust 依赖配置
│   └── tauri.conf.json    # Tauri 配置
└── README.md
└── release 			   # 编译后的程序(x86_64-pc-windows-msvc)
```

### 主要模块

- **main.rs**: Tauri 应用程序入口，处理前端命令
- **config.rs**: 配置文件管理和持久化
- **external_proxy.rs**: 外部 ech-workers.exe 进程管理
- **sysproxy.rs**: 系统代理设置（Windows 注册表操作）
- **autostart.rs**: 开机自启动设置
- **tray.rs**: 系统托盘图标和菜单

### API 接口

程序提供以下 Tauri 命令接口：

- `start_proxy` - 启动代理服务
- `stop_proxy` - 停止代理服务
- `get_proxy_status` - 获取代理状态
- `get_config` / `save_config` - 配置管理
- `get_servers` / `set_current_server` - 服务器管理
- `upsert_server` / `delete_server` - 服务器操作
- `set_system_proxy` - 系统代理设置
- `set_autostart` / `get_autostart_status` - 开机启动
- `get_proxy_output` / `clear_proxy_output` - 日志管理

## 故障排除

### 常见问题

1. **找不到 ech-workers.exe**
   - 确保 ech-workers.exe 位于程序同一目录
   - 检查文件权限和可执行性

2. **系统代理设置失败**
   - 以管理员权限运行程序
   - 检查网络连接和防火墙设置

3. **开机启动失败**
   - 确保程序路径正确
   - 检查系统启动项权限

4. **配置文件损坏**
   - 删除配置文件，程序会重新创建默认配置
   - 配置文件位置见上述说明

### 日志调试

程序运行时会输出详细日志，包括：
- 配置加载信息
- 代理启动/停止状态
- 错误信息和调试信息

## 更新日志

### v0.1.0
- 初始版本发布
- 基本的代理管理功能
- 图形化界面
- 系统代理集成
- 开机自启动支持
- 系统托盘图标(菜单项异常，无法点击，必须手动杀死进程才能退出)