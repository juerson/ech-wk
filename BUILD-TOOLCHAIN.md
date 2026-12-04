# 构建工具链指南（从零到编译成功）

> 适用场景：**全新 Windows 电脑** / 系统重装 / 数据丢失后，从零复现
> `ech-workers-rs` 的两种构建模式。按顺序执行每一步，每步都附验证命令。
>
> 最后更新：2026-11-30（基于本机实际成功路径）

## 0. 两种构建模式（先弄清楚再装）

| 模式 | 命令 | ECH 实现 | 说明 |
|---|---|---|---|
| 默认 | `cargo build --release` | rustls 0.23 原生 ECH（**实验性**，部分网络下间歇失败） | 与仓库默认状态一致，失败有熔断降级保护 |
| BoringSSL | `cargo build --release --features ech-boring` | BoringSSL（Chrome/Cloudflare 同款 ECH 实现，推荐） | 需要额外工具链（见下），ECH 稳定性对标浏览器 |

**运行时（分发）零工具链依赖**：BoringSSL / rustls 都是**静态链接**进
`ech-workers.exe` 的。把 exe 拷贝到任何干净的 Windows 电脑即可运行，
目标机器**不需要**安装 NASM / LLVM / CMake / Go / Perl 中的任何一个。
（唯一可能需要的是 MSVC 运行库 `vcruntime140.dll`——现代 Windows 基本
自带，缺失时报错装一次 [VC++ Redistributable](https://aka.ms/vs/17/release/vc_redist.x64.exe) 即可。）

工具链只存在于**编译机**上。

## 1. 全新电脑装机清单（按顺序执行）

| # | 工具 | 用途 | 安装方式 | 验证命令 |
|---|---|---|---|---|
| 1 | **VS Build Tools / VS Community** | MSVC 链接器、C++ 工具链、自带 CMake | 安装 VS 时勾选 **"使用 C++ 的桌面开发"** 工作负载（含推荐项，自带 CMake） | `cmake --version`（或 VS 目录下存在 cmake.exe） |
| 2 | **Rust（rustup）** | rustc / cargo | `winget install Rustlang.Rustup`，装完 `rustup default stable-msvc` | `cargo --version` |
| 3 | **Git for Windows** | 版本管理 + 自带 Perl（BoringSSL asm 生成用） | `winget install Git.Git`，安装时选 **"Git from the command line and also from 3rd-party software"** | `perl -v` |
| 4 | **Go** | BoringSSL 构建辅助 | `winget install GoLang.Go` | `go version` |
| 5 | **NASM** | BoringSSL x86_64 汇编器 | [nasm.us](https://nasm.us) 下载 `nasm-3.02-installer-x64.exe`；**若 C:\Program Files 不允许安装，装到用户目录即可**（如 `%LOCALAPPDATA%\bin\NASM`） | `nasm -v` |
| 6 | **LLVM**（libclang） | bindgen 生成 FFI 绑定 | `winget install LLVM.LLVM`（UAC 弹窗点"是"，默认装到 `C:\Program Files\LLVM`） | `C:\Program Files\LLVM\bin\libclang.dll` 存在 |

### NASM 的 PATH 处理（NASM 安装器不改 PATH）

任选其一：
- **推荐（零配置）**：把 `nasm.exe` 复制到 `%USERPROFILE%\.cargo\bin`
  （该目录因 cargo 已在 PATH 中，复制后任何终端都能找到）：
  ```powershell
  copy "$env:LOCALAPPDATA\bin\NASM\nasm.exe" "$env:USERPROFILE\.cargo\bin\"
  ```
- 或把 NASM 安装目录加入系统/用户 PATH（环境变量设置界面）。

验证（新开终端）：`nasm -v` 输出版本号即成功。

## 2. 项目级配置（.cargo/config.toml）

仓库内已包含 `.cargo/config.toml`：

```toml
[env]
LIBCLANG_PATH = "C:\\Program Files\\LLVM\\bin"
```

- 这是 bindgen 找 `libclang.dll` 用的；LLVM 装在非默认位置时改这一行；
- `.cargo\bin` 方案解决 NASM 后无需其它 PATH 改动；
- 该文件是**本机路径配置**，多台编译机时按机器各自维护。

## 3. 编译

```bash
cd ech-workers-rs

# 默认模式（rustls ECH）
cargo build --release

# BoringSSL ECH 模式（首次会从源码编译 BoringSSL，约 5~15 分钟）
cargo build --release --features ech-boring
```

产物：`target/release/ech-workers.exe`（两种模式同名，替换 GUI 目录里的
同名文件即可切换；切换模式=重新编译覆盖）。

## 4. 构建前自检清单（逐条跑，全绿再进下一步）

```bash
cargo check --features ech-boring    # 0 error
cargo test                           # 51 个测试全过
cargo clippy                         # 0 告警
cargo clippy --features ech-boring   # 0 告警
./target/debug/ech-workers.exe gen-token   # 输出 3 条 token 候选
```

## 5. 分发（拷贝到干净电脑）

1. 拷贝 `target\release\ech-workers.exe`；
2. 目标机器**无需**任何编译工具链；
3. 若双击/运行报缺 `vcruntime140.dll` → 装
   [VC++ Redistributable x64](https://aka.ms/vs/17/release/vc_redist.x64.exe)（一次性）；
4. ECH 证书校验在目标机器运行时读取 **Windows 系统证书库**（系统自带，无需配置）。

## 6. 故障排查（历史报错 → 原因 → 解决）

| 报错关键字 | 原因 | 解决 |
|---|---|---|
| `No CMAKE_ASM_NASM_COMPILER could be found` | NASM 未安装 / 不在 PATH | 装 NASM（步骤 1-#5）并按其 PATH 处理复制到 `.cargo\bin` |
| `Unable to find libclang ... set LIBCLANG_PATH` | LLVM 未装 / 路径不对 | 装 LLVM（步骤 1-#6）；非默认路径改 `.cargo\config.toml` 的 `LIBCLANG_PATH` |
| `cannot find macro \`anyhow\`` 等 rustc 错误 | 源码问题，与工具链无关 | 检查最近的代码改动 |
| `perl` 找不到 | Git 安装未勾选 PATH 选项 | 重装 Git 勾选该选项，或装 Strawberry Perl 并加 PATH |
| CMake 阶段其它错误 | VS C++ 工作负载不完整 | VS Installer 补勾"使用 C++ 的桌面开发"（含推荐项） |
| 磁盘不足 | BoringSSL 编译产物大 | target 目录预留 2~3 GB |

## 7. 本机当前状态（2026-11-30，供对照）

| 项 | 状态 |
|---|---|
| VS 18 Community（含 CMake） | ✓ |
| Rust stable-msvc | ✓ |
| NASM 3.02 | ✓ 装于 `%LOCALAPPDATA%\bin\NASM`，副本在 `.cargo\bin` |
| LLVM 23.1.6 | ✓ `C:\Program Files\LLVM`（libclang.dll ✓） |
| Go | ✓ |
| Perl 5.42（Git 自带） | ✓ 系统 PATH 可见 |
| 两种模式编译 | ✓ 均通过（clippy 零告警 + 51 测试全过） |
