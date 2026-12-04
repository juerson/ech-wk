//! 读取 GUI 共享的 config.json（与 Go 核心同一资源）。
//!
//! 查找顺序：
//! 1. 可执行文件同目录 `config.json`（client-gui-cs 优先写入位置）
//! 2. `%APPDATA%\ECHWorkersClient\config.json`（GUI 默认保存位置）
//!    （非 Windows：macOS `~/Library/Application Support/ECHWorkersClient/`、
//!    Linux `~/.config/ECHWorkersClient/`，与 client-gui-py 一致）
//!
//! 取 `current_server_id` 对应的服务器条目作为默认值；CLI 参数始终覆盖。
//! 本文件是 GUI 的设置存储，核心只读、绝不回写。

use serde::Deserialize;
use std::path::PathBuf;

/// GUI config.json 中的服务器条目（字段名与三个 GUI 的序列化一致）。
#[derive(Debug, Deserialize)]
struct ServerEntry {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    server: String,
    #[serde(default)]
    listen: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    dns: String,
    #[serde(default)]
    ech: String,
    /// GUI 缺省启用（py 版可能不写该字段）
    #[serde(default = "default_true")]
    use_ech: bool,
    #[serde(default, rename = "routing_mode")]
    routing_mode: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct ConfigFile {
    #[serde(default)]
    servers: Vec<ServerEntry>,
    #[serde(default)]
    current_server_id: Option<String>,
}

/// 返回存在的 config.json 路径（exe 目录优先，其次 GUI 的 AppData 位置）。
fn locate() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join("config.json");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    appdata_dir().map(|d| d.join("config.json")).filter(|p| p.is_file())
}

fn appdata_dir() -> Option<PathBuf> {
    if let Ok(v) = std::env::var("APPDATA") {
        if !v.trim().is_empty() {
            return Some(PathBuf::from(v).join("ECHWorkersClient"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            return Some(PathBuf::from(home)
                .join("Library/Application Support/ECHWorkersClient"));
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(home) = std::env::var("HOME") {
            return Some(PathBuf::from(home).join(".config/ECHWorkersClient"));
        }
    }
    None
}

/// 把当前服务器条目合并进配置（只覆盖非空字段；config.json 不存在时不动）。
/// 返回是否加载了 config.json。
pub fn apply_to(cfg: &mut crate::config::Config) -> bool {
    let Some(path) = locate() else {
        return false;
    };
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return false;
    };
    let Ok(file) = serde_json::from_str::<ConfigFile>(&raw) else {
        crate::log_warn!("配置", "config.json 解析失败,忽略: {}", path.display());
        return false;
    };

    let entry = file
        .current_server_id
        .as_deref()
        .and_then(|id| file.servers.iter().find(|s| server_id(s) == id))
        .or_else(|| file.servers.first());

    let Some(entry) = entry else {
        return true;
    };

    if !entry.server.is_empty() {
        cfg.server_addr = entry.server.clone();
    }
    if !entry.listen.is_empty() {
        cfg.listen_addr = entry.listen.clone();
    }
    if !entry.token.is_empty() {
        cfg.token = entry.token.clone();
    }
    if !entry.ip.is_empty() {
        cfg.server_ip = entry.ip.clone();
    }
    if !entry.dns.is_empty() {
        cfg.dns_server = entry.dns.clone();
    }
    if !entry.ech.is_empty() {
        cfg.ech_domain = entry.ech.clone();
    }
    cfg.use_ech = entry.use_ech;
    if !entry.routing_mode.is_empty() {
        if let (Some(mode), _) = crate::config::RoutingMode::parse(&entry.routing_mode) {
            cfg.routing_mode = mode;
        }
    }
    true
}

/// 条目 id（匹配 current_server_id 用；老配置可能缺失）。
fn server_id(s: &ServerEntry) -> String {
    s.id.clone().unwrap_or_default()
}
