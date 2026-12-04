//! 运行时配置与常量（默认值与 client-core Go 版完全一致）。

use std::path::PathBuf;
use std::time::Duration;

/// 可执行文件目录（规则文件/规则集缓存基于此；对应 Go exeDir）。
pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

/// 相对路径基于可执行文件目录，绝对路径直用（Go resolveExeRelative）。
pub fn resolve_exe_relative(path: &str) -> PathBuf {
    let p = PathBuf::from(path);
    if p.is_absolute() {
        p
    } else {
        exe_dir().join(path)
    }
}

// ======================== 分流模式 ========================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutingMode {
    /// 规则分流（rules.yaml）
    Rule,
    /// 全局代理
    Global,
    /// 全部直连
    None,
}

impl RoutingMode {
    /// 解析 `-routing`；`bypass_cn` 是 rule 的兼容别名（GUI 默认值）。
    /// 返回 (模式, 是否为 bypass_cn 别名)。
    pub fn parse(s: &str) -> (Option<RoutingMode>, bool) {
        match s.trim() {
            "rule" => (Some(RoutingMode::Rule), false),
            "global" => (Some(RoutingMode::Global), false),
            "none" => (Some(RoutingMode::None), false),
            "bypass_cn" => (Some(RoutingMode::Rule), true),
            "" => (None, false),
            _ => (None, false),
        }
    }
}

// ======================== 运行时配置 ========================

#[derive(Debug, Clone)]
pub struct Config {
    pub listen_addr: String,
    pub server_addr: String,
    /// `-ip` 原始串（字面 IP / CIDR 段 / 域名，逗号分隔）
    pub server_ip: String,
    pub token: String,
    /// ECH 查询 DoH（建议字面 IP）
    pub dns_server: String,
    /// ECH 查询域名
    pub ech_domain: String,
    pub use_ech: bool,
    pub routing_mode: RoutingMode,
    /// 分流规则文件（相对可执行文件目录）
    pub rule_config_path: String,
    /// 直连域名解析 DoH（建议字面 IP）
    pub direct_dns: String,
    /// 分类判定/UDP 中继 DoH（经 Worker 隧道在出口侧解析）
    pub classify_dns: String,
    /// DoH 失败时回退系统 DNS（有泄漏风险，默认关闭）
    pub fallback_system: bool,
    /// WebSocket 预建池大小（0=禁用）
    pub ws_pool_size: i32,
    /// 服务端类型：auto|worker|do
    pub server_mode_flag: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:30000".to_string(),
            server_addr: String::new(),
            server_ip: String::new(),
            token: String::new(),
            dns_server: "https://223.5.5.5/dns-query".to_string(),
            ech_domain: "cloudflare-ech.com".to_string(),
            use_ech: false,
            routing_mode: RoutingMode::Rule,
            rule_config_path: "rules.yaml".to_string(),
            direct_dns: "https://223.5.5.5/dns-query".to_string(),
            classify_dns: "https://dns.google/dns-query".to_string(),
            fallback_system: false,
            ws_pool_size: 2,
            server_mode_flag: "auto".to_string(),
        }
    }
}

// ======================== 常量（对齐 Go 版）========================

pub mod consts {
    use super::Duration;

    // ---- WebSocket 拨号 ----
    /// 单候选握手超时（含 TCP/TLS/WS 101）
    pub const WS_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
    /// 单次拨号并行握手的候选上限（首个成功即中断其余）
    pub const WORKER_MAX_CANDIDATES: usize = 4;
    /// 并发握手数上限（突发排队平滑）
    pub const DIAL_MAX_CONCURRENT: usize = 6;
    /// 相邻握手的最小启动间隔（节流）：约 4 次/秒，远低于 CF 边缘的握手限速阈值
    pub const DIAL_MIN_INTERVAL: Duration = Duration::from_millis(250);
    /// WS 读写缓冲（Go: 32KB，减少大流量读写次数）
    pub const WS_BUFFER_SIZE: usize = 32 * 1024;

    // ---- 隧道 ----
    /// CONNECT 确立前应用数据缓冲上限（TLS ClientHello 等首包远小于此）
    pub const TUNNEL_PENDING_CAP: usize = 64 * 1024;
    /// CONNECTED 等待窗口
    pub const CONNECTED_WAIT: Duration = Duration::from_secs(10);
    /// 隧道心跳间隔
    pub const TUNNEL_PING_INTERVAL: Duration = Duration::from_secs(10);
    /// 本地读缓冲
    pub const LOCAL_READ_BUF: usize = 32 * 1024;

    // ---- DoH / DNS ----
    pub const DOH_TIMEOUT: Duration = Duration::from_secs(10);
    /// DoH 响应体积上限
    pub const DOH_BODY_LIMIT: usize = 64 * 1024;
    /// 规则集下载体积上限
    pub const RULESET_BODY_LIMIT: usize = 32 * 1024 * 1024;
    /// DNS 缓存 TTL 上限
    pub const DNS_CACHE_TTL_CAP: Duration = Duration::from_secs(300);
    pub const DNS_CACHE_TTL_MIN: Duration = Duration::from_secs(1);
    /// 上游 TTL=0 时的取值
    pub const DNS_CACHE_ZERO_TTL: Duration = Duration::from_secs(60);
    /// 缓存容量上限
    pub const DNS_CACHE_MAX_ENTRY: usize = 4096;
    /// 失败负缓存
    pub const DNS_NEGATIVE_TTL: Duration = Duration::from_secs(30);
    /// DoH 端点钉住 IP 的有效时长
    pub const BOOTSTRAP_TTL: Duration = Duration::from_secs(600);
    /// 隧道 DoH 连接保温（Worker 部署；DO 部署 45s）
    pub const TUNNEL_DOH_IDLE_KEEP: Duration = Duration::from_secs(90);
    pub const TUNNEL_DOH_IDLE_CLOSE_DO: Duration = Duration::from_secs(45);
    /// 隧道 DoH 整次请求超时
    pub const TUNNEL_DOH_TIMEOUT: Duration = Duration::from_secs(15);

    // ---- 部署探测 ----
    pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
    pub const PROBE_MAX_CANDIDATES: usize = 2;

    // ---- 预建池 ----
    pub const POOL_PING_INTERVAL: Duration = Duration::from_secs(20);
    pub const POOL_REFILL_BASE: Duration = Duration::from_secs(3);
    pub const POOL_REFILL_MAX: Duration = Duration::from_secs(30);

    // ---- ECH ----
    /// 熔断基础窗口（连续熔断指数退避：×2^n 封顶 32 倍，握手成功清零）
    pub const ECH_REJECT_WINDOW: Duration = Duration::from_secs(300);
    /// 窗口内整次连接失败次数阈值
    pub const ECH_REJECT_THRESHOLD: u32 = 3;
    /// 刷新间隔下限
    pub const ECH_REFRESH_MIN: Duration = Duration::from_secs(60);
    /// 刷新间隔上限
    pub const ECH_REFRESH_MAX: Duration = Duration::from_secs(6 * 3600);
    /// DNS 响应无 TTL 时的缺省
    pub const ECH_DEFAULT_TTL: Duration = Duration::from_secs(3600);
    /// 尚未拿到配置时的重试间隔
    pub const ECH_EMPTY_RETRY: Duration = Duration::from_secs(30);
    /// 两次刷新尝试的最小间隔（防拒绝风暴打爆 DoH）
    pub const ECH_REFRESH_MIN_GAP: Duration = Duration::from_secs(10);

    // ---- 规则集 ----
    /// 规则集缺省刷新间隔
    pub const RULESET_REFRESH: Duration = Duration::from_secs(24 * 3600);
    /// 热更新检查周期
    pub const RULE_HOT_UPDATE_TICK: Duration = Duration::from_secs(3600);
    /// 规则集下载超时
    pub const RULESET_TIMEOUT: Duration = Duration::from_secs(30);

    // ---- HTTP 代理 ----
    /// HTTP 普通代理 body 上限
    pub const HTTP_BODY_LIMIT: usize = 10 * 1024 * 1024;
    /// 协议探测阶段超时
    pub const PROTO_DETECT_TIMEOUT: Duration = Duration::from_secs(30);
    /// DNS 端口（UDP 中继识别用）
    pub const DEFAULT_DNS_PORT: u16 = 53;
}
