//! Go 兼容 CLI 解析。
//!
//! client-gui-cs 等以 Go `flag` 风格传参（单横线长参、值带引号）：
//! `-f "x.workers.dev:443" -l "127.0.0.1:30000" -token "..." -use-ech -routing "global"`
//! Python GUI 传等号式布尔：`-use-ech=true|false`。
//!
//! 适配方式：argv 预处理把 `-xxx`（名长 ≥2）改写为 `--xxx` 交给 clap；
//! `-l`/`-f`/`-h` 单字符保留为短参。布尔参数支持裸旗标与 `=value` 两种形式。
//! 所有字段均为 Option：未传 → None，便于按「默认值 ← config.json ← CLI」顺序合并。

use clap::{ArgAction, Parser, Subcommand};
use std::hash::{BuildHasher, Hasher};

#[derive(Debug, Parser)]
#[command(
    name = "ech-workers",
    version,
    about = "ech-wk 客户端(Rust 版):本地 SOCKS5/HTTP 代理,经 WebSocket + ECH 连接 Cloudflare Worker"
)]
pub struct Args {
    #[command(subcommand)]
    pub command: Option<Commands>,
    /// 代理监听地址 (支持 SOCKS5 和 HTTP)
    #[arg(short = 'l', long = "listen")]
    pub listen: Option<String>,

    /// 服务端地址 (格式: x.x.workers.dev:443)
    #[arg(short = 'f', long = "server")]
    pub server: Option<String>,

    /// 服务端优选 IP 池(逗号分隔: 字面 IP / IPv4|IPv6 CIDR 段 / 域名;每次连接随机取 IP 竞速)
    #[arg(long = "ip")]
    pub ip: Option<String>,

    /// 身份验证令牌
    #[arg(long = "token")]
    pub token: Option<String>,

    /// ECH 查询 DoH 服务器(建议字面 IP)
    #[arg(long = "dns")]
    pub dns: Option<String>,

    /// ECH 查询域名
    #[arg(long = "ech")]
    pub ech: Option<String>,

    /// 是否启用 ECH(默认关闭;查询/握手失败自动降级普通 TLS)
    #[arg(
        long = "use-ech",
        action = ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        value_parser = clap::value_parser!(bool)
    )]
    pub use_ech: Option<bool>,

    /// 分流模式: rule(规则分流,默认) global(全局代理) none(全部直连); bypass_cn 等价 rule
    #[arg(long = "routing")]
    pub routing: Option<String>,

    /// 分流规则文件(clash 风格 YAML;相对可执行文件目录)
    #[arg(long = "rule-config")]
    pub rule_config: Option<String>,

    /// 直连域名解析 DoH(建议字面 IP)
    #[arg(long = "direct-dns")]
    pub direct_dns: Option<String>,

    /// 分类判定/UDP 中继 DoH(经 Worker 隧道在出口侧解析;端点不能是 Cloudflare 自家)
    #[arg(long = "classify-dns")]
    pub classify_dns: Option<String>,

    /// DoH 失败时回退系统 DNS(有泄漏风险,默认关闭)
    #[arg(
        long = "fallback-system",
        action = ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        value_parser = clap::value_parser!(bool)
    )]
    pub fallback_system: Option<bool>,

    /// WebSocket 预建池大小(0=禁用)
    #[arg(long = "ws-pool")]
    pub ws_pool: Option<i32>,

    /// 日志级别: error|warn|info|debug(默认 info)
    #[arg(long = "log-level")]
    pub log_level: Option<String>,

    /// 服务端类型: auto|worker|do(auto 自动探测)
    #[arg(long = "server-mode")]
    pub server_mode: Option<String>,
}

/// 解析命令行（含 Go flag 风格 argv 预处理）。
pub fn parse() -> Args {
    let raw: Vec<String> = std::env::args().collect();
    let fixed: Vec<String> = raw.into_iter().map(normalize_go_flag).collect();
    Args::parse_from(fixed)
}

// ======================== gen-token 子命令 ========================

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// 生成随机 token 候选(正格 WebSocket 子协议名风格,三端通用)
    GenToken,
}

/// gen-token 子协议名的词根池:全部为自造通用名(无注册语义)。
/// 刻意不使用 mqtt/wamp/graphql-ws 等真实子协议名——冒充已知协议会形成
/// "声明语义与实际流量不符"的可探测特征;自造名没有任何规范可对照校验。
const GEN_TOKEN_WORDS: &[&str] = &[
    "bifrost", "beacon", "conduit", "relay", "stream", "bridge", "gateway", "vector", "pulsar",
    "socket",
];

/// 版本段:同上,模仿协议版本命名。
const GEN_TOKEN_VERS: &[&str] = &["v1", "v2", "v3", "2", "3", "h2", "h3"];

/// gen-token 入口:打印候选 token 供部署时选用(不写任何文件;
/// 服务端 wrangler vars 的 TOKEN 与客户端 -token/config.json 由使用者自行填同一值)。
pub fn run_gen_token() {
    println!("生成 token 候选(任选一条,三端填同一个值):");
    for _ in 0..3 {
        println!("  {}", gen_token());
    }
}

/// 生成一条:<协议词根>.<版本段>.<12 位随机小写 hex>
/// 例:mqtt.v2.k3x9f2a1c4e7(词根 16 选 1 × 版本 7 选 1 × 16^12 ≈ 2.8e14 种)
fn gen_token() -> String {
    let w = GEN_TOKEN_WORDS[(rand_u64() % GEN_TOKEN_WORDS.len() as u64) as usize];
    let v = GEN_TOKEN_VERS[(rand_u64() % GEN_TOKEN_VERS.len() as u64) as usize];
    format!("{}.{}.{}", w, v, random_hex(12))
}

/// 64 位随机数:RandomState 每次实例化从 OS 取熵(SipHash 键控),无第三方依赖。
fn rand_u64() -> u64 {
    std::collections::hash_map::RandomState::new().build_hasher().finish()
}

/// n 位随机小写 hex
fn random_hex(n: usize) -> String {
    let mut s = String::with_capacity(n + 16);
    while s.len() < n {
        s.push_str(&format!("{:016x}", rand_u64()));
    }
    s.truncate(n);
    s
}

#[cfg(test)]
mod gen_token_tests {
    use super::*;

    #[test]
    fn gen_token_format_is_regular() {
        for _ in 0..32 {
            let t = gen_token();
            let parts: Vec<&str> = t.split('.').collect();
            assert_eq!(parts.len(), 3, "{}", t);
            assert!(GEN_TOKEN_WORDS.contains(&parts[0]), "{}", t);
            assert!(GEN_TOKEN_VERS.contains(&parts[1]), "{}", t);
            assert_eq!(parts[2].len(), 12, "{}", t);
            assert!(
                parts[2]
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
                "{}",
                t
            );
        }
    }

    #[test]
    fn random_hex_is_lowercase_and_variable() {
        assert_eq!(random_hex(12).len(), 12);
        assert_eq!(random_hex(4).len(), 4);
        // 连续两次生成不应相同(碰撞概率可忽略)
        assert_ne!(random_hex(12), random_hex(12));
    }
}

/// Go `flag` 兼容：`-xxx`（名长 ≥2）改写为 `--xxx`；单字符短参（-l/-f/-h）原样保留。
/// `--xxx` 与非旗标参数原样透传。
fn normalize_go_flag(a: String) -> String {
    let bytes = a.as_bytes();
    if bytes.len() > 2 && bytes[0] == b'-' && bytes[1] != b'-' {
        format!("-{}", a)
    } else {
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_style_flags_are_normalized() {
        assert_eq!(normalize_go_flag("-token".into()), "--token");
        assert_eq!(normalize_go_flag("-use-ech".into()), "--use-ech");
        assert_eq!(normalize_go_flag("-use-ech=false".into()), "--use-ech=false");
        assert_eq!(normalize_go_flag("-ip".into()), "--ip");
        assert_eq!(normalize_go_flag("-rule-config".into()), "--rule-config");
    }

    #[test]
    fn short_flags_and_values_pass_through() {
        assert_eq!(normalize_go_flag("-l".into()), "-l");
        assert_eq!(normalize_go_flag("-f".into()), "-f");
        assert_eq!(normalize_go_flag("-h".into()), "-h");
        assert_eq!(normalize_go_flag("--use-ech".into()), "--use-ech");
        assert_eq!(
            normalize_go_flag("127.0.0.1:30000".into()),
            "127.0.0.1:30000"
        );
        assert_eq!(normalize_go_flag("".into()), "");
    }
}
